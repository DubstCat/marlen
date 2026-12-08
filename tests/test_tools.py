from __future__ import annotations

import subprocess
from unittest.mock import patch

from _helpers import WorkspaceTestCase
from malware_harness.tools import run_external_tool
from malware_harness.util import HarnessError, load_json


class ExternalToolTests(WorkspaceTestCase):
    def prepare_sample(self):
        case_dir = self.create_case("CASE-TOOL")
        sample, _ = self.intake_fixture("CASE-TOOL")
        return case_dir, sample

    @patch("malware_harness.tools.shutil.which", return_value=r"C:\Tools\capa.exe")
    @patch("malware_harness.tools.subprocess.run")
    def test_external_tool_is_logged_without_shell(self, mocked_run, _mocked_which):
        case_dir, sample = self.prepare_sample()
        mocked_run.return_value = subprocess.CompletedProcess(args=[], returncode=0)
        record = run_external_tool(self.workspace, "CASE-TOOL", sample["sha256"], "capa", timeout_seconds=10)
        self.assertEqual(record["status"], "completed")
        self.assertEqual(record["returncode"], 0)
        self.assertFalse(record["shell"])
        self.assertFalse(record["sample_executed_by_harness"])
        positional, keyword = mocked_run.call_args
        command = positional[0]
        self.assertEqual(command[0], r"C:\Tools\capa.exe")
        self.assertEqual(command[1], "-j")
        self.assertTrue(command[2].endswith(f"{sample['sha256']}.bin"))
        self.assertFalse(keyword["shell"])
        self.assertEqual(keyword["timeout"], 10)
        run_path = case_dir / "artifacts" / "static" / sample["sha256"] / "tools" / "capa" / record["run_id"] / "run.json"
        self.assertEqual(load_json(run_path)["sample_sha256"], sample["sha256"])
        self.assertTrue((case_dir / record["stdout_path"]).is_file())
        self.assertTrue((case_dir / "logs" / "tools.jsonl").is_file())

    @patch("malware_harness.tools.shutil.which", return_value=r"C:\Tools\floss.exe")
    @patch("malware_harness.tools.subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="floss", timeout=1))
    def test_timeout_is_recorded(self, _mocked_run, _mocked_which):
        case_dir, sample = self.prepare_sample()
        record = run_external_tool(self.workspace, "CASE-TOOL", sample["sha256"], "floss", timeout_seconds=1)
        self.assertEqual(record["status"], "timed_out")
        self.assertIsNone(record["returncode"])
        self.assertTrue((case_dir / record["stderr_path"]).is_file())

    def test_tampered_sample_is_not_passed_to_tool(self):
        case_dir, sample = self.prepare_sample()
        stored = case_dir / sample["stored_path"]
        stored.chmod(0o600)
        stored.write_bytes(b"changed")
        with patch("malware_harness.tools.subprocess.run") as mocked_run:
            with self.assertRaises(HarnessError):
                run_external_tool(self.workspace, "CASE-TOOL", sample["sha256"], "capa")
            mocked_run.assert_not_called()

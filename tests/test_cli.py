from __future__ import annotations

import io
import json
from contextlib import redirect_stderr, redirect_stdout
from unittest.mock import patch

from _helpers import WorkspaceTestCase
from malware_harness.cli import main
from malware_harness.tools import doctor


class CliTests(WorkspaceTestCase):
    def invoke(self, *arguments: str):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(["--root", str(self.root), *arguments])
        return code, stdout.getvalue(), stderr.getvalue()

    def test_doctor_and_cli_workflow(self):
        environment = doctor(self.workspace)
        self.assertTrue(environment["python_supported"])
        self.assertFalse(environment["unsafe_settings"])
        self.assertIn("capa", environment["tools"])

        code, _, _ = self.invoke("init-case", "CASE-CLI", "--title", "CLI fixture")
        self.assertEqual(code, 0)
        code, output, _ = self.invoke("intake", "CASE-CLI", str(self.fixture))
        self.assertEqual(code, 0)
        digest = output.split(":", 1)[1].strip().splitlines()[0]
        self.assertEqual(len(digest), 64)
        self.assertEqual(self.invoke("triage", "CASE-CLI", digest)[0], 0)
        self.assertEqual(self.invoke("iocs", "CASE-CLI", digest)[0], 0)
        code, output, _ = self.invoke("status", "CASE-CLI", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)["sample_count"], 1)
        self.assertEqual(self.invoke("verify", "CASE-CLI", "--json")[0], 0)
        self.assertEqual(self.invoke("summary", "CASE-CLI")[0], 0)
        code, output, _ = self.invoke("list-cases", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(output)[0]["case_id"], "CASE-CLI")

    @patch("malware_harness.cli.run_dynamic_analysis")
    def test_dynamic_progress_json_is_one_object_per_line(self, mocked_run):
        def fake_run(_workspace, _case_id, _sample, **kwargs):
            self.assertTrue(kwargs["confirmed"])
            kwargs["progress"]({"stage": "validation", "status": "started", "message": "Validating", "data": {}})
            kwargs["progress"]({"stage": "validation", "status": "completed", "message": "Completed", "data": {}})
            return {"run": {"run_id": "RUN-TEST", "status": "completed", "runtime": "native", "returncode": 0}, "card": {"pdf_path": "unused"}}

        mocked_run.side_effect = fake_run
        code, output, error = self.invoke("dynamic-remnux", "CASE-TEST", "a" * 64, "--execute-in-remnux", "--progress-json")
        self.assertEqual(code, 0, error)
        records = [json.loads(line) for line in output.splitlines()]
        self.assertEqual([record["type"] for record in records], ["progress", "progress", "result"])
        self.assertEqual(records[-1]["result"]["run"]["run_id"], "RUN-TEST")
        self.assertEqual(len(output.splitlines()), 3)

    def test_missing_case_returns_clean_error(self):
        code, _, error = self.invoke("status", "DOES-NOT-EXIST")
        self.assertEqual(code, 2)
        self.assertIn("Case not found", error)

    def test_missing_external_tool_is_actionable(self):
        self.create_case("CASE-TOOL")
        sample, _ = self.intake_fixture("CASE-TOOL")
        self.workspace.config["tools"]["capa"] = "definitely-not-a-real-tool-malre-test"
        code, _, error = self.invoke("run-tool", "CASE-TOOL", sample["sha256"], "capa")
        self.assertEqual(code, 2)
        self.assertIn("not found", error)

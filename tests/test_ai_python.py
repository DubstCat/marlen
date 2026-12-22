from __future__ import annotations

import hashlib
import io
import json
import shlex
import stat
import threading
from contextlib import redirect_stderr, redirect_stdout
from importlib import resources
from types import SimpleNamespace
from unittest.mock import Mock, patch

from _helpers import WorkspaceTestCase
from malware_harness.ai_python import (
    MAX_OUTPUT_BYTES,
    MAX_SCRIPT_BYTES,
    read_ai_python_source,
    run_ai_python,
)
from malware_harness.cli import main
from malware_harness.remnux_lock import remnux_run_lock
from malware_harness.util import HarnessError, load_json, write_json


class RecordingWriter(io.BytesIO):
    def __init__(self, owner, remote):
        super().__init__()
        self.owner = owner
        self.remote = remote

    def close(self):
        self.owner.files[self.remote] = self.getvalue()
        super().close()


class FakeSFTP:
    def __init__(self):
        self.files = {}
        self.closed = False

    def open(self, remote, mode):
        self.owner_mode = mode
        return RecordingWriter(self, remote)

    def chmod(self, remote, mode):
        pass

    def put(self, local, remote):
        with open(local, "rb") as handle:
            self.files[remote] = handle.read()

    def close(self):
        self.closed = True


class FakeConnection:
    def __init__(self, *, corrupt_script=False, controller_error=None):
        self.fake_sftp = FakeSFTP()
        self.commands = []
        self.corrupt_script = corrupt_script
        self.controller_error = controller_error
        self.settings = {}

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return None

    def sftp(self):
        return self.fake_sftp

    def mkdirs(self, sftp, remote):
        pass

    def exec(self, command, *, timeout=60, sudo=False):
        self.commands.append({"command": command, "timeout": timeout, "sudo": sudo})
        if command.startswith("sha256sum "):
            remote = shlex.split(command)[1]
            data = self.fake_sftp.files[remote]
            digest = hashlib.sha256(data).hexdigest()
            if self.corrupt_script and remote.endswith("/ai_script.py"):
                digest = "0" * 64
            return {"returncode": 0, "stdout": f"{digest}  {remote}\n", "stderr": ""}
        if command.startswith("rm -rf -- "):
            return {"returncode": 0, "stdout": "", "stderr": ""}
        if command.startswith("/usr/bin/python3 "):
            if self.controller_error is not None:
                raise self.controller_error
            return {"returncode": 0, "stdout": "", "stderr": ""}
        raise AssertionError(f"Unexpected mocked SSH command: {command}")


class AIPythonTests(WorkspaceTestCase):
    def prepare_sample(self):
        self.create_case()
        sample, _ = self.intake_fixture()
        return sample

    def prepare_derived_sample(self):
        parent = self.prepare_sample()
        case_dir = self.workspace.case_path("CASE-TEST")
        data = b"harmless synthetic derived AI input\n"
        digest = hashlib.sha256(data).hexdigest()
        derived_path = (
            case_dir
            / "artifacts"
            / "static"
            / parent["sha256"]
            / "recursive"
            / "run"
            / "derived"
            / "derived-000001.bin"
        )
        derived_path.parent.mkdir(parents=True, exist_ok=True)
        derived_path.write_bytes(data)
        record = {
            "sha256": digest,
            "size": len(data),
            "local_path": derived_path.relative_to(case_dir).as_posix(),
            "output_path": "derived/derived-000001.bin",
            "downloaded": True,
        }
        evidence_path = (
            case_dir / "artifacts" / "static" / parent["sha256"] / "recursive-analysis.json"
        )
        write_json(
            evidence_path,
            {
                "case_id": "CASE-TEST",
                "root_sha256": parent["sha256"],
                "derived_members": [record],
                "nodes": [],
            },
        )
        return parent, record, derived_path, evidence_path

    def execute(self, connection, sample, source=b"print('SYNTHETIC_AI_OUTPUT')\n", **result_overrides):
        def download(_connection, remote_run, _output_dir, _case_dir, _max_file, _max_total):
            result = {
                "schema_version": 1,
                "run_id": remote_run.name,
                "backend": "remnux-ai-python",
                "status": "completed",
                "started_utc": "2026-01-01T00:00:00.000Z",
                "finished_utc": "2026-01-01T00:00:01.000Z",
                "returncode": 0,
                "stdout": "synthetic stdout\n",
                "stderr": "synthetic stderr\n",
                "stdout_total_bytes": 18,
                "stderr_total_bytes": 18,
                "stdout_truncated": False,
                "stderr_truncated": False,
                "structured_result": {"synthetic": True},
                "execution_attempted": True,
                "script_process_launched": True,
                "isolation": {"status": "enforced"},
                "artifacts": [],
                "limitations": [],
            }
            result.update(result_overrides)
            return result

        with patch("malware_harness.ai_python.RemnuxSSH", return_value=connection), patch(
            "malware_harness.ai_python._download_run", side_effect=download
        ) as mocked_download:
            result = run_ai_python(
                self.workspace,
                "CASE-TEST",
                sample["sha256"],
                source,
                confirmed=True,
                timeout_seconds=7,
                analyst="synthetic-analyst",
            )
        return result, mocked_download

    def test_mocked_run_persists_source_provenance_and_uses_fixed_runner(self):
        sample = self.prepare_sample()
        source = b"print('DO_NOT_EXECUTE_ON_HOST_7f3f20')\n"
        connection = FakeConnection()
        result, _ = self.execute(connection, sample, source=source)
        case_dir = self.workspace.case_path("CASE-TEST")

        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["remote_cleanup"])
        self.assertFalse(result["host_execution"])
        self.assertEqual(result["structured_result"], {"synthetic": True})
        script_path = case_dir / result["script_path"]
        self.assertEqual(script_path.read_bytes(), source)
        self.assertIn("artifacts/ai-python/", result["script_path"])
        provenance = load_json(case_dir / result["provenance_path"])
        self.assertEqual(provenance["script_sha256"], hashlib.sha256(source).hexdigest())
        self.assertEqual(provenance["sample_sha256"], sample["sha256"])
        self.assertEqual(provenance["analyst"], "synthetic-analyst")
        self.assertFalse(provenance["host_execution"])
        self.assertFalse(provenance["ioc_resolution_or_contact_by_harness"])
        self.assertTrue(connection.fake_sftp.closed)

        uploaded_script = connection.fake_sftp.files[
            f"/var/tmp/malre-runs/{result['run_id']}/input/ai_script.py"
        ]
        self.assertEqual(uploaded_script, source)
        uploaded_sample = connection.fake_sftp.files[
            f"/var/tmp/malre-runs/{result['run_id']}/input/sample.bin"
        ]
        self.assertEqual(hashlib.sha256(uploaded_sample).hexdigest(), sample["sha256"])
        config = json.loads(
            connection.fake_sftp.files[f"/var/tmp/malre-runs/{result['run_id']}/config.json"]
        )
        self.assertEqual(config["script_sha256"], provenance["script_sha256"])
        self.assertEqual(config["timeout_seconds"], 7)

        for record in connection.commands:
            self.assertNotIn("DO_NOT_EXECUTE_ON_HOST_7f3f20", record["command"])
        controller = next(
            record for record in connection.commands if record["command"].startswith("/usr/bin/python3 ")
        )
        self.assertTrue(controller["sudo"])
        self.assertEqual(controller["timeout"], 97)
        self.assertIn("/runner.py", controller["command"])
        self.assertIn("/config.json", controller["command"])
        self.assertNotIn("/ai_script.py", controller["command"])
        cleanup = next(record for record in connection.commands if record["command"].startswith("rm -rf"))
        self.assertTrue(cleanup["sudo"])
        self.assertIn(f"/var/tmp/malre-runs/{result['run_id']}", cleanup["command"])

        manifest = load_json(case_dir / "case.json")
        stored = manifest["samples"][0]
        self.assertEqual(stored["analyses"]["ai_python"]["script_sha256"], provenance["script_sha256"])
        self.assertEqual(len(stored["ai_python_runs"]), 1)
        self.assertIn("ai_python_completed", (case_dir / "logs" / "events.jsonl").read_text(encoding="utf-8"))
        self.assertEqual(load_json(case_dir / result["local_result_path"])["status"], "completed")

    def test_derived_run_uses_verified_artifact_and_books_against_parent_original(self):
        parent, derived, derived_path, _ = self.prepare_derived_sample()
        connection = FakeConnection()
        result, _ = self.execute(connection, derived)
        case_dir = self.workspace.case_path("CASE-TEST")

        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["sample_sha256"], derived["sha256"])
        self.assertEqual(result["derived_sha256"], derived["sha256"])
        self.assertEqual(result["parent_sha256"], parent["sha256"])
        uploaded_sample = connection.fake_sftp.files[
            f"/var/tmp/malre-runs/{result['run_id']}/input/sample.bin"
        ]
        self.assertEqual(uploaded_sample, derived_path.read_bytes())

        provenance = load_json(case_dir / result["provenance_path"])
        self.assertTrue(provenance["derived"])
        self.assertEqual(provenance["sample_sha256"], derived["sha256"])
        self.assertEqual(provenance["derived_sha256"], derived["sha256"])
        self.assertEqual(provenance["parent_sha256"], parent["sha256"])
        self.assertEqual(provenance["sample_stored_path"], derived["local_path"])

        manifest = load_json(case_dir / "case.json")
        self.assertEqual(len(manifest["samples"]), 1)
        self.assertEqual(manifest["samples"][0]["sha256"], parent["sha256"])
        run_reference = manifest["samples"][0]["ai_python_runs"][0]
        self.assertEqual(run_reference["derived_sha256"], derived["sha256"])
        self.assertEqual(
            manifest["samples"][0]["analyses"]["ai_python"]["derived_sha256"],
            derived["sha256"],
        )
        self.assertTrue(self.workspace.verify("CASE-TEST")["ok"])
        self.assertEqual(self.workspace.verify("CASE-TEST")["sample_count"], 1)

    def test_derived_run_rejects_integrity_mismatch_before_ssh(self):
        _, derived, derived_path, _ = self.prepare_derived_sample()
        derived_path.write_bytes(b"tampered synthetic derived AI input\n")
        with patch("malware_harness.ai_python.RemnuxSSH") as ssh:
            with self.assertRaises(HarnessError):
                run_ai_python(
                    self.workspace,
                    "CASE-TEST",
                    derived["sha256"],
                    b"print('never executed')\n",
                    confirmed=True,
                )
            ssh.assert_not_called()

    def test_controller_failure_still_cleans_up_and_returns_failure_json_data(self):
        sample = self.prepare_sample()
        connection = FakeConnection(controller_error=RuntimeError("synthetic controller failure"))
        result, download = self.execute(connection, sample)
        self.assertEqual(result["status"], "failed")
        self.assertIn("synthetic controller failure", result["error"])
        self.assertTrue(result["remote_cleanup"])
        self.assertFalse(result["host_execution"])
        download.assert_not_called()
        case_dir = self.workspace.case_path("CASE-TEST")
        self.assertTrue((case_dir / result["script_path"]).is_file())
        self.assertTrue((case_dir / result["local_result_path"]).is_file())
        self.assertTrue(any(record["command"].startswith("rm -rf") for record in connection.commands))

    def test_remote_script_hash_mismatch_prevents_controller_and_cleans_up(self):
        sample = self.prepare_sample()
        connection = FakeConnection(corrupt_script=True)
        result, download = self.execute(connection, sample)
        self.assertEqual(result["status"], "failed")
        self.assertIn("SHA-256 mismatch", result["error"])
        self.assertTrue(result["remote_cleanup"])
        self.assertFalse(
            any(record["command"].startswith("/usr/bin/python3 ") for record in connection.commands)
        )
        download.assert_not_called()

    def test_returned_stdout_and_stderr_are_bounded_even_for_bad_remote_result(self):
        sample = self.prepare_sample()
        result, _ = self.execute(
            FakeConnection(), sample, stdout="x" * (MAX_OUTPUT_BYTES + 1000), stderr="y" * (MAX_OUTPUT_BYTES + 1000)
        )
        self.assertEqual(len(result["stdout"]), MAX_OUTPUT_BYTES)
        self.assertEqual(len(result["stderr"]), MAX_OUTPUT_BYTES)
        self.assertTrue(result["stdout_truncated"])
        self.assertTrue(result["stderr_truncated"])

    def test_confirmation_safety_flag_timeout_and_integrity_are_required(self):
        sample = self.prepare_sample()
        with patch("malware_harness.ai_python.RemnuxSSH") as ssh:
            with self.assertRaises(HarnessError):
                run_ai_python(self.workspace, "CASE-TEST", sample["sha256"], b"", confirmed=False)
            self.workspace.config["safety"]["allow_remnux_sample_execution"] = False
            with self.assertRaises(HarnessError):
                run_ai_python(self.workspace, "CASE-TEST", sample["sha256"], b"", confirmed=True)
            self.workspace.config["safety"]["allow_remnux_sample_execution"] = True
            for timeout in (0, 301):
                with self.subTest(timeout=timeout), self.assertRaises(HarnessError):
                    run_ai_python(
                        self.workspace,
                        "CASE-TEST",
                        sample["sha256"],
                        b"",
                        confirmed=True,
                        timeout_seconds=timeout,
                    )
            ssh.assert_not_called()

        stored = self.workspace.case_path("CASE-TEST") / sample["stored_path"]
        stored.chmod(stat.S_IREAD | stat.S_IWRITE)
        with stored.open("ab") as handle:
            handle.write(b"synthetic tamper")
        with patch("malware_harness.ai_python.RemnuxSSH") as ssh:
            with self.assertRaises(HarnessError):
                run_ai_python(self.workspace, "CASE-TEST", sample["sha256"], b"", confirmed=True)
            ssh.assert_not_called()

    def test_stdin_limit_is_raw_bytes_and_allows_exact_maximum(self):
        self.assertEqual(read_ai_python_source(io.BytesIO(b"x" * MAX_SCRIPT_BYTES)), b"x" * MAX_SCRIPT_BYTES)
        with self.assertRaises(HarnessError):
            read_ai_python_source(io.BytesIO(b"x" * (MAX_SCRIPT_BYTES + 1)))

    def test_cli_json_uses_binary_stdin_and_requires_confirmation_before_reading(self):
        fake_result = {
            "run_id": "20260101T000000000000Z",
            "status": "completed",
            "returncode": 0,
            "backend": "remnux-ai-python",
            "output_dir": "synthetic-artifacts",
            "stdout": "bounded",
            "stderr": "",
            "stdout_total_bytes": 7,
            "stderr_total_bytes": 0,
            "stdout_truncated": False,
            "stderr_truncated": False,
        }
        stdin = SimpleNamespace(buffer=io.BytesIO(b"print('synthetic')\n"))
        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch("malware_harness.cli.sys.stdin", stdin), patch(
            "malware_harness.cli.run_ai_python", return_value=fake_result
        ) as runner, redirect_stdout(stdout), redirect_stderr(stderr):
            code = main(
                [
                    "--root",
                    str(self.root),
                    "ai-python",
                    "CASE-TEST",
                    "a" * 64,
                    "--execute-in-remnux",
                    "--timeout",
                    "9",
                    "--analyst",
                    "cli-test",
                    "--json",
                ]
            )
        self.assertEqual(code, 0, stderr.getvalue())
        self.assertEqual(json.loads(stdout.getvalue())["status"], "completed")
        self.assertEqual(runner.call_args.args[3], b"print('synthetic')\n")
        self.assertEqual(runner.call_args.kwargs["timeout_seconds"], 9)

        unread = Mock()
        with patch("malware_harness.cli.sys.stdin", SimpleNamespace(buffer=unread)), patch(
            "malware_harness.cli.run_ai_python"
        ) as runner, redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = main(["--root", str(self.root), "ai-python", "CASE-TEST", "a" * 64, "--json"])
        self.assertEqual(code, 2)
        runner.assert_not_called()
        unread.read.assert_not_called()

    def test_workspace_lock_is_released_for_sequential_users(self):
        for _ in range(2):
            with remnux_run_lock(self.workspace):
                self.assertTrue((self.root / "config" / "remnux-run.lock").is_file())
        with remnux_run_lock(self.workspace):
            pass

    def test_workspace_lock_excludes_an_independent_file_handle(self):
        self.workspace.config["remnux"]["run_lock_timeout_seconds"] = 3
        acquired = threading.Event()
        errors = []

        def contender():
            try:
                with remnux_run_lock(self.workspace):
                    acquired.set()
            except Exception as exc:
                errors.append(exc)

        with remnux_run_lock(self.workspace):
            thread = threading.Thread(target=contender)
            thread.start()
            acquired_early = acquired.wait(0.2)
        thread.join(timeout=4)
        self.assertFalse(thread.is_alive())
        self.assertEqual(errors, [])
        self.assertFalse(acquired_early, "second handle entered while the first lock was held")
        self.assertTrue(acquired.is_set(), "second handle did not acquire the released lock")

    def test_remote_runner_has_fixed_sandbox_and_lockdown_boundaries(self):
        source = resources.files("malware_harness.assets").joinpath("remnux_ai_python_runner.py").read_text(
            encoding="utf-8"
        )
        self.assertIn('"--no-new-privs"', source)
        self.assertIn('"--reset-env"', source)
        self.assertIn('"/usr/bin/env",\n            "-i"', source)
        self.assertIn("shell=False", source)
        self.assertIn("MAX_SCRIPT_BYTES = 100_000", source)
        self.assertIn("MAX_OUTPUT_BYTES = 65_536", source)
        lockdown = source.index('result["isolation"] = enforce_network_lockdown(uid, gid)')
        launch = source.index("process = subprocess.Popen(", lockdown)
        self.assertLess(lockdown, launch)
        self.assertNotIn("run([", source[lockdown:launch])

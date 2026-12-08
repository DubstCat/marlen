from __future__ import annotations

from pathlib import PurePosixPath
from unittest.mock import patch

from _helpers import WorkspaceTestCase
from malware_harness.remnux import REMOTE_BASE, RemnuxSSH, _cleanup_remote, remnux_settings, run_dynamic_analysis
from malware_harness.util import HarnessError, load_json, write_json


class FakeChannel:
    def __init__(self):
        self.shutdown = False

    def shutdown_write(self):
        self.shutdown = True

    def recv_ready(self):
        return False

    def recv_stderr_ready(self):
        return False

    def exit_status_ready(self):
        return True

    def recv_exit_status(self):
        return 0


class FakeStdin:
    def __init__(self):
        self.data = ""

    def write(self, value):
        self.data += value

    def flush(self):
        pass


class FakeStdout:
    def __init__(self, channel):
        self.channel = channel


class FakeClient:
    def __init__(self):
        self.channel = FakeChannel()
        self.stdin = FakeStdin()
        self.command = ""

    def exec_command(self, command, timeout):
        self.command = command
        return self.stdin, FakeStdout(self.channel), None


class RemnuxUnitTests(WorkspaceTestCase):
    def test_local_secret_is_loaded_but_not_put_in_command(self):
        write_json(self.root / "config" / "remnux.local.json", {"password": "unit-test-secret"})
        settings = remnux_settings(self.workspace)
        self.assertEqual(settings["password"], "unit-test-secret")
        connection = RemnuxSSH(self.workspace)
        fake = FakeClient()
        connection.client = fake
        result = connection.exec("true", sudo=True)
        self.assertEqual(result["returncode"], 0)
        self.assertNotIn("unit-test-secret", result["command"])
        self.assertNotIn("unit-test-secret", fake.command)
        self.assertTrue(fake.channel.shutdown)

    def test_dynamic_requires_explicit_confirmation(self):
        self.create_case()
        sample, _ = self.intake_fixture()
        with self.assertRaises(HarnessError):
            run_dynamic_analysis(self.workspace, "CASE-TEST", sample["sha256"], confirmed=False)

    def test_unsupported_format_is_rejected_before_ssh(self):
        self.create_case()
        sample, _ = self.intake_fixture()
        with patch("malware_harness.remnux.RemnuxSSH") as connection:
            with self.assertRaises(HarnessError):
                run_dynamic_analysis(self.workspace, "CASE-TEST", sample["sha256"], confirmed=True)
            connection.assert_not_called()

    def test_remote_cleanup_rejects_unsafe_path(self):
        connection = RemnuxSSH(self.workspace)
        with patch.object(connection, "exec") as mocked_exec:
            with self.assertRaises(HarnessError):
                _cleanup_remote(connection, PurePosixPath("/tmp/not-a-malre-run"))
            mocked_exec.assert_not_called()
        self.assertEqual(str(REMOTE_BASE), "/var/tmp/malre-runs")

    def test_public_config_does_not_contain_password(self):
        public = load_json(self.root / "config" / "harness.json")
        self.assertNotIn("password", public.get("remnux", {}))
        self.assertTrue(public["safety"]["allow_remnux_sample_execution"])
        self.assertFalse(public["safety"]["allow_sample_execution"])

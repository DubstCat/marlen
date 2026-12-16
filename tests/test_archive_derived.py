from __future__ import annotations

import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import subprocess
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import _helpers  # noqa: F401 - adds src/ to sys.path
from malware_harness.archive import _ArchiveArtifactSFTP, _download_archive_run
from malware_harness.assets import archive_runner


ARCHIVE_SHA256 = "a" * 64


def synthetic_pe(marker: bytes = b"") -> bytes:
    data = bytearray(512)
    data[:2] = b"MZ"
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    data[0x80:0x84] = b"PE\x00\x00"
    data[0x84:0x86] = (0x14C).to_bytes(2, "little")
    data.extend(marker)
    return bytes(data)


def member_record(path: Path, relative: str, file_type: str = "PE32 executable") -> dict:
    return {
        "path": relative,
        "size": path.stat().st_size,
        "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        "file_type": file_type,
        "suspicious_strings": [],
    }


class ArchiveDerivedTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="malre-archive-derived-test-")
        self.root = Path(self.temporary.name)
        self.work = self.root / "work"
        self.work.mkdir()
        self.artifacts = self.root / "artifacts"
        self.artifacts.mkdir()

    def tearDown(self) -> None:
        for path in self.root.rglob("*"):
            if path.is_file():
                try:
                    path.chmod(stat.S_IWRITE)
                except OSError:
                    pass
        self.temporary.cleanup()

    def exporter(self) -> archive_runner.DerivedExporter:
        return archive_runner.DerivedExporter(
            work=self.work,
            artifacts=self.artifacts,
            tool_work=self.root / "derived-work",
            archive_sha256=ARCHIVE_SHA256,
            sandbox_uid=None,
            sandbox_gid=None,
        )

    def test_archive_member_identity_includes_all_hashes(self):
        payload = self.work / "payload.bin"
        payload.write_bytes(b"synthetic archive member; never executed")
        result = archive_runner.identity_hashes(payload)
        self.assertEqual(result["sha256"], hashlib.sha256(payload.read_bytes()).hexdigest())
        self.assertEqual(result["sha1"], hashlib.sha1(payload.read_bytes()).hexdigest())
        self.assertEqual(result["md5"], hashlib.md5(payload.read_bytes()).hexdigest())

    def test_document_copy_is_exported_as_read_only_analysis_data(self):
        payload = self.work / "document.doc"
        payload.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"synthetic document bytes; never executed")
        member = member_record(payload, "document.doc")
        exporter = self.exporter()
        exporter.process([(payload, member)])
        self.assertEqual(len(exporter.records), 1)
        records = exporter.records
        self.assertEqual(records[0]["kind"], "document")
        self.assertEqual(records[0]["status"], "exported")
        exported = self.artifacts / records[0]["output_path"]
        self.assertEqual(exported.read_bytes(), payload.read_bytes())
        self.assertEqual(exported.stat().st_mode & 0o222, 0)

    def test_pe_copy_is_generic_read_only_and_upx_failure_is_nonfatal(self):
        source = self.work / "odd;$(not-run).exe"
        source.write_bytes(synthetic_pe())
        member = member_record(source, source.name)
        commands = []

        def fake_run(command, **kwargs):
            commands.append(command)
            if command[0] == "/usr/bin/upx":
                return subprocess.CompletedProcess(command, 1, stdout="", stderr="not packed by UPX")
            if command[0] == "file":
                return subprocess.CompletedProcess(command, 0, stdout="PE32 executable\n", stderr="")
            self.fail(f"unexpected trusted tool invocation: {command}")

        available = {"upx": "/usr/bin/upx", "innoextract": None, "7z": "/usr/bin/7z"}
        with patch.object(archive_runner.shutil, "which", side_effect=lambda name: available.get(name)), patch.object(archive_runner, "run", side_effect=fake_run):
            exporter = self.exporter()
            exporter.process([(source, member)])

        self.assertEqual(len(exporter.records), 2)
        pe, upx = exporter.records
        self.assertEqual(pe["kind"], "pe")
        self.assertEqual(pe["status"], "exported")
        self.assertIsNone(pe["error"])
        self.assertRegex(Path(pe["output_path"]).name, r"^derived-[0-9]{6}\.bin$")
        output = self.artifacts / pe["output_path"]
        self.assertTrue(output.is_file())
        self.assertEqual(hashlib.sha256(output.read_bytes()).hexdigest(), member["sha256"])
        self.assertEqual(stat.S_IMODE(output.stat().st_mode) & 0o222, 0)
        self.assertEqual(pe["provenance"]["archive_sha256"], ARCHIVE_SHA256)
        self.assertEqual(pe["provenance"]["archive_member_path"], source.name)
        self.assertFalse(pe["provenance"]["member_execution"])
        self.assertEqual(upx["kind"], "upx")
        self.assertEqual(upx["status"], "not_upx_or_unsupported")
        self.assertIn("not packed", upx["error"])
        self.assertIsNone(upx["output_path"])
        upx_command = next(command for command in commands if command[0] == "/usr/bin/upx")
        self.assertEqual(upx_command[1:4], ["-q", "-d", "-o"])
        self.assertIsInstance(upx_command, list)

    def test_successful_upx_output_is_exported_with_provenance(self):
        source = self.work / "packed.exe"
        source.write_bytes(synthetic_pe())
        member = member_record(source, source.name)
        unpacked = synthetic_pe(b"statically unpacked fixture")

        def fake_run(command, **kwargs):
            if command[0] == "/usr/bin/upx":
                output = Path(command[command.index("-o") + 1])
                output.write_bytes(unpacked)
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
            if command[0] == "file":
                return subprocess.CompletedProcess(command, 0, stdout="PE32 executable\n", stderr="")
            self.fail(f"unexpected trusted tool invocation: {command}")

        available = {"upx": "/usr/bin/upx", "innoextract": None, "7z": "/usr/bin/7z"}
        with patch.object(archive_runner.shutil, "which", side_effect=lambda name: available.get(name)), patch.object(archive_runner, "run", side_effect=fake_run):
            exporter = self.exporter()
            exporter.process([(source, member)])

        upx = next(record for record in exporter.records if record["kind"] == "upx")
        self.assertEqual(upx["status"], "exported")
        self.assertEqual(upx["source_path"], source.name)
        self.assertEqual(upx["source_sha256"], member["sha256"])
        self.assertEqual(upx["sha256"], hashlib.sha256(unpacked).hexdigest())
        self.assertEqual((self.artifacts / upx["output_path"]).read_bytes(), unpacked)

    def test_missing_innoextract_uses_bounded_7z_and_exports_only_pe(self):
        source = self.work / "setup.exe"
        source.write_bytes(synthetic_pe(b"Inno Setup synthetic marker"))
        member = member_record(source, source.name, "PE32 executable, Inno Setup")
        commands = []

        def fake_run(command, **kwargs):
            commands.append((command, kwargs))
            if command[0] == "/usr/bin/7z":
                output_dir = Path(next(item[2:] for item in command if item.startswith("-o")))
                (output_dir / "nested").mkdir(parents=True, exist_ok=True)
                (output_dir / "app.exe").write_bytes(synthetic_pe(b"embedded"))
                (output_dir / "nested" / "readme.txt").write_text("inventory only\n", encoding="utf-8")
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
            if command[0] == "file":
                file_type = "ASCII text" if command[-1].endswith("readme.txt") else "PE32 executable"
                return subprocess.CompletedProcess(command, 0, stdout=file_type + "\n", stderr="")
            self.fail(f"unexpected trusted tool invocation: {command}")

        available = {"upx": None, "innoextract": None, "7z": "/usr/bin/7z"}
        with patch.object(archive_runner.shutil, "which", side_effect=lambda name: available.get(name)), patch.object(archive_runner, "run", side_effect=fake_run):
            exporter = self.exporter()
            exporter.process([(source, member)])

        inno_records = [record for record in exporter.records if record["kind"] == "inno-7z"]
        self.assertEqual(len(inno_records), 1)
        self.assertEqual(inno_records[0]["status"], "exported")
        self.assertTrue(inno_records[0]["source_path"].endswith("!app.exe"))
        self.assertEqual(len(exporter.inno_inventory), 2)
        text = next(record for record in exporter.inno_inventory if record["path"].endswith("readme.txt"))
        self.assertFalse(text["is_pe"])
        self.assertIsNone(text["output_path"])
        self.assertEqual(text["status"], "inventoried_non_pe")
        self.assertFalse(any(record["source_path"].endswith("readme.txt") for record in exporter.records))
        command, kwargs = next((command, kwargs) for command, kwargs in commands if command[0] == "/usr/bin/7z")
        self.assertEqual(command[:3], ["/usr/bin/7z", "x", "-y"])
        self.assertNotIn("-p", command)
        self.assertIn("derived-work", Path(kwargs["cwd"]).parts)
        self.assertNotEqual(Path(kwargs["cwd"]).resolve(), self.work.resolve())
        self.assertEqual(Path(kwargs["output_root"]), Path(kwargs["cwd"]) / "output")
        self.assertEqual(kwargs["max_output_bytes"], archive_runner.MAX_INNO_TOTAL_BYTES)
        self.assertEqual(kwargs["max_output_files"], archive_runner.MAX_INNO_FILES)
        self.assertEqual(kwargs["max_output_file_bytes"], archive_runner.MAX_INNO_FILE_BYTES)

    def test_inno_7z_non_installer_failure_does_not_fail_pe_export(self):
        source = self.work / "not-an-installer.exe"
        source.write_bytes(synthetic_pe(b"Inno Setup string but not an installer"))
        member = member_record(source, source.name)

        def fake_run(command, **kwargs):
            if command[0] == "/usr/bin/7z":
                return subprocess.CompletedProcess(command, 1, stdout="", stderr="not an Inno installer")
            if command[0] == "file":
                return subprocess.CompletedProcess(command, 0, stdout="PE32 executable\n", stderr="")
            self.fail(f"unexpected trusted tool invocation: {command}")

        available = {"upx": None, "innoextract": None, "7z": "/usr/bin/7z"}
        with patch.object(archive_runner.shutil, "which", side_effect=lambda name: available.get(name)), patch.object(archive_runner, "run", side_effect=fake_run):
            exporter = self.exporter()
            exporter.process([(source, member)])

        self.assertEqual(next(record for record in exporter.records if record["kind"] == "pe")["status"], "exported")
        fallback = next(record for record in exporter.records if record["kind"] == "inno-7z")
        self.assertEqual(fallback["status"], "not_inno_or_unsupported")
        self.assertIn("not an Inno installer", fallback["error"])

    def test_inno_python_fallback_runs_after_7z_rejection_with_bounds(self):
        source = self.work / "setup.exe"
        source.write_bytes(synthetic_pe(b"Inno Setup synthetic marker"))
        member = member_record(source, source.name, "PE32 executable, Inno Setup")
        script = self.root / "inno_extractor.py"
        script.write_text("# synthetic trusted parser placeholder\n", encoding="utf-8")
        commands = []

        def fake_run(command, **kwargs):
            commands.append((command, kwargs))
            if command[0] == "/usr/bin/7z":
                return subprocess.CompletedProcess(command, 1, stdout="", stderr="unsupported Inno framing")
            if command[0] == "python3":
                output_dir = Path(command[3])
                output_dir.mkdir(parents=True, exist_ok=True)
                (output_dir / "payload.exe").write_bytes(synthetic_pe(b"python fallback payload"))
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
            if command[0] == "file":
                return subprocess.CompletedProcess(command, 0, stdout="PE32 executable\n", stderr="")
            self.fail(f"unexpected trusted tool invocation: {command}")

        available = {"upx": None, "innoextract": None, "7z": "/usr/bin/7z"}
        with patch.object(archive_runner, "INNO_EXTRACTOR", script), patch.object(archive_runner.sys, "executable", "python3"), patch.object(archive_runner.shutil, "which", side_effect=lambda name: available.get(name)), patch.object(archive_runner, "run", side_effect=fake_run):
            exporter = self.exporter()
            exporter.process([(source, member)])

        self.assertEqual(next(record for record in exporter.records if record["kind"] == "inno-7z")["status"], "not_inno_or_unsupported")
        fallback = next(record for record in exporter.records if record["kind"] == "inno-python" and record["status"] == "exported")
        self.assertTrue(fallback["source_path"].endswith("!payload.exe"))
        command, kwargs = next((command, kwargs) for command, kwargs in commands if command[0] == "python3")
        self.assertEqual(command[1:3], [str(script), str(source)])
        self.assertEqual(command[4], "--extract-payloads")
        self.assertEqual(kwargs["max_output_bytes"], archive_runner.MAX_INNO_TOTAL_BYTES)
        self.assertEqual(kwargs["max_output_files"], archive_runner.MAX_INNO_FILES)
        self.assertEqual(kwargs["max_output_file_bytes"], archive_runner.MAX_INNO_FILE_BYTES)

    def test_innoextract_is_preferred_when_installed(self):
        source = self.work / "setup.exe"
        # The dedicated parser is attempted even without a reliable marker;
        # unlike the generic 7z fallback, it can reject non-installers itself.
        source.write_bytes(synthetic_pe())
        member = member_record(source, source.name)

        def fake_run(command, **kwargs):
            if command[0] == "/usr/bin/innoextract":
                output_dir = Path(command[command.index("--output-dir") + 1])
                (output_dir / "payload.exe").write_bytes(synthetic_pe(b"innoextract payload"))
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
            if command[0] == "file":
                return subprocess.CompletedProcess(command, 0, stdout="PE32 executable\n", stderr="")
            self.fail(f"unexpected trusted tool invocation: {command}")

        available = {"upx": None, "innoextract": "/usr/bin/innoextract", "7z": "/usr/bin/7z"}
        with patch.object(archive_runner.shutil, "which", side_effect=lambda name: available.get(name)), patch.object(archive_runner, "run", side_effect=fake_run):
            exporter = self.exporter()
            exporter.process([(source, member)])

        self.assertTrue(any(record["kind"] == "inno" and record["status"] == "exported" for record in exporter.records))
        self.assertFalse(any(record["kind"] == "inno-7z" for record in exporter.records))

    def test_inno_7z_output_limit_rejects_payload_without_raising(self):
        source = self.work / "oversized-setup.exe"
        source.write_bytes(synthetic_pe(b"Inno Setup synthetic marker"))
        member = member_record(source, source.name)

        def fake_run(command, **kwargs):
            if command[0] == "/usr/bin/7z":
                output_dir = Path(next(item[2:] for item in command if item.startswith("-o")))
                (output_dir / "too-large.exe").write_bytes(synthetic_pe())
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
            if command[0] == "file":
                return subprocess.CompletedProcess(command, 0, stdout="PE32 executable\n", stderr="")
            self.fail(f"unexpected trusted tool invocation: {command}")

        available = {"upx": None, "innoextract": None, "7z": "/usr/bin/7z"}
        with patch.object(archive_runner, "MAX_INNO_FILE_BYTES", 128), patch.object(archive_runner.shutil, "which", side_effect=lambda name: available.get(name)), patch.object(archive_runner, "run", side_effect=fake_run):
            exporter = self.exporter()
            exporter.process([(source, member)])

        fallback = next(record for record in exporter.records if record["kind"] == "inno-7z")
        self.assertEqual(fallback["status"], "rejected_limits")
        self.assertIsNone(fallback["output_path"])
        self.assertFalse(any(record["kind"] == "inno-7z" and record["status"] == "exported" for record in exporter.records))


class FakeSFTP:
    def __init__(self, remote_artifacts: PurePosixPath, result_data: bytes, derived_data: bytes, derived_remote_size: int):
        self.remote_artifacts = remote_artifacts
        self.files = {
            str(remote_artifacts / "result.json"): result_data,
            str(remote_artifacts / "derived" / "derived-000001.bin"): derived_data,
        }
        self.derived_remote_size = derived_remote_size

    def listdir_attr(self, path: str):
        if path == str(self.remote_artifacts):
            return [
                SimpleNamespace(filename="result.json", st_mode=stat.S_IFREG | 0o644, st_size=len(self.files[str(self.remote_artifacts / "result.json")])),
                SimpleNamespace(filename="derived", st_mode=stat.S_IFDIR | 0o755, st_size=0),
            ]
        if path == str(self.remote_artifacts / "derived"):
            return [SimpleNamespace(filename="derived-000001.bin", st_mode=stat.S_IFREG | 0o444, st_size=self.derived_remote_size)]
        raise IOError(path)

    def stat(self, path: str):
        raise IOError(path)

    def get(self, remote: str, local: str):
        Path(local).write_bytes(self.files[remote])

    def close(self):
        pass


class FakeConnection:
    def __init__(self, sftp: FakeSFTP):
        self.fake_sftp = sftp

    def sftp(self):
        return self.fake_sftp


class ArchiveDownloadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="malre-archive-download-test-")
        self.root = Path(self.temporary.name)

    def tearDown(self) -> None:
        for path in self.root.rglob("*"):
            if path.is_file():
                try:
                    path.chmod(stat.S_IWRITE)
                except OSError:
                    pass
        self.temporary.cleanup()

    def test_derived_subdirectory_download_allows_144_mib_within_fixed_budget(self):
        run_id = "20261207T000000000000Z"
        remote_run = PurePosixPath("/var/tmp/malre-runs") / run_id
        remote_artifacts = remote_run / "artifacts"
        derived_data = synthetic_pe(b"downloaded read-only fixture")
        derived_sha256 = hashlib.sha256(derived_data).hexdigest()
        remote_size = 144 * 1024 * 1024
        remote_result = {
            "status": "completed",
            "derived_members": [{
                "source_path": "setup.exe",
                "source_sha256": "b" * 64,
                "output_path": "derived/derived-000001.bin",
                "kind": "pe",
                "sha256": derived_sha256,
                "size": remote_size,
                "file_type": "PE32 executable",
                "status": "exported",
                "error": None,
            }],
            "artifacts": [{
                "name": "derived/derived-000001.bin",
                "kind": "derived_pe",
                "sha256": derived_sha256,
                "size": remote_size,
            }],
        }
        result_data = (json.dumps(remote_result) + "\n").encode("utf-8")
        sftp = FakeSFTP(remote_artifacts, result_data, derived_data, remote_size)
        case_dir = self.root / "case"
        output_dir = case_dir / "artifacts" / "static" / "archive" / run_id

        result = _download_archive_run(FakeConnection(sftp), remote_run, output_dir, case_dir)

        local = output_dir.parent / "derived" / "derived-000001.bin"
        self.assertTrue(local.is_file())
        self.assertEqual(local.read_bytes(), derived_data)
        self.assertEqual(stat.S_IMODE(local.stat().st_mode) & 0o222, 0)
        self.assertTrue(result["derived_members"][0]["downloaded"])
        self.assertEqual(result["derived_members"][0]["local_sha256"], derived_sha256)
        self.assertEqual(result["download_budget"]["max_file_mib"], 256)
        self.assertEqual(result["download_budget"]["max_total_mib"], 512)
        self.assertGreaterEqual(result["download_budget"]["downloaded_bytes"], remote_size)
        self.assertFalse(any(item["name"] == "derived/derived-000001.bin" for item in result["download_skipped"]))
    def test_custom_recursive_derived_root_is_run_scoped(self):
        run_id = "20261208T000000000000Z"
        remote_run = PurePosixPath("/var/tmp/malre-runs") / run_id
        remote_artifacts = remote_run / "artifacts"
        derived_data = synthetic_pe(b"run scoped recursive fixture")
        digest = hashlib.sha256(derived_data).hexdigest()
        remote_result = {
            "status": "completed",
            "derived_members": [{
                "source_path": "member", "source_sha256": "b" * 64,
                "output_path": "derived/derived-000001.bin", "kind": "recursive_derived",
                "sha256": digest, "size": len(derived_data), "status": "exported",
            }],
            "artifacts": [],
        }
        sftp = FakeSFTP(remote_artifacts, (json.dumps(remote_result) + "\n").encode(), derived_data, len(derived_data))
        case_dir = self.root / "case"
        output_dir = case_dir / "recursive" / run_id
        custom_root = output_dir / "derived"
        result = _download_archive_run(FakeConnection(sftp), remote_run, output_dir, case_dir, custom_root)
        self.assertTrue((custom_root / "derived-000001.bin").is_file())
        self.assertFalse((output_dir.parent / "derived" / "derived-000001.bin").exists())
        self.assertTrue(result["derived_members"][0]["downloaded"])
        self.assertIn(run_id, result["derived_members"][0]["local_path"])

    def test_optional_derived_download_error_preserves_metadata(self):
        run_id = "20261209T000000000000Z"
        remote_run = PurePosixPath("/var/tmp/malre-runs") / run_id
        remote_artifacts = remote_run / "artifacts"
        digest = "a" * 64
        remote_result = {
            "status": "completed",
            "derived_members": [{
                "source_path": "tmp/miner.txt", "source_sha256": "b" * 64,
                "output_path": "derived/derived-000001.bin", "kind": "recursive_derived",
                "sha256": digest, "size": 42, "status": "exported",
            }],
            "artifacts": [],
        }

        class FailingDerivedSFTP(FakeSFTP):
            def get(self, remote: str, local: str):
                if remote.endswith("derived-000001.bin"):
                    raise OSError(22, "Invalid argument")
                super().get(remote, local)

        sftp = FailingDerivedSFTP(remote_artifacts, (json.dumps(remote_result) + "\n").encode(), b"x" * 42, 42)
        case_dir = self.root / "case"
        output_dir = case_dir / "recursive" / run_id
        result = _download_archive_run(FakeConnection(sftp), remote_run, output_dir, case_dir, output_dir / "derived")
        self.assertEqual(result["status"], "completed")
        self.assertFalse(result["derived_members"][0]["downloaded"])
        self.assertEqual(result["download_skipped"][0]["reason"], "download_error")
        self.assertFalse((output_dir / "derived" / "derived-000001.bin.part").exists())

    def test_derived_download_uses_short_path_for_windows(self):
        calls = []

        class RecordingSFTP:
            def get(self, remote, local):
                calls.append((remote, local))

        derived_root = self.root / "short" / "derived"
        adapter = _ArchiveArtifactSFTP(RecordingSFTP(), PurePosixPath("/var/tmp/malre-runs/run/artifacts"), derived_root)
        long_local = self.root / ("x" * 180) / "archive" / "derived" / "derived-000001.bin.part"
        mapped = adapter.map_local_path(str(long_local))
        adapter.get("/var/tmp/malre-runs/run/artifacts/derived/derived-000001.bin", mapped)
        self.assertEqual(calls[0][0], "/var/tmp/malre-runs/run/artifacts/derived/derived-000001.bin")
        self.assertEqual(Path(calls[0][1]), derived_root / "derived-000001.bin.part")
        self.assertLess(len(str(calls[0][1])), len(str(long_local)))


if __name__ == "__main__":
    unittest.main()

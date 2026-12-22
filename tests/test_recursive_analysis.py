from __future__ import annotations

import base64
import gzip
import hashlib
import io
import json
from pathlib import Path
import stat
import struct
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import zlib

import _helpers  # noqa: F401
from malware_harness.assets import recursive_runner
from malware_harness.filetypes import detect_file_type
from _helpers import WorkspaceTestCase
from malware_harness.recursive import learned_library_path, run_recursive_analysis, strategy_library
from malware_harness.strategies import load_library, record_learned_strategy, strategy_matches, validate_strategy
from malware_harness.util import HarnessError


def synthetic_pe(marker: bytes = b"recursive fixture") -> bytes:
    data = bytearray(512)
    data[:2] = b"MZ"
    data[0x3C:0x40] = (0x80).to_bytes(4, "little")
    data[0x80:0x84] = b"PE\0\0"
    data[0x84:0x86] = (0x14C).to_bytes(2, "little")
    data.extend(marker)
    return bytes(data)


def make_zip(members: dict[str, bytes]) -> bytes:
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    return output.getvalue()


def _zipcrypt(data: bytes, password: bytes, crc: int) -> bytes:
    table = []
    for value in range(256):
        current = value
        for _ in range(8):
            current = (current >> 1) ^ (0xEDB88320 if current & 1 else 0)
        table.append(current)

    def crc_byte(current: int, byte: int) -> int:
        return (current >> 8) ^ table[(current ^ byte) & 0xFF]

    keys = [0x12345678, 0x23456789, 0x34567890]

    def update(byte: int) -> None:
        keys[0] = crc_byte(keys[0], byte)
        keys[1] = ((keys[1] + (keys[0] & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        keys[2] = crc_byte(keys[2], (keys[1] >> 24) & 0xFF)

    for byte in password:
        update(byte)
    plaintext = bytes(range(11)) + bytes([(crc >> 24) & 0xFF]) + data
    encrypted = bytearray()
    for byte in plaintext:
        temporary = (keys[2] | 2) & 0xFFFF
        encrypted.append(byte ^ (((temporary * (temporary ^ 1)) >> 8) & 0xFF))
        update(byte)
    return bytes(encrypted)


def make_encrypted_stored_zip(name: str, data: bytes, password: bytes = b"infected") -> bytes:
    filename = name.encode("utf-8")
    crc = zlib.crc32(data) & 0xFFFFFFFF
    encrypted = _zipcrypt(data, password, crc)
    local = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 1, 0, 0, 0, crc, len(encrypted), len(data), len(filename), 0) + filename + encrypted
    central = struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 1, 0, 0, 0, crc, len(encrypted), len(data), len(filename), 0, 0, 0, 0, 0, 0) + filename
    end = struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1, len(central), len(local), 0)
    return local + central + end


class RecursiveAnalysisTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="marlen-recursive-test-")
        self.root = Path(self.temporary.name)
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

    def analyze(self, data: bytes, name: str = "sample.bin", *, library=None, candidate=None, root_name=None):
        source = self.root / name
        source.write_bytes(data)
        analyzer = recursive_runner.Analyzer(source, self.artifacts, library or {"schema_version": 1, "strategies": []}, candidate, root_name=root_name)
        analyzer.started = recursive_runner.utc_now()
        with patch.object(recursive_runner.shutil, "which", return_value=None):
            result = analyzer.run()
        return result

    def test_recursive_zip_ooxml_macro_external_relationship_and_browser_script(self):
        ole = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"vbaProject AutoOpen Document_Open" + b"\0" * 64
        document = make_zip({
            "[Content_Types].xml": b"<Types/>",
            "word/vbaProject.bin": ole,
            "word/_rels/document.xml.rels": b'<Relationships><Relationship Target="https://example.invalid/payload" TargetMode="External"/></Relationships>',
            "word/embeddings/object.bin": synthetic_pe(),
        })
        script = b'<html><script>eval(atob("QQ==")); fetch("https://example.invalid/a"); new ActiveXObject("WScript.Shell");</script>'
        result = self.analyze(make_zip({"docs/invoice.docm": document, "script.js": script}), "bundle.zip")
        kinds = {node["file_type"]["kind"] for node in result["nodes"]}
        self.assertTrue({"zip", "ooxml", "ole", "pe", "javascript"}.issubset(kinds))
        ooxml = next(node for node in result["nodes"] if node["file_type"]["kind"] == "ooxml")
        self.assertEqual(ooxml["analysis"]["macros"], ["word/vbaProject.bin"])
        self.assertIn("https[://]example[.]invalid/payload", str(ooxml["analysis"]["external_relationships"]))
        script_node = next(node for node in result["nodes"] if node["name"] == "script.js")
        self.assertIn("dynamic_code_execution", script_node["analysis"]["feature_counts"])
        self.assertIn("network", script_node["analysis"]["feature_counts"])
        self.assertFalse(result["member_execution"])
        derived = [node for node in result["nodes"] if node.get("output_path")]
        self.assertTrue(derived)
        for node in derived:
            path = self.artifacts / node["output_path"]
            self.assertEqual(stat.S_IMODE(path.stat().st_mode) & 0o222, 0)

    def test_encrypted_zip_gzip_tar_reaches_script_payload(self):
        script = b"#!/bin/sh\necho synthetic-recursive-fixture\n"
        tar_buffer = io.BytesIO()
        with tarfile.open(fileobj=tar_buffer, mode="w") as archive:
            info = tarfile.TarInfo("tmp/miner.txt")
            info.size = len(script)
            archive.addfile(info, io.BytesIO(script))
        compressed = gzip.compress(tar_buffer.getvalue())
        packed = make_encrypted_stored_zip("miner", compressed)
        with zipfile.ZipFile(io.BytesIO(packed)) as archive:
            self.assertEqual(archive.read("miner", pwd=b"infected"), compressed)
        result = self.analyze(packed, "miner.zip")
        self.assertEqual(result["nodes"][0]["analysis"]["decrypted"], ["miner"])
        payload = next(node for node in result["nodes"] if node["name"] == "tmp/miner.txt")
        self.assertEqual(payload["sha256"], hashlib.sha256(script).hexdigest())
        self.assertEqual(payload["sha1"], hashlib.sha1(script).hexdigest())
        self.assertEqual(payload["md5"], hashlib.md5(script).hexdigest())
        self.assertEqual(payload["file_type"]["kind"], "script")
        self.assertTrue({"zip", "gzip", "tar"}.issubset({node["file_type"]["kind"] for node in result["nodes"]}))
        self.assertFalse(result["member_execution"])

    def test_original_name_selects_ooxml_worker_for_remote_sample_bin(self):
        document = make_zip({
            "[Content_Types].xml": b"<Types/>",
            "word/vbaProject.bin": b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"AutoOpen",
        })
        result = self.analyze(document, "sample.bin", root_name="invoice.docm")
        self.assertEqual(result["nodes"][0]["name"], "invoice.docm")
        self.assertEqual(result["nodes"][0]["file_type"]["kind"], "ooxml")
        self.assertEqual(result["nodes"][0]["analysis"]["macros"], ["word/vbaProject.bin"])

    def test_automatic_single_byte_xor_recovers_pe(self):
        payload = synthetic_pe()
        encoded = bytes(byte ^ 0x5A for byte in payload)
        result = self.analyze(encoded)
        child = next(node for node in result["nodes"] if node["parent_id"] == result["nodes"][0]["node_id"])
        self.assertEqual(child["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(child["file_type"]["kind"], "pe")
        self.assertEqual(child["source"], "automatic_single_byte_xor")

    def test_seven_zip_prefers_7zz_and_preserves_extraction_errors(self):
        source = self.root / "encrypted.rar"
        source.write_bytes(b"Rar!\x1a\x07\x01\x00" + b"synthetic-rar-fixture")
        analyzer = recursive_runner.Analyzer(source, self.artifacts, {"schema_version": 1, "strategies": []}, None)
        analyzer.started = recursive_runner.utc_now()
        commands = []

        def fake_run(command, **_kwargs):
            commands.append(command)
            if command[1] == "l":
                return {"available": True, "tool": command[0], "returncode": 0, "stdout": "Size = 4\n", "stderr": "", "truncated": False}
            return {"available": True, "tool": command[0], "returncode": 2, "stdout": "", "stderr": "ERROR: Unsupported Method", "truncated": False}

        with (
            patch.object(recursive_runner.shutil, "which", side_effect=lambda name: "/usr/bin/7zz" if name == "7zz" else None),
            patch.object(recursive_runner.Analyzer, "_run_tool", side_effect=fake_run),
        ):
            result = analyzer.run()
        self.assertTrue(all(command[0] == "/usr/bin/7zz" for command in commands))
        self.assertTrue(all("-pinfected" in command for command in commands))
        self.assertEqual(result["status"], "completed_with_errors")
        self.assertEqual(result["nodes"][0]["status"], "analysis_error")
        self.assertEqual(result["analysis_errors"][0]["error"], "ERROR: Unsupported Method")

    def test_zip_unsupported_method_falls_back_to_seven_zip(self):
        payload = b"#!/bin/sh\necho synthetic-recursive-fixture\n"
        source = self.root / "aes.zip"
        source.write_bytes(make_zip({"miner.sh": payload}))
        analyzer = recursive_runner.Analyzer(source, self.artifacts, {"schema_version": 1, "strategies": []}, None)
        analyzer.started = recursive_runner.utc_now()

        def fake_seven_zip(node):
            analyzer._add_child(node, payload, "miner.sh", "7z_member")
            return {"tools": []}

        with (
            patch.object(recursive_runner, "read_zip_member", side_effect=NotImplementedError("That compression method is not supported")),
            patch.object(recursive_runner.shutil, "which", side_effect=lambda name: "/usr/bin/7zz" if name == "7zz" else None),
            patch.object(recursive_runner.Analyzer, "_seven_zip", side_effect=fake_seven_zip),
        ):
            result = analyzer.run()
        root = result["nodes"][0]
        self.assertTrue(root["analysis"]["seven_zip_fallback"])
        self.assertEqual(root["analysis"]["errors"][0]["reason"], "NotImplementedError: That compression method is not supported")
        child = next(node for node in result["nodes"] if node["parent_id"] == root["node_id"])
        self.assertEqual(child["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(child["source"], "7z_member")

    def test_high_entropy_pe_without_output_requests_strategy(self):
        data = bytearray(bytes(range(256)) * 16)
        data[:2] = b"MZ"
        data[0x3C:0x40] = (0x80).to_bytes(4, "little")
        data[0x80:0x84] = b"PE\0\0"
        data[0x84:0x86] = (0x14C).to_bytes(2, "little")
        result = self.analyze(bytes(data), "packed.exe")
        self.assertEqual(result["nodes"][0]["status"], "needs_strategy")
        self.assertTrue(result["nodes"][0]["analysis"]["strategy_recommended"])
        self.assertEqual(result["unpack_required"][0]["sha256"], result["nodes"][0]["sha256"])

    def test_png_trailing_data_becomes_a_node(self):
        png = b"\x89PNG\r\n\x1a\n" + (0).to_bytes(4, "big") + b"IEND" + b"\xae\x42\x60\x82"
        pdf = b"%PDF-1.7\n/JavaScript /OpenAction\n%%EOF"
        result = self.analyze(png + pdf, "image.png")
        self.assertTrue(any(node["file_type"]["kind"] == "pdf" for node in result["nodes"]))

    def test_base64_document_becomes_a_node(self):
        pdf = b"%PDF-1.7\n/JavaScript /OpenAction\n%%EOF"
        result = self.analyze(base64.b64encode(pdf), "encoded.txt")
        self.assertTrue(any(node["file_type"]["kind"] == "pdf" and node["source"] == "automatic_base64" for node in result["nodes"]))

    def test_declarative_candidate_has_validated_success(self):
        pdf = b"%PDF-1.4\n/JS\n%%EOF"
        packed = b"JUNK" + zlib.compress(pdf)
        candidate = {
            "strategy_id": "candidate-zlib-pdf",
            "match": {"kind": "data", "magic_prefix": packed[:2].hex()},
            "operations": [{"op": "slice", "offset": 4, "size": len(packed) - 4}, {"op": "zlib"}],
            "validation": {"kind_in": ["pdf"], "magic_prefix": pdf[:4].hex(), "sha256": hashlib.sha256(pdf).hexdigest()},
        }
        candidate = validate_strategy(candidate, require_id=True)
        result = self.analyze(packed, candidate=candidate)
        self.assertTrue(result["candidate_successes"])
        self.assertEqual(result["candidate_successes"][0]["output_sha256"], hashlib.sha256(pdf).hexdigest())
        self.assertTrue(any(node["strategy_id"] == "candidate-zlib-pdf" for node in result["nodes"]))

    def test_rc4_known_vector_and_gzip_primitive(self):
        ciphertext = bytes.fromhex("bbf316e8d940af0ad3")
        plaintext = recursive_runner.apply_operations(ciphertext, [{"op": "rc4", "key_hex": b"Key".hex()}])
        self.assertEqual(plaintext, b"Plaintext")
        pdf = b"%PDF-1.4\n%%EOF"
        decoded = recursive_runner.apply_operations(gzip.compress(pdf), [{"op": "gzip"}])
        self.assertEqual(decoded, pdf)

    def test_strategy_schema_rejects_code_and_learning_is_structural(self):
        with self.assertRaises(HarnessError):
            validate_strategy({"operations": [{"op": "python", "source": "print(1)"}], "validation": {"kind_in": ["pe"]}})
        with self.assertRaises(HarnessError):
            validate_strategy({"operations": [{"op": "lzma", "format": "raw"}], "validation": {"kind_in": ["pe"]}})
        candidate = {
            "name": "synthetic XOR learning",
            "match": {"kind": "data", "magic_prefix": "1700", "min_size": 8},
            "operations": [{"op": "xor", "key_hex": "5a"}],
            "validation": {"kind_in": ["pe"], "magic_prefix": "4d5a"},
        }
        path = self.root / "config" / "unpack-strategies.local.json"
        learned = record_learned_strategy(path, candidate, sample_sha256="a" * 64)
        library = load_library(path)
        self.assertEqual(library["strategies"][0]["strategy_id"], learned["strategy_id"])
        node = {"sha256": "b" * 64, "size": 512, "file_type": detect_file_type(bytes(byte ^ 0x5A for byte in synthetic_pe()), "x.bin")}
        self.assertTrue(strategy_matches(learned, node))
        raw = path.read_text(encoding="utf-8")
        self.assertNotIn("print(1)", raw)


class _UploadWriter(io.BytesIO):
    def __init__(self, files, name):
        super().__init__()
        self.files = files
        self.name = name

    def close(self):
        self.files[self.name] = self.getvalue()
        super().close()


class _FakeSFTP:
    def __init__(self):
        self.files = {}

    def open(self, name, mode):
        assert mode == "w"
        return _UploadWriter(self.files, name)

    def chmod(self, *args):
        return None

    def put(self, source, destination):
        self.files[destination] = Path(source).read_bytes()

    def close(self):
        return None


class _FakeConnection:
    def __init__(self, sample_sha256):
        self.sample_sha256 = sample_sha256
        self.sftp_client = _FakeSFTP()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return None

    def sftp(self):
        return self.sftp_client

    def mkdirs(self, *args):
        return None

    def exec(self, command, **kwargs):
        if command.startswith("sha256sum"):
            return {"returncode": 0, "stdout": self.sample_sha256 + "  sample.bin", "stderr": ""}
        if command == "id -u malre-sandbox":
            return {"returncode": 0, "stdout": "1000\n", "stderr": ""}
        return {"returncode": 0, "stdout": "", "stderr": ""}


class RecursiveOrchestrationTests(WorkspaceTestCase):
    def test_successful_candidate_is_saved_to_local_library_and_registered(self):
        case_dir = self.create_case("CASE-LEARN")
        sample, _ = self.intake_fixture("CASE-LEARN")
        output_sha256 = "c" * 64
        candidate = {
            "strategy_id": "candidate-learning",
            "match": {"kind": "data", "magic_prefix": "1700"},
            "operations": [{"op": "xor", "key_hex": "5a"}],
            "validation": {"kind_in": ["pe"], "magic_prefix": "4d5a"},
        }
        connection = _FakeConnection(sample["sha256"])

        def fake_download(connection, remote_run, output_dir, case_dir, derived_root=None):
            self.assertEqual(derived_root, output_dir / "derived")
            output_dir.mkdir(parents=True, exist_ok=True)
            return {
                "status": "completed",
                "root_sha256": sample["sha256"],
                "nodes": [
                    {"node_id": "n0000", "sha256": sample["sha256"], "file_type": {"kind": "data"}},
                    {"node_id": "n0001", "sha256": output_sha256, "file_type": {"kind": "pe"}, "output_path": "derived/derived-000001.bin"},
                ],
                "edges": [],
                "derived_members": [],
                "candidate_successes": [{"output_sha256": output_sha256}],
                "strategy_attempts": [],
                "unpack_required": [],
                "node_count": 2,
                "edge_count": 0,
            }

        import malware_harness.recursive as orchestration
        with patch.object(orchestration, "RemnuxSSH", return_value=connection), patch.object(orchestration, "_download_archive_run", side_effect=fake_download), patch.object(orchestration, "_cleanup_remote", return_value=True):
            result = run_recursive_analysis(self.workspace, "CASE-LEARN", sample["sha256"], candidate=candidate)

        self.assertEqual(result["learned_strategy"]["strategy_id"], "candidate-learning")
        library_path = learned_library_path(self.workspace)
        self.assertTrue(library_path.is_file())
        self.assertEqual(load_library(library_path)["strategies"][0]["trust"], "learned_declarative")
        self.assertTrue(any(item["strategy_id"] == "candidate-learning" for item in strategy_library(self.workspace)["strategies"]))
        manifest = json.loads(case_dir.joinpath("case.json").read_text(encoding="utf-8"))
        analysis = manifest["samples"][0]["analyses"]["recursive_analysis"]
        self.assertEqual(analysis["status"], "completed")
        self.assertEqual(analysis["node_count"], 2)
        self.assertEqual(analysis["learned_strategy"], "candidate-learning")
        self.assertTrue(any(name.endswith("/candidate.json") for name in connection.sftp_client.files))
        uploaded_config = json.loads(next(value for name, value in connection.sftp_client.files.items() if name.endswith("/config.json")))
        self.assertEqual(uploaded_config["original_name"], "benign-fixture.txt")

    def test_yara_package_is_uploaded_and_summary_is_registered(self):
        case_dir = self.create_case("CASE-YARA")
        sample, _ = self.intake_fixture("CASE-YARA")
        connection = _FakeConnection(sample["sha256"])

        def fake_download(connection, remote_run, output_dir, case_dir, derived_root=None):
            output_dir.mkdir(parents=True, exist_ok=True)
            return {
                "status": "completed",
                "root_sha256": sample["sha256"],
                "nodes": [{
                    "node_id": "n0000",
                    "sha256": sample["sha256"],
                    "file_type": {"kind": "powershell"},
                    "analysis": {"yara": {"status": "matched", "match_count": 1, "matches": [{"namespace": "marlen", "rule": "MARLEN_Test", "tags": [], "strings": []}]}},
                }],
                "edges": [],
                "derived_members": [],
                "candidate_successes": [],
                "strategy_attempts": [],
                "unpack_required": [],
                "node_count": 1,
                "edge_count": 0,
                "yara": {
                    "enabled": True,
                    "status": "completed",
                    "policy": "unpacked_content_only",
                    "ruleset_sha256": "a" * 64,
                    "scanned_nodes": 1,
                    "skipped_archive_nodes": 0,
                    "match_count": 1,
                    "matched_rules": [{
                        "namespace": "marlen",
                        "rule": "MARLEN_Test",
                        "tags": [],
                        "nodes": [{"node_id": "n0000", "name": "fixture", "sha256": sample["sha256"]}],
                    }],
                    "sources": [{"id": "marlen", "status": "compiled", "rule_files": 1}],
                },
            }

        import malware_harness.recursive as orchestration
        with patch.object(orchestration, "RemnuxSSH", return_value=connection), patch.object(orchestration, "_download_archive_run", side_effect=fake_download), patch.object(orchestration, "_cleanup_remote", return_value=True):
            result = run_recursive_analysis(self.workspace, "CASE-YARA", sample["sha256"])

        self.assertTrue(any(name.endswith("/yara-rules.tar.gz") for name in connection.sftp_client.files))
        uploaded_config = json.loads(next(value for name, value in connection.sftp_client.files.items() if name.endswith("/config.json")))
        self.assertTrue(uploaded_config["yara"]["enabled"])
        self.assertEqual(uploaded_config["yara"]["policy"], "unpacked_content_only")
        self.assertTrue(uploaded_config["yara"]["sources"])
        static_dir = case_dir / "artifacts" / "static" / sample["sha256"]
        summary = json.loads(static_dir.joinpath("yara-summary.json").read_text(encoding="utf-8"))
        self.assertEqual(summary["match_count"], 1)
        self.assertEqual(summary["matched_rules"][0]["rule"], "MARLEN_Test")
        self.assertEqual(summary["skipped_archive_nodes"], 0)
        recursive_summary = json.loads(static_dir.joinpath("recursive-summary.json").read_text(encoding="utf-8"))
        self.assertEqual(recursive_summary["yara"]["match_count"], 1)
        manifest = json.loads(case_dir.joinpath("case.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["samples"][0]["analyses"]["yara_analysis"]["match_count"], 1)
        self.assertEqual(result["yara"]["ruleset_sha256"], "a" * 64)


class FileTypeRoutingTests(unittest.TestCase):
    def test_document_and_browser_routes(self):
        self.assertEqual(detect_file_type(b"%PDF-1.7", "x.pdf")["worker"], "pdf")
        self.assertEqual(detect_file_type(b"{\\rtf1\\object}", "x.rtf")["worker"], "rtf")
        self.assertEqual(detect_file_type(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "x.doc")["worker"], "ole")
        self.assertEqual(detect_file_type(b"PK\x03\x04data", "x.docm")["worker"], "ooxml")
        self.assertEqual(detect_file_type(b"eval(document.name)", "x.js")["worker"], "browser_script")
        self.assertEqual(detect_file_type(b"<html><script>eval('x')</script>", "x.hta")["worker"], "browser_script")
        self.assertEqual(detect_file_type(b"Invoke-Expression $x", "x.ps1")["kind"], "powershell")


if __name__ == "__main__":
    unittest.main()

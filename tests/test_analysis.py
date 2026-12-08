from __future__ import annotations

import struct

from _helpers import WorkspaceTestCase
from malware_harness.analysis import classify_magic, extract_strings, parse_pe_basic, run_triage, shannon_entropy
from malware_harness.iocs import extract_candidates, run_ioc_extraction
from malware_harness.util import HarnessError, load_json


def synthetic_pe() -> bytes:
    data = bytearray(0x400)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x14C, 1, 1_700_000_000, 0, 0, 0xE0, 0x010F)
    optional = 0x98
    struct.pack_into("<H", data, optional, 0x10B)
    struct.pack_into("<I", data, optional + 16, 0x1000)
    struct.pack_into("<I", data, optional + 28, 0x400000)
    struct.pack_into("<H", data, optional + 68, 3)
    section = optional + 0xE0
    data[section : section + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, section + 8, 0x200, 0x1000, 0x200, 0x200)
    struct.pack_into("<I", data, section + 36, 0x60000020)
    data[0x200:] = bytes(range(256)) * 2
    return bytes(data)


class AnalysisUnitTests(WorkspaceTestCase):
    def test_entropy_and_magic(self):
        self.assertAlmostEqual(shannon_entropy(bytes(range(256))), 8.0)
        self.assertEqual(shannon_entropy(b""), 0.0)
        self.assertEqual(classify_magic(b"\x7fELFabcdef")["kind"], "elf")
        self.assertEqual(classify_magic(b"%PDF-1.7\n")["kind"], "pdf")
        self.assertEqual(classify_magic(synthetic_pe())["detail"], "PE32")

    def test_string_extraction_ascii_utf16_and_limits(self):
        data = b"abcd\0" + "unicode".encode("utf-16le") + b"\0efgh"
        result = extract_strings(data, min_length=4, max_strings=50)
        values = {record["value"] for record in result["records"]}
        self.assertIn("abcd", values)
        self.assertIn("unicode", values)
        self.assertIn("efgh", values)
        limited = extract_strings(b"aaaa\0bbbb\0cccc", min_length=4, max_strings=1)
        self.assertEqual(limited["retained_count"], 1)
        self.assertTrue(limited["truncated"])

    def test_basic_pe_parser(self):
        result = parse_pe_basic(synthetic_pe())
        self.assertIsNotNone(result)
        self.assertTrue(result["valid_pe_header"])
        self.assertEqual(result["machine_name"], "x86")
        self.assertEqual(result["format"], "PE32")
        self.assertEqual(result["entry_point_rva"], "0x1000")
        self.assertEqual(result["sections"][0]["name"], ".text")
        self.assertTrue(result["sections"][0]["raw_range_valid"])
        self.assertAlmostEqual(result["sections"][0]["entropy"], 8.0, places=3)

    def test_ioc_candidate_extraction_and_defanging(self):
        strings = extract_strings(self.fixture.read_bytes())
        records = extract_candidates(strings)
        keys = {(record["type"], record["value_normalized"]) for record in records}
        self.assertIn(("url", "https://example.com/path?q=1"), keys)
        self.assertIn(("domain", "example.com"), keys)
        self.assertIn(("domain", "utf16.example.net"), keys)
        self.assertIn(("ipv4", "8.8.8.8"), keys)
        self.assertIn(("email", "analyst@example.org"), keys)
        url = next(record for record in records if record["type"] == "url")
        self.assertTrue(url["value_defanged"].startswith("hxxps://"))
        self.assertIn("[.]", url["value_defanged"])
        self.assertTrue(all(record["observation_type"] == "static_artifact" for record in records))
        without_private = extract_candidates(strings, exclude_private_ip=True)
        ips = {record["value_normalized"] for record in without_private if record["type"] == "ipv4"}
        self.assertNotIn("10.20.30.40", ips)
        self.assertIn("8.8.8.8", ips)


class AnalysisWorkflowTests(WorkspaceTestCase):
    def test_triage_and_iocs_workflow(self):
        case_dir = self.create_case()
        sample, _ = self.intake_fixture()
        triage = run_triage(self.workspace, "CASE-TEST", sample["sha256"][:12], analyst="unit-test")
        self.assertEqual(triage["sample"]["sha256"], sample["sha256"])
        self.assertEqual(triage["analysis_mode"], "static_only_no_execution")
        output = case_dir / "artifacts" / "static" / sample["sha256"]
        self.assertTrue((output / "triage.json").is_file())
        self.assertTrue((output / "strings.json").is_file())
        self.assertTrue((output / "strings.txt").is_file())
        result = run_ioc_extraction(self.workspace, "CASE-TEST", sample["sha256"])
        self.assertGreater(result["candidate_count"], 0)
        self.assertTrue((output / "auto-iocs.json").is_file())
        self.assertTrue((output / "auto-iocs.csv").is_file())
        curated = load_json(case_dir / "iocs" / "iocs.json")
        self.assertEqual(curated["iocs"], [])
        manifest = load_json(case_dir / "case.json")
        self.assertIn("static_triage", manifest["samples"][0]["analyses"])
        self.assertIn("auto_iocs", manifest["samples"][0]["analyses"])

    def test_pe_triage_with_optional_pefile(self):
        self.fixture.write_bytes(synthetic_pe())
        case_dir = self.create_case()
        sample, _ = self.intake_fixture()
        result = run_triage(self.workspace, "CASE-TEST", sample["sha256"])
        self.assertTrue(result["pe"]["valid_pe_header"])
        self.assertEqual(result["pe"]["format"], "PE32")
        self.assertIn("available", result["pefile"])
        self.assertTrue((case_dir / "artifacts" / "static" / sample["sha256"] / "triage.json").is_file())

    def test_triage_refuses_modified_original(self):
        case_dir = self.create_case()
        sample, _ = self.intake_fixture()
        stored = case_dir / sample["stored_path"]
        stored.chmod(0o600)
        stored.write_bytes(b"changed")
        with self.assertRaises(HarnessError):
            run_triage(self.workspace, "CASE-TEST", sample["sha256"])

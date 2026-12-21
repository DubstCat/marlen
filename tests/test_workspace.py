from __future__ import annotations

import os
import stat
from unittest.mock import patch

from _helpers import PROJECT_ROOT, WorkspaceTestCase
from malware_harness.reporting import build_summary, case_status
from malware_harness.util import HarnessError, load_json
from malware_harness.workspace import Workspace


class WorkspaceTests(WorkspaceTestCase):
    def test_case_layout_and_templates(self):
        case_dir = self.create_case()
        for relative in (
            "case.json",
            "samples/original",
            "samples/working",
            "artifacts/static",
            "artifacts/dynamic/run-template.json",
            "samples/working/derived-sample-template.json",
            "evidence/evidence.csv",
            "evidence/timeline.csv",
            "iocs/iocs.json",
            "notes/notes.md",
            "report/report.md",
            "logs/events.jsonl",
        ):
            self.assertTrue((case_dir / relative).exists(), relative)
        self.assertIn("CASE-TEST", (case_dir / "report" / "report.md").read_text(encoding="utf-8"))
        self.assertNotIn("{{CASE_ID}}", (case_dir / "report" / "report.md").read_text(encoding="utf-8"))

    def test_application_resources_serve_empty_external_workspace(self):
        external_root = self.root / "empty-external-workspace"
        external_root.mkdir()
        with patch.dict(os.environ, {"MARLEN_APP_ROOT": str(PROJECT_ROOT)}):
            external = Workspace(external_root)
            case_dir = external.create_case("CASE-EXTERNAL", "External", "tester")
            self.assertIn("CASE-EXTERNAL", (case_dir / "report" / "report.md").read_text(encoding="utf-8"))
            self.assertEqual(external.resource_file("Отчёт.docx"), PROJECT_ROOT / "Отчёт.docx")
            custom = external_root / "templates" / "report.md"
            custom.parent.mkdir()
            custom.write_text("custom {{CASE_ID}}", encoding="utf-8")
            self.assertEqual(external.resource_file("templates/report.md"), custom.resolve())

    def test_invalid_or_duplicate_case_is_rejected(self):
        self.create_case()
        with self.assertRaises(HarnessError):
            self.create_case()
        for case_id in ("../escape", "bad/id", "", ".", "a" * 65):
            with self.subTest(case_id=case_id), self.assertRaises(HarnessError):
                self.workspace.create_case(case_id)

    def test_intake_preserves_source_and_is_idempotent(self):
        case_dir = self.create_case()
        before = self.fixture.read_bytes()
        sample, created = self.intake_fixture()
        self.assertTrue(created)
        self.assertEqual(self.fixture.read_bytes(), before)
        stored = case_dir / sample["stored_path"]
        self.assertEqual(stored.read_bytes(), before)
        self.assertEqual(stored.name, f"{sample['sha256']}.bin")
        self.assertEqual(sample["original_name"], self.fixture.name)
        self.assertEqual(sample["size"], len(before))
        self.assertEqual(len(sample["sha256"]), 64)
        self.assertFalse(stored.stat().st_mode & stat.S_IWRITE)
        duplicate, created_again = self.intake_fixture()
        self.assertFalse(created_again)
        self.assertEqual(duplicate["sha256"], sample["sha256"])
        self.assertEqual(len(load_json(case_dir / "case.json")["samples"]), 1)

    def test_resolve_prefix_and_status(self):
        self.create_case()
        intake, _ = self.intake_fixture()
        resolved, path, _, _ = self.workspace.resolve_sample("CASE-TEST", intake["sha256"][:12].upper())
        self.assertEqual(resolved["sha256"], intake["sha256"])
        self.assertTrue(path.is_file())
        status = case_status(self.workspace, "CASE-TEST")
        self.assertEqual(status["sample_count"], 1)
        with self.assertRaises(HarnessError):
            self.workspace.resolve_sample("CASE-TEST", "abcd")

    def test_verify_detects_modification(self):
        case_dir = self.create_case()
        sample, _ = self.intake_fixture()
        self.assertTrue(self.workspace.verify("CASE-TEST")["ok"])
        stored = case_dir / sample["stored_path"]
        stored.chmod(stat.S_IREAD | stat.S_IWRITE)
        with stored.open("ab") as handle:
            handle.write(b"tampered")
        result = self.workspace.verify("CASE-TEST")
        self.assertFalse(result["ok"])
        self.assertNotEqual(result["checks"][0]["sha256_actual"], sample["sha256"])

    def test_summary_does_not_overwrite_manual_report(self):
        case_dir = self.create_case()
        self.intake_fixture()
        manual = case_dir / "report" / "report.md"
        manual.write_text("MANUAL ANALYST CONTENT\n", encoding="utf-8")
        path, metadata = build_summary(self.workspace, "CASE-TEST")
        self.assertTrue(path.is_file())
        self.assertEqual(metadata["sample_count"], 1)
        self.assertEqual(manual.read_text(encoding="utf-8"), "MANUAL ANALYST CONTENT\n")
        self.assertIn("Автоматическая сводка", path.read_text(encoding="utf-8"))

    def test_set_status_is_logged(self):
        case_dir = self.create_case()
        manifest = self.workspace.set_status("CASE-TEST", "in_progress", analyst="unit-test", notes="analysis started")
        self.assertEqual(manifest["status"], "in_progress")
        self.assertEqual(load_json(case_dir / "case.json")["status"], "in_progress")
        events = (case_dir / "logs" / "events.jsonl").read_text(encoding="utf-8")
        self.assertIn("case_status_changed", events)
        with self.assertRaises(HarnessError):
            self.workspace.set_status("CASE-TEST", "unexpected")

    def test_list_cases_ignores_readme(self):
        (self.workspace.cases_dir).mkdir(parents=True, exist_ok=True)
        (self.workspace.cases_dir / "README.md").write_text("not a case", encoding="utf-8")
        self.create_case()
        records = self.workspace.list_cases()
        self.assertEqual([record["case_id"] for record in records], ["CASE-TEST"])

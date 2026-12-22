from __future__ import annotations

import hashlib
import os
import stat
from unittest.mock import patch

from _helpers import PROJECT_ROOT, WorkspaceTestCase
from malware_harness.reporting import build_summary, case_status
from malware_harness.util import HarnessError, load_json, write_json
from malware_harness.workspace import Workspace


class WorkspaceTests(WorkspaceTestCase):
    def register_derived_fixture(
        self,
        parent,
        *,
        report_name="recursive-analysis.json",
        data=b" harmless synthetic derived fixture\n",
        local_path=None,
        recorded_sha256=None,
        recorded_size=None,
    ):
        case_dir = self.workspace.case_path("CASE-TEST")
        if local_path is None:
            local_path = (
                f"artifacts/static/{parent['sha256']}/recursive/run/derived/derived-000001.bin"
                if report_name == "recursive-analysis.json"
                else f"artifacts/static/{parent['sha256']}/archive/derived/derived-000001.bin"
            )
        derived_path = (case_dir / local_path).resolve()
        derived_path.parent.mkdir(parents=True, exist_ok=True)
        derived_path.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        record = {
            "sha256": recorded_sha256 or digest,
            "size": len(data) if recorded_size is None else recorded_size,
            "local_path": local_path,
            "output_path": "derived/derived-000001.bin",
            "downloaded": True,
        }
        evidence_path = case_dir / "artifacts" / "static" / parent["sha256"] / report_name
        if report_name == "recursive-analysis.json":
            evidence = {
                "case_id": "CASE-TEST",
                "root_sha256": parent["sha256"],
                "nodes": [record],
                "derived_members": [],
            }
        else:
            evidence = {
                "case_id": "CASE-TEST",
                "sample_sha256": parent["sha256"],
                "derived_members": [record],
            }
        write_json(evidence_path, evidence)
        return record, derived_path, evidence_path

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

    def test_derived_resolution_is_opt_in_and_preserves_original_registry(self):
        self.create_case()
        parent, _ = self.intake_fixture()
        record, derived_path, _ = self.register_derived_fixture(parent)

        with self.assertRaises(HarnessError):
            self.workspace.resolve_sample("CASE-TEST", record["sha256"])
        resolved, path, _, manifest = self.workspace.resolve_sample(
            "CASE-TEST", record["sha256"][:16].upper(), allow_derived=True
        )

        self.assertEqual(path, derived_path)
        self.assertEqual(resolved["sha256"], record["sha256"])
        self.assertEqual(resolved["size"], record["size"])
        self.assertTrue(resolved["derived"])
        self.assertEqual(resolved["parent_sha256"], parent["sha256"])
        self.assertEqual(len(manifest["samples"]), 1)
        self.assertEqual(manifest["samples"][0]["sha256"], parent["sha256"])
        self.assertTrue(self.workspace.verify("CASE-TEST")["ok"])
        self.assertEqual(self.workspace.verify("CASE-TEST")["sample_count"], 1)

    def test_archive_derived_member_requires_downloaded_registration(self):
        self.create_case()
        parent, _ = self.intake_fixture()
        record, _, evidence_path = self.register_derived_fixture(parent, report_name="archive-analysis.json")
        resolved, _, _, _ = self.workspace.resolve_sample(
            "CASE-TEST", record["sha256"], allow_derived=True
        )
        self.assertEqual(resolved["parent_sha256"], parent["sha256"])

        evidence = load_json(evidence_path)
        evidence["derived_members"][0]["downloaded"] = False
        write_json(evidence_path, evidence)
        with self.assertRaises(HarnessError):
            self.workspace.resolve_sample("CASE-TEST", record["sha256"], allow_derived=True)

    def test_derived_resolution_rejects_hash_size_and_missing_mismatches(self):
        self.create_case()
        parent, _ = self.intake_fixture()
        record, derived_path, evidence_path = self.register_derived_fixture(
            parent, recorded_sha256="b" * 64
        )
        with self.assertRaises(HarnessError):
            self.workspace.resolve_sample("CASE-TEST", record["sha256"], allow_derived=True)

        record["sha256"] = hashlib.sha256(derived_path.read_bytes()).hexdigest()
        record["size"] += 1
        evidence = load_json(evidence_path)
        evidence["nodes"] = [record]
        write_json(evidence_path, evidence)
        with self.assertRaises(HarnessError):
            self.workspace.resolve_sample("CASE-TEST", record["sha256"], allow_derived=True)

        record["size"] -= 1
        evidence["nodes"] = [record]
        write_json(evidence_path, evidence)
        derived_path.unlink()
        with self.assertRaises(HarnessError):
            self.workspace.resolve_sample("CASE-TEST", record["sha256"], allow_derived=True)

    def test_derived_resolution_rejects_unsafe_and_outside_artifact_paths(self):
        self.create_case()
        parent, _ = self.intake_fixture()
        for local_path in ("samples/working/derived.bin", "../../outside-derived.bin"):
            with self.subTest(local_path=local_path):
                record, _, _ = self.register_derived_fixture(parent, local_path=local_path)
                with self.assertRaises(HarnessError):
                    self.workspace.resolve_sample("CASE-TEST", record["sha256"], allow_derived=True)

    def test_derived_resolution_rejects_ambiguous_artifact_references(self):
        self.create_case()
        parent, _ = self.intake_fixture()
        record, _, evidence_path = self.register_derived_fixture(parent)
        second_path = (
            self.workspace.case_path("CASE-TEST")
            / "artifacts"
            / "static"
            / parent["sha256"]
            / "recursive"
            / "run"
            / "derived"
            / "derived-000002.bin"
        )
        second_path.write_bytes(b" harmless synthetic derived fixture\n")
        second = {**record, "local_path": second_path.relative_to(self.workspace.case_path("CASE-TEST")).as_posix()}
        evidence = load_json(evidence_path)
        evidence["nodes"] = [record, second]
        write_json(evidence_path, evidence)

        with self.assertRaises(HarnessError):
            self.workspace.resolve_sample("CASE-TEST", record["sha256"], allow_derived=True)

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
        self.assertIn("Automatic Summary", path.read_text(encoding="utf-8"))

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

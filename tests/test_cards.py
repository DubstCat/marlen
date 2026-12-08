from __future__ import annotations

from pathlib import Path

from _helpers import WorkspaceTestCase
from malware_harness.analysis import run_triage
from malware_harness.cards import generate_sample_card
from malware_harness.iocs import run_ioc_extraction
from malware_harness.util import load_json, relative_posix, write_json


class SampleCardTests(WorkspaceTestCase):
    def test_unknown_card_uses_neutral_report_name(self):
        self.create_case()
        sample, _ = self.intake_fixture()
        result = generate_sample_card(self.workspace, "CASE-TEST", sample["sha256"], generate_pdf=False)
        self.assertEqual(result["card"]["verdict"], "unknown")
        self.assertTrue(result["paths"]["markdown"].endswith("Отчёт.md"))
        self.assertEqual(result["card"]["next_steps"], [])
        self.assertFalse((Path(result["output_dir"]) / "Карточка ВПО.pdf").exists())

    def test_malicious_card_generates_cyrillic_pdf_and_evidence(self):
        self.create_case()
        sample, _ = self.intake_fixture()
        run_triage(self.workspace, "CASE-TEST", sample["sha256"])
        run_ioc_extraction(self.workspace, "CASE-TEST", sample["sha256"])
        result = generate_sample_card(
            self.workspace,
            "CASE-TEST",
            sample["sha256"],
            verdict="malicious",
            confidence="high",
            analyst="unit-test",
            verdict_notes="Синтетический тест классификации, не реальная атрибуция.",
        )
        output = Path(result["output_dir"])
        pdf = output / "Карточка ВПО.pdf"
        markdown = output / "Карточка ВПО.md"
        metadata = output / "Карточка ВПО.json"
        docx = output / "Карточка ВПО.docx"
        self.assertTrue(docx.is_file())
        self.assertTrue(docx.read_bytes().startswith(b"PK"))
        self.assertIn("docx", result["paths"])
        self.assertTrue(pdf.is_file())
        self.assertTrue(pdf.read_bytes().startswith(b"%PDF"))
        self.assertGreater(pdf.stat().st_size, 1000)
        import fitz
        malicious_pdf = fitz.open(pdf)
        self.assertGreater(malicious_pdf[0].rect.width, malicious_pdf[0].rect.height)
        self.assertIn("Отчёт по файлу", markdown.read_text(encoding="utf-8"))
        self.assertNotIn("## Ограничения", markdown.read_text(encoding="utf-8"))
        self.assertNotIn("## Динамический анализ", markdown.read_text(encoding="utf-8"))
        from docx import Document
        malicious_document = Document(docx)
        self.assertEqual(len(malicious_document.tables), 6)
        self.assertIn("Отчёт по файлу", malicious_document.paragraphs[1].text)
        self.assertIn("benign-fixture.txt", malicious_document.paragraphs[1].text)
        card = load_json(metadata)
        self.assertEqual(card["verdict"], "malicious")
        self.assertEqual(card["confidence"], "high")
        self.assertTrue(card["static_analysis"]["available"])
        self.assertGreaterEqual(len(card["evidence"]), 2)
        self.assertFalse(card["dynamic_runs"])

    def test_dynamic_emulation_is_included_in_card(self):
        case_dir = self.create_case("CASE-DYNAMIC-CARD")
        sample, _ = self.intake_fixture("CASE-DYNAMIC-CARD")
        run_dir = case_dir / "artifacts" / "dynamic" / sample["sha256"] / "RUN-1"
        result_path = run_dir / "result.json"
        write_json(
            result_path,
            {
                "run_id": "RUN-1",
                "backend": "remnux-speakeasy",
                "status": "completed",
                "returncode": 0,
                "started_utc": "2026-01-01T00:00:00Z",
                "sample_executed": True,
                "execution_attempted": True,
                "isolation": {"status": "enforced"},
                "emulation": {
                    "report_present": True,
                    "entry_point_count": 1,
                    "api_call_count": 2,
                    "api_names_first_100": ["KERNEL32.CreateFileW", "WININET.HttpSendRequestW"],
                },
                "artifacts": [],
            },
        )
        manifest = load_json(case_dir / "case.json")
        manifest["samples"][0]["dynamic_runs"] = [
            {"run_id": "RUN-1", "result_path": relative_posix(result_path, case_dir)}
        ]
        self.workspace.save_case(case_dir, manifest)
        result = generate_sample_card(
            self.workspace,
            "CASE-DYNAMIC-CARD",
            sample["sha256"],
            verdict="suspicious",
            confidence="medium",
        )
        markdown = (Path(result["output_dir"]) / "Карточка ВПО.md").read_text(encoding="utf-8")
        self.assertIn("API calls: 2", markdown)
        self.assertIn("KERNEL32.CreateFileW", markdown)
        self.assertIn("enforced", markdown)
        self.assertTrue((Path(result["output_dir"]) / "Карточка ВПО.pdf").is_file())

    def test_legitimate_verdict_uses_report_name(self):
        self.create_case("CASE-LEGIT")
        sample, _ = self.intake_fixture("CASE-LEGIT")
        result = generate_sample_card(
            self.workspace,
            "CASE-LEGIT",
            sample["sha256"],
            verdict="legitimate",
            confidence="medium",
            generate_pdf=False,
        )
        self.assertTrue(result["paths"]["json"].endswith("Отчёт.json"))
        self.assertEqual(result["card"]["verdict"], "legitimate")
        from docx import Document
        benign_document = Document(Path(result["output_dir"]) / "Отчёт.docx")
        self.assertEqual(len(benign_document.tables), 1)
        self.assertEqual(len(benign_document.tables[0].rows), 5)
        self.assertEqual(benign_document.tables[0].rows[3].cells[1].text, sample["sha256"])
        self.assertEqual(benign_document.tables[0].rows[4].cells[1].text, "Не является вредоносным")

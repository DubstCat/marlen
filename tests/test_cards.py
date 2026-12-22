from __future__ import annotations

from pathlib import Path
import zipfile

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
            verdict_notes="Synthetic classification test, not a real-world attribution.",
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
        import pymupdf as fitz
        malicious_pdf = fitz.open(pdf)
        self.assertGreater(malicious_pdf[0].rect.width, malicious_pdf[0].rect.height)
        self.assertIn("File Report", markdown.read_text(encoding="utf-8"))
        self.assertNotIn("## Limitations", markdown.read_text(encoding="utf-8"))
        self.assertNotIn("## Dynamic Analysis", markdown.read_text(encoding="utf-8"))
        from docx import Document
        malicious_document = Document(docx)
        self.assertEqual(len(malicious_document.tables), 6)
        self.assertIn("File Report", malicious_document.paragraphs[1].text)
        self.assertIn("benign-fixture.txt", malicious_document.paragraphs[1].text)
        card = load_json(metadata)
        self.assertEqual(card["verdict"], "malicious")
        self.assertEqual(card["confidence"], "high")
        self.assertTrue(card["static_analysis"]["available"])
        self.assertGreaterEqual(len(card["evidence"]), 2)
        self.assertFalse(card["dynamic_runs"])

    def test_deep_analysis_fields_and_command_map_reach_report_outputs(self):
        case_dir = self.create_case("CASE-DEEP-CARD")
        sample, _ = self.intake_fixture("CASE-DEEP-CARD")
        static_dir = case_dir / "artifacts" / "static" / sample["sha256"]
        static_dir.mkdir(parents=True, exist_ok=True)
        write_json(static_dir / "deep-analysis.json", {
            "unpacker": "synthetic Inno decoder",
            "payload": "synthetic payload evidence",
            "collection": "synthetic keylogger collection",
            "network_signatures": "c2[.]example:443/",
            "network": "synthetic WebSocket session",
            "algorithm": "synthetic AES-CTR",
            "key_material": "00112233",
            "functions": {
                "command_handler_count": 2,
                "command_groups": {"files": ["FILES_FETCH", "FILES_UPLOAD"]},
            },
        })
        write_json(static_dir / "recursive-summary.json", {
            "status": "completed",
            "node_count": 1,
            "edge_count": 0,
            "nodes": [{
                "name": "synthetic.js",
                "sha256": "d" * 64,
                "size": 42,
                "status": "analyzed",
                "file_type": {"kind": "javascript"},
                "analysis": {"feature_counts": {"dynamic_code_execution": 1}},
            }],
            "unpack_required": [],
        })
        result = generate_sample_card(
            self.workspace,
            "CASE-DEEP-CARD",
            sample["sha256"],
            verdict="malicious",
            confidence="high",
            generate_pdf=False,
        )
        markdown = (Path(result["output_dir"]) / "Карточка ВПО.md").read_text(encoding="utf-8")
        self.assertIn("synthetic keylogger collection", markdown)
        self.assertIn("c2[.]example:443/", markdown)
        self.assertIn("FILES_FETCH, FILES_UPLOAD", markdown)
        self.assertIn("## Recursive Static Analysis", markdown)
        self.assertIn("synthetic.js", markdown)
        self.assertIn("dynamic_code_execution", markdown)
        from docx import Document
        document = Document(Path(result["output_dir"]) / "Карточка ВПО.docx")
        self.assertIn("synthetic keylogger collection", document.tables[2].rows[6].cells[1].text)
        self.assertIn("c2[.]example:443/", document.tables[4].rows[1].cells[1].text)
        self.assertIn("synthetic AES-CTR", document.tables[5].rows[4].cells[1].text)
        self.assertIn("synthetic.js", document.tables[2].rows[1].cells[1].text)

    def test_zip_card_reports_terminal_content_instead_of_container(self):
        case_dir = self.create_case("CASE-ZIP-CONTENT")
        sample, _ = self.intake_fixture("CASE-ZIP-CONTENT")
        static_dir = case_dir / "artifacts" / "static" / sample["sha256"]
        static_dir.mkdir(parents=True, exist_ok=True)
        write_json(static_dir / "archive-analysis.json", {
            "status": "completed",
            "members": [{"path": "miner", "size": 173314, "sha256": "a" * 64, "file_type": "gzip compressed data"}],
        })
        write_json(static_dir / "recursive-summary.json", {
            "status": "completed",
            "node_count": 4,
            "edge_count": 3,
            "nodes": [
                {"node_id": "n0", "depth": 0, "name": "miner.zip", "sha256": sample["sha256"], "size": 100, "file_type": {"kind": "zip", "detail": "ZIP-based container"}},
                {"node_id": "n1", "depth": 1, "name": "miner", "sha256": "a" * 64, "size": 90, "file_type": {"kind": "gzip", "detail": "gzip stream"}},
                {"node_id": "n2", "depth": 2, "name": "content.tar", "sha256": "b" * 64, "size": 80, "file_type": {"kind": "tar", "detail": "TAR archive"}},
                {"node_id": "n3", "depth": 3, "name": "tmp/miner.txt", "sha256": "c" * 64, "sha1": "d" * 40, "md5": "e" * 32, "size": 42, "entropy": 4.2, "source": "tar_member", "file_type": {"kind": "script", "detail": "POSIX shell script", "worker": "script"}, "status": "analyzed"},
            ],
            "edges": [], "unpack_required": [],
        })
        result = generate_sample_card(self.workspace, "CASE-ZIP-CONTENT", sample["sha256"], verdict="suspicious", confidence="high")
        card = result["card"]
        self.assertEqual(card["report_scope"], "archive_content")
        self.assertEqual(card["sample"]["original_name"], "tmp/miner.txt")
        self.assertEqual(card["sample"]["sha256"], "c" * 64)
        self.assertEqual(card["container"]["sha256"], sample["sha256"])
        self.assertEqual(card["static_analysis"]["file_type"], "POSIX shell script")
        markdown = (Path(result["output_dir"]) / "Карточка ВПО.md").read_text(encoding="utf-8")
        self.assertIn("tmp/miner.txt", markdown)
        self.assertIn("ZIP container", markdown)
        self.assertNotIn("Type:** ZIP-based container", markdown)
        from docx import Document
        document = Document(Path(result["output_dir"]) / "Карточка ВПО.docx")
        self.assertIn("tmp/miner.txt", document.paragraphs[1].text)
        manifest = load_json(case_dir / "case.json")
        self.assertEqual(manifest["samples"][0]["sha256"], sample["sha256"])

    def test_zip_card_with_multiple_contents_uses_summary(self):
        case_dir = self.create_case("CASE-ZIP-MULTI")
        sample, _ = self.intake_fixture("CASE-ZIP-MULTI")
        static_dir = case_dir / "artifacts" / "static" / sample["sha256"]
        static_dir.mkdir(parents=True, exist_ok=True)
        write_json(static_dir / "archive-analysis.json", {"status": "completed", "members": []})
        write_json(static_dir / "recursive-summary.json", {
            "status": "completed", "node_count": 3, "edge_count": 2,
            "nodes": [
                {"node_id": "n0", "depth": 0, "name": "bundle.zip", "sha256": sample["sha256"], "size": 100, "file_type": {"kind": "zip", "detail": "ZIP-based container"}},
                {"node_id": "n1", "depth": 1, "name": "one.sh", "sha256": "1" * 64, "size": 10, "source": "zip_member", "file_type": {"kind": "shell_script", "detail": "shell script", "worker": "script"}},
                {"node_id": "n2", "depth": 1, "name": "two.exe", "sha256": "2" * 64, "size": 20, "source": "zip_member", "file_type": {"kind": "pe", "detail": "PE executable", "worker": "native"}},
            ], "edges": [], "unpack_required": [],
        })
        result = generate_sample_card(self.workspace, "CASE-ZIP-MULTI", sample["sha256"], verdict="unknown", generate_pdf=False)
        card = result["card"]
        self.assertEqual(card["report_scope"], "archive_content")
        self.assertEqual(card["sample"]["sha256"], "")
        self.assertEqual(card["sample"]["size"], 30)
        self.assertEqual(len(card["content_objects"]), 2)
        self.assertIn("2 objects", card["static_analysis"]["file_type"])
        markdown = (Path(result["output_dir"]) / "Отчёт.md").read_text(encoding="utf-8")
        self.assertIn("one.sh", markdown)
        self.assertIn("two.exe", markdown)
        from docx import Document
        document = Document(Path(result["output_dir"]) / "Отчёт.docx")
        self.assertIn("Contents", document.tables[0].rows[1].cells[1].text)
        self.assertIn("JSON/Markdown", document.tables[0].rows[3].cells[1].text)

    def test_zip_card_falls_back_to_single_archive_member(self):
        case_dir = self.create_case("CASE-ZIP-FALLBACK")
        sample, _ = self.intake_fixture("CASE-ZIP-FALLBACK")
        static_dir = case_dir / "artifacts" / "static" / sample["sha256"]
        static_dir.mkdir(parents=True, exist_ok=True)
        write_json(static_dir / "archive-analysis.json", {
            "status": "completed",
            "members": [{"path": "payload.exe", "size": 50, "sha256": "f" * 64, "sha1": "1" * 40, "md5": "2" * 32, "file_type": "PE executable"}],
        })
        result = generate_sample_card(self.workspace, "CASE-ZIP-FALLBACK", sample["sha256"], verdict="unknown", generate_pdf=False)
        self.assertEqual(result["card"]["sample"]["original_name"], "payload.exe")
        self.assertEqual(result["card"]["sample"]["sha256"], "f" * 64)
        self.assertEqual(result["card"]["sample"]["sha1"], "1" * 40)
        self.assertEqual(result["card"]["sample"]["md5"], "2" * 32)
        self.assertEqual(result["card"]["static_analysis"]["file_type"], "PE executable")

    def test_ai_deep_analysis_populates_development_and_network(self):
        case_dir = self.create_case("CASE-AI-DEEP-CARD")
        sample, _ = self.intake_fixture("CASE-AI-DEEP-CARD")
        static_dir = case_dir / "artifacts" / "static" / sample["sha256"]
        static_dir.mkdir(parents=True, exist_ok=True)
        write_json(static_dir / "ai-analysis.json", {
            "result": {
                "deep_analysis": {
                    "payload": {"type": "PE32 .NET Framework 4.0 AnyCPU DLL, IL-only, ASP.NET System.Web.UI.Page"},
                    "addresses": {"HttpResponse_Write_il_offset": 102, "HttpResponse_End_il_offset": 108},
                },
            },
        })
        result = generate_sample_card(self.workspace, "CASE-AI-DEEP-CARD", sample["sha256"], verdict="malicious", confidence="high")
        card = result["card"]
        self.assertIn("ASP.NET System.Web.UI.Page", card["deep_analysis"]["payload"]["type"])
        markdown = (Path(result["output_dir"]) / "Карточка ВПО.md").read_text(encoding="utf-8")
        self.assertIn("Development tools:** ASP.NET", markdown)
        self.assertIn("Network interaction:**", markdown)
        self.assertIn("HttpResponse.Write", markdown)
        from docx import Document
        document = Document(Path(result["output_dir"]) / "Карточка ВПО.docx")
        development = document.tables[1].rows[2].cells[2].text
        network = document.tables[4].rows[2].cells[1].text
        self.assertIn("ASP.NET", development)
        self.assertIn(".NET Framework 4.0", development)
        self.assertIn("System.Web.UI.Page", development)
        self.assertIn("HttpResponse.Write", network)
        self.assertIn("Response.End", network)
        self.assertIn("static IL actions", network)

    def test_report_narrative_populates_every_template_section(self):
        case_dir = self.create_case("CASE-REPORT-NARRATIVE")
        sample, _ = self.intake_fixture("CASE-REPORT-NARRATIVE")
        static_dir = case_dir / "artifacts" / "static" / sample["sha256"]
        static_dir.mkdir(parents=True, exist_ok=True)
        write_json(static_dir / "ai-analysis.json", {
            "result": {"deep_analysis": {"payload": {"path": "payload.dll", "sha256": "a" * 64}}},
        })
        write_json(static_dir / "recursive-summary.json", {
            "status": "completed",
            "nodes": [{"name": "raw-container.txt", "size": 10, "file_type": {"kind": "text"}, "analysis": {}}],
        })
        narrative = {
            "sample_type": "Managed PE32 DLL (.NET Framework 4.0), ASP.NET page with fixed RCE",
            "development_tools": "ASP.NET / .NET Framework 4.0 / System.Web.UI.Page; source language not determined.",
            "base": "The static constructor creates WScript.Shell, executes an embedded command, and returns stdout through HttpResponse.Write.",
            "dependencies": "CreateObject and late binding of Exec/StdOut/ReadAll; Response.End terminates the response.",
            "persistence": "No autostart mechanisms were found in the analyzed IL.",
            "privileges": "No privilege escalation was found; the command would inherit the web server worker process privileges.",
            "loaders": "No intermediate loaders were found; activation is tied to ASP.NET class initialization.",
            "collection": "No independent data collection was found; only stdout from the embedded command is read.",
            "processes": "Expected IL-based chain: w3wp.exe → WScript.Shell.Exec → cmd.exe; not observed dynamically.",
            "filesystem": "No file creation, modification, or deletion was found in the analyzed IL.",
            "registry": "No registry operations were found in the analyzed IL.",
            "other": "Use of WScript.Shell within ASP.NET code is an indicator for investigation.",
            "network_signatures": "No external C2 servers, URLs, domains, or IP addresses were found in the IL.",
            "network_interaction": "No separate C2 was identified; output is returned in the HTTP response through HttpResponse.Write.",
            "anti_analysis": "No protections against execution in a controlled environment were found.",
            "obfuscation": "No clear obfuscation or packing was identified; entropy alone does not prove obfuscation.",
            "bypass": "No security control evasion methods were found in the analyzed IL.",
            "encryption": "No string encryption algorithms were found; the command is present in plaintext.",
            "_meta": {"engine": "unit-test"},
        }
        write_json(static_dir / "report-narrative.json", narrative)
        result = generate_sample_card(
            self.workspace,
            "CASE-REPORT-NARRATIVE",
            sample["sha256"],
            verdict="malicious",
            confidence="high",
            verdict_notes="A short verdict must not replace the substantive core functionality section.",
        )
        card = result["card"]
        self.assertEqual(card["deep_analysis"]["base"], narrative["base"])
        self.assertEqual(card["deep_analysis"]["payload"]["path"], "payload.dll")
        self.assertTrue(any(item["path"].endswith("report-narrative.json") for item in card["evidence"]))
        from docx import Document
        document = Document(Path(result["output_dir"]) / "Карточка ВПО.docx")
        self.assertIn(narrative["sample_type"], document.tables[1].rows[1].cells[2].text)
        self.assertEqual(document.tables[2].rows[1].cells[1].text, narrative["base"])
        self.assertNotIn("raw-container.txt", document.tables[2].rows[1].cells[1].text)
        self.assertEqual(document.tables[3].rows[6].cells[2].text, narrative["registry"])
        self.assertEqual(document.tables[3].rows[7].cells[2].text, narrative["other"])
        self.assertEqual(document.tables[4].rows[2].cells[1].text, narrative["network_interaction"])
        self.assertEqual(document.tables[5].rows[2].cells[1].text, narrative["obfuscation"])
        self.assertEqual(document.tables[5].rows[4].cells[1].text, narrative["encryption"])
        import pymupdf as fitz
        pdf = fitz.open(Path(result["output_dir"]) / "Карточка ВПО.pdf")
        text = "\n".join(page.get_text() for page in pdf)
        self.assertIn("WScript.Shell", text)
        self.assertIn("Analyst responsible", text)
        self.assertIn("Primary object", text)

    def test_neutral_reports_use_corporate_detailed_narrative(self):
        for verdict in ("legitimate", "unknown"):
            with self.subTest(verdict=verdict):
                case_id = "CASE-DETAILED-" + verdict.upper()
                case_dir = self.create_case(case_id)
                sample, _ = self.intake_fixture(case_id)
                static_dir = case_dir / "artifacts" / "static" / sample["sha256"]
                static_dir.mkdir(parents=True, exist_ok=True)
                narrative = {
                    "sample_type": "Synthetic text fixture, not an executable file.",
                    "development_tools": "Compiler not applicable; only text data is examined.",
                    "base": "Substantive core functionality section with verified fixture contents.",
                    "dependencies": "No third-party dependencies were found in the text.",
                    "persistence": "No persistence mechanisms were found in the text.",
                    "privileges": "No privilege escalation operations are within the scope of this review.",
                    "loaders": "No loaders were found in the text fixture.",
                    "collection": "The text fixture does not collect data.",
                    "processes": "No processes are created; dynamic analysis was not performed.",
                    "filesystem": "No file operations were found in the contents.",
                    "registry": "No registry operations were found in the contents.",
                    "other": "No additional active components were found.",
                    "network_signatures": "No confirmed network signatures.",
                    "network_interaction": "No network interaction was performed or observed.",
                    "anti_analysis": "No anti-analysis methods were found.",
                    "obfuscation": "No fixture obfuscation was applied.",
                    "bypass": "No security control evasion was found.",
                    "encryption": "No content encryption was applied.",
                    "_meta": {"engine": "unit-test", "verdict": verdict},
                }
                write_json(static_dir / "report-narrative.json", narrative)
                result = generate_sample_card(self.workspace, case_id, sample["sha256"], verdict=verdict, confidence="high")
                self.assertTrue(result["card"]["report_narrative_present"])
                self.assertTrue(result["paths"]["pdf"].endswith("Отчёт.pdf"))
                from docx import Document
                document = Document(Path(result["output_dir"]) / "Отчёт.docx")
                self.assertEqual(len(document.tables), 6)
                self.assertEqual(len(document.tables[0].rows), 3)
                header_runs = [
                    run
                    for row in document.tables[0].rows
                    for cell in (row.cells[1], row.cells[2])
                    for paragraph in cell.paragraphs
                    for run in paragraph.runs
                    if run.text.strip()
                ]
                self.assertTrue(header_runs)
                self.assertEqual({str(run.font.color.rgb) for run in header_runs}, {"1F4E79"})
                self.assertEqual({run.font.name for run in header_runs}, {"Times New Roman"})
                with zipfile.ZipFile(Path(result["output_dir"]) / "Отчёт.docx") as package:
                    self.assertIn("word/media/image1.png", package.namelist())
                document_text = "\n".join(paragraph.text for paragraph in document.paragraphs)
                document_text += "\n" + "\n".join(cell.text for table in document.tables[1:] for row in table.rows for cell in row.cells)
                self.assertIn(narrative["base"], document_text)
                self.assertIn(narrative["obfuscation"], document_text)
                import pymupdf as fitz
                pdf = fitz.open(Path(result["output_dir"]) / "Отчёт.pdf")
                self.assertGreaterEqual(len(pdf), 1)
                self.assertTrue(pdf[0].get_images(full=True))
                header_spans = [
                    span
                    for block in pdf[0].get_text("dict")["blocks"]
                    for line in block.get("lines", [])
                    for span in line.get("spans", [])
                    if any(marker in span["text"] for marker in ("Закрытое акционерное общество", "Closed Joint-Stock Company", "Дата:", "Date:"))
                ]
                self.assertTrue(header_spans)
                self.assertEqual({span["color"] for span in header_spans}, {0x1F4E79})
                text = "\n".join(page.get_text() for page in pdf)
                self.assertIn("Object type and verdict", text)
                self.assertIn(narrative["base"], text)
                self.assertNotIn("Malware type:", text)
                markdown = (Path(result["output_dir"]) / "Отчёт.md").read_text(encoding="utf-8")
                self.assertIn(narrative["base"], markdown)
                self.assertIn(narrative["encryption"], markdown)

    def test_empty_obfuscation_has_no_entropy_placeholder(self):
        case_dir = self.create_case("CASE-NO-EMPTY-ENTROPY")
        sample, _ = self.intake_fixture("CASE-NO-EMPTY-ENTROPY")
        static_dir = case_dir / "artifacts" / "static" / sample["sha256"]
        static_dir.mkdir(parents=True, exist_ok=True)
        write_json(static_dir / "report-narrative.json", {
            "sample_type": "Текстовый fixture",
            "base": "Предметное содержимое отчёта.",
            "obfuscation": "",
            "_meta": {"verdict": "legitimate"},
        })
        result = generate_sample_card(
            self.workspace,
            "CASE-NO-EMPTY-ENTROPY",
            sample["sha256"],
            verdict="legitimate",
            confidence="high",
        )
        import pymupdf as fitz
        pdf = fitz.open(Path(result["output_dir"]) / "Отчёт.pdf")
        self.assertNotIn("Энтропия", "\n".join(page.get_text() for page in pdf))
        from docx import Document
        document = Document(Path(result["output_dir"]) / "Отчёт.docx")
        self.assertNotIn("Энтропия", document.tables[5].rows[2].cells[1].text)

    def test_stale_narrative_verdict_is_not_applied(self):
        case_dir = self.create_case("CASE-STALE-NARRATIVE")
        sample, _ = self.intake_fixture("CASE-STALE-NARRATIVE")
        static_dir = case_dir / "artifacts" / "static" / sample["sha256"]
        static_dir.mkdir(parents=True, exist_ok=True)
        write_json(static_dir / "report-narrative.json", {"base": "stale", "_meta": {"verdict": "malicious"}})
        result = generate_sample_card(self.workspace, "CASE-STALE-NARRATIVE", sample["sha256"], verdict="legitimate")
        self.assertFalse(result["card"]["report_narrative_present"])
        self.assertNotIn("base", result["card"]["deep_analysis"])
        import pymupdf as fitz
        pdf = fitz.open(Path(result["output_dir"]) / "Отчёт.pdf")
        self.assertEqual(len(pdf), 1)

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
        self.assertEqual(benign_document.tables[0].rows[4].cells[1].text, "Not malicious")

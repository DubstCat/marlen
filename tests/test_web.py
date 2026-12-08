from __future__ import annotations

import http.client
import json
import time
from urllib.parse import quote

from _helpers import WorkspaceTestCase
from malware_harness.web import MalreWebServer


class WebInterfaceTests(WorkspaceTestCase):
    def setUp(self):
        super().setUp()
        self.server = MalreWebServer(self.workspace, host="127.0.0.1", port=0, token="unit-test-ui-token")
        self.server.start_background()

    def tearDown(self):
        self.server.close()
        super().tearDown()

    def request(self, method, path, *, body=None, token=True, headers=None):
        request_headers = dict(headers or {})
        if token:
            request_headers["X-Malre-Token"] = "unit-test-ui-token"
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode("utf-8")
            request_headers["Content-Type"] = "application/json"
        connection = http.client.HTTPConnection("127.0.0.1", self.server.port, timeout=30)
        connection.request(method, path, body=body, headers=request_headers)
        response = connection.getresponse()
        data = response.read()
        result = {
            "status": response.status,
            "headers": dict(response.getheaders()),
            "body": data,
        }
        connection.close()
        if data and result["headers"].get("Content-Type", "").startswith("application/json"):
            result["json"] = json.loads(data.decode("utf-8"))
        return result

    def post(self, path, payload):
        return self.request("POST", path, body=payload, headers={"Origin": f"http://127.0.0.1:{self.server.port}"})

    def create_case(self, case_id="CASE-WEB"):
        response = self.post("/api/cases", {"case_id": case_id, "title": "Web synthetic", "analyst": "unit-test"})
        self.assertEqual(response["status"], 201, response)
        return case_id

    def upload(self, case_id="CASE-WEB"):
        response = self.request(
            "POST",
            f"/api/cases/{case_id}/samples?filename={quote('benign fixture.txt')}",
            body=self.fixture.read_bytes(),
            headers={"Content-Type": "application/octet-stream", "Origin": f"http://127.0.0.1:{self.server.port}"},
        )
        self.assertEqual(response["status"], 201, response)
        return response["json"]["sample"]

    def wait_job(self, job_id):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            response = self.request("GET", f"/api/jobs/{job_id}")
            self.assertEqual(response["status"], 200)
            job = response["json"]
            if job["state"] in {"completed", "failed"}:
                return job
            time.sleep(0.05)
        self.fail("Job did not finish within 30 seconds")

    def test_static_assets_and_token_authentication(self):
        index = self.request("GET", "/", token=False)
        self.assertEqual(index["status"], 200)
        self.assertIn(b"MARLEN", index["body"])
        self.assertNotIn(b"HOST EXECUTION DISABLED", index["body"])
        self.assertNotIn(b"SHA-256 provenance", index["body"])
        self.assertNotIn("Локальный API".encode("utf-8"), index["body"])
        self.assertNotIn(b"new-case-id", index["body"])
        self.assertIn(b'data-route="analysis"', index["body"])
        self.assertIn(b'data-route="samples"', index["body"])
        self.assertIn(b'data-route="sandbox"', index["body"])
        self.assertNotIn(b'data-route="jobs"', index["body"])
        self.assertNotIn(b'nav-job-count', index["body"])
        self.assertIn("default-src 'self'", index["headers"]["Content-Security-Policy"])
        self.assertEqual(index["headers"]["X-Content-Type-Options"], "nosniff")
        self.assertEqual(self.request("GET", "/app.js", token=False)["status"], 200)
        unauthorized = self.request("GET", "/api/overview", token=False)
        self.assertEqual(unauthorized["status"], 401)
        authorized = self.request("GET", "/api/overview")
        self.assertEqual(authorized["status"], 200)
        self.assertEqual(authorized["json"]["metrics"]["case_count"], 0)

    def test_full_static_ui_workflow_and_pdf(self):
        case_id = self.create_case()
        sample = self.upload(case_id)
        response = self.post("/api/analysis", {"action": "triage", "case_id": case_id, "sample": sample["sha256"], "analyst": "unit-test"})
        self.assertEqual(response["status"], 202, response)
        job = self.wait_job(response["json"]["id"])
        self.assertEqual(job["state"], "completed", job.get("error"))
        self.assertIn("card_paths", job["result"])
        detail = self.request("GET", f"/api/cases/{case_id}")
        self.assertEqual(detail["status"], 200)
        stored = detail["json"]["case"]["samples"][0]
        pdf_path = stored["analyses"]["sample_card"]["paths"]["pdf"]
        pdf = self.request("GET", f"/api/artifact?case_id={case_id}&path={quote(pdf_path)}&inline=1")
        self.assertEqual(pdf["status"], 200)
        self.assertEqual(pdf["headers"]["Content-Type"], "application/pdf")
        self.assertEqual(pdf["headers"]["X-Frame-Options"], "SAMEORIGIN")
        self.assertIn("frame-ancestors 'self'", pdf["headers"]["Content-Security-Policy"])
        self.assertTrue(pdf["body"].startswith(b"%PDF"))
        import fitz
        benign_pdf = fitz.open(stream=pdf["body"], filetype="pdf")
        self.assertEqual(len(benign_pdf), 1)
        self.assertLess(benign_pdf[0].rect.width, benign_pdf[0].rect.height)
        original = stored["stored_path"]
        forbidden = self.request("GET", f"/api/artifact?case_id={case_id}&path={quote(original)}")
        self.assertIn(forbidden["status"], {403, 404})
        traversal = self.request("GET", f"/api/artifact?case_id={case_id}&path={quote('report/../../' + original)}")
        self.assertIn(traversal["status"], {403, 404})

    def test_auto_intake_and_sample_library(self):
        created = self.post("/api/cases", {"title": "Auto empty analysis", "analyst": "unit-test"})
        self.assertEqual(created["status"], 201)
        self.assertTrue(created["json"]["case"]["case_id"].startswith("CASE-"))
        response = self.request(
            "POST",
            "/api/auto-intake?filename=auto-fixture.txt&analyst=unit-test",
            body=self.fixture.read_bytes(),
            headers={"Content-Type": "application/octet-stream", "Origin": f"http://127.0.0.1:{self.server.port}"},
        )
        self.assertEqual(response["status"], 201, response)
        case = response["json"]["case"]
        sample = response["json"]["sample"]
        self.assertTrue(case["case_id"].startswith("CASE-"))
        self.assertEqual(case["title"], "auto-fixture.txt")
        self.assertEqual(sample["original_name"], "auto-fixture.txt")
        library = self.request("GET", "/api/samples")
        self.assertEqual(library["status"], 200)
        self.assertEqual(library["json"]["total"], 1)
        record = library["json"]["samples"][0]
        self.assertEqual(record["case_id"], case["case_id"])
        self.assertTrue(record["workspace_sample_path"].startswith("cases/"))
        triage = self.post("/api/analysis", {"action": "pipeline", "case_id": case["case_id"], "sample": sample["sha256"]})
        self.assertEqual(triage["status"], 202)
        completed = self.wait_job(triage["json"]["id"])
        self.assertEqual(completed["state"], "completed")
        self.assertEqual(completed["result"]["stage"], "report")
        library = self.request("GET", "/api/samples")
        self.assertEqual(library["json"]["report_count"], 1)
        self.assertTrue(library["json"]["samples"][0]["report_paths"]["pdf"].endswith("Отчёт.pdf"))
        docx_path = library["json"]["samples"][0]["report_paths"]["docx"]
        self.assertTrue(docx_path.endswith("Отчёт.docx"))
        docx = self.request("GET", f"/api/artifact?case_id={case['case_id']}&path={quote(docx_path)}")
        self.assertEqual(docx["status"], 200)
        self.assertTrue(docx["body"].startswith(b"PK"))
        self.assertIn("cases/", library["json"]["samples"][0]["workspace_report_path"])

    def test_dynamic_requires_explicit_confirmation(self):
        case_id = self.create_case()
        sample = self.upload(case_id)
        response = self.post("/api/analysis", {"action": "dynamic", "case_id": case_id, "sample": sample["sha256"], "timeout_seconds": 1})
        self.assertEqual(response["status"], 400)
        self.assertIn("confirmation", response["json"]["error"])
        self.assertEqual(self.server.jobs.active_count(case_id), 0)

    def test_invalid_origin_and_json_are_rejected(self):
        response = self.request(
            "POST",
            "/api/cases",
            body={"case_id": "CASE-ORIGIN"},
            headers={"Origin": "http://attacker.invalid"},
        )
        self.assertEqual(response["status"], 403)
        response = self.request("POST", "/api/cases", body=b"not-json", headers={"Content-Type": "application/json"})
        self.assertEqual(response["status"], 400)

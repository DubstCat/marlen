from __future__ import annotations

import os
import shutil
import stat
import sys
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))
# Tests must resolve app resources from this checkout, not from a running
# AppImage/desktop environment inherited through MARLEN_APP_ROOT.
os.environ["MARLEN_APP_ROOT"] = str(PROJECT_ROOT)

from malware_harness.workspace import Workspace  # noqa: E402


class WorkspaceTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="malre-test-")
        self.root = Path(self.temporary.name)
        shutil.copytree(PROJECT_ROOT / "templates", self.root / "templates")
        (self.root / "config").mkdir()
        shutil.copyfile(PROJECT_ROOT / "config" / "harness.json", self.root / "config" / "harness.json")
        for template_name in ("Отчёт.docx", "Отчёт.pdf", "Карточка ВПО пустая.docx"):
            shutil.copyfile(PROJECT_ROOT / template_name, self.root / template_name)
        self.workspace = Workspace(self.root)
        self.fixture = self.root / "benign-fixture.txt"
        self.fixture.write_bytes(
            b"Benign synthetic fixture; never executed.\n"
            b"Visit https://Example.COM/path?q=1 for documentation.\n"
            b"IPv4 8.8.8.8 and private 10.20.30.40; email analyst@example.org.\n"
            b"Registry HKLM\\Software\\Example\\Key and path C:\\Temp\\example.txt.\n"
            b"UTF16: " + "https://utf16.example.net/resource".encode("utf-16le") + b"\n"
        )

    def tearDown(self) -> None:
        for path in self.root.rglob("*"):
            if path.is_file():
                try:
                    path.chmod(stat.S_IWRITE)
                except OSError:
                    pass
        self.temporary.cleanup()

    def create_case(self, case_id: str = "CASE-TEST"):
        return self.workspace.create_case(case_id, "Synthetic test", "unit-test")

    def intake_fixture(self, case_id: str = "CASE-TEST"):
        return self.workspace.intake(
            case_id,
            self.fixture,
            source_description="synthetic unit-test fixture",
            analyst="unit-test",
        )

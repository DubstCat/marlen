from __future__ import annotations

import io
import lzma
import os
from pathlib import Path
import tarfile
import tempfile
import unittest

import _helpers  # noqa: F401
from tools.build_deb_package import build_deb, read_ar


class DebianPackageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="marlen-deb-test-")
        self.root = Path(self.temporary.name)
        self.source = self.root / "linux-unpacked"
        backend = self.source / "resources" / "runtime" / "bin"
        backend.mkdir(parents=True)
        (self.source / "marlen").write_bytes(b"electron")
        (self.source / "marlen").chmod(0o755)
        (backend / "marlen").write_bytes(b"backend")
        (backend / "marlen").chmod(0o755)
        (self.source / "resources" / "runtime" / "config").mkdir()
        (self.source / "resources" / "runtime" / "config" / "harness.json").write_text("{}\n", encoding="utf-8")
        long_member = self.source / "resources" / "runtime" / "nested" / ("segment-" * 18) / "long-rule-name.yar"
        long_member.parent.mkdir(parents=True)
        long_member.write_text("rule synthetic { condition: true }\n", encoding="utf-8")
        self.long_member_name = "opt/MARLEN/" + long_member.relative_to(self.source).as_posix()
        self.icon = self.root / "marlen.svg"
        self.icon.write_text("<svg xmlns='http://www.w3.org/2000/svg'/>\n", encoding="utf-8")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def build(self, name: str = "MARLEN-test.deb") -> Path:
        return build_deb(self.source, self.root / name, "0.4.0", self.icon)

    def test_package_is_deterministic_and_has_expected_payload(self):
        first = self.build("first.deb")
        second = self.build("second.deb")
        self.assertEqual(first.read_bytes(), second.read_bytes())
        members = read_ar(first)
        self.assertEqual(members["debian-binary"], b"2.0\n")
        with tarfile.open(fileobj=io.BytesIO(lzma.decompress(members["control.tar.xz"])), mode="r:") as archive:
            control = archive.extractfile("control").read().decode("utf-8")
        self.assertIn("Package: marlen\n", control)
        self.assertIn("Version: 0.4.0\n", control)
        self.assertIn("Architecture: amd64\n", control)
        with tarfile.open(fileobj=io.BytesIO(lzma.decompress(members["data.tar.xz"])), mode="r:") as archive:
            entries = {member.name: member for member in archive.getmembers()}
        self.assertIn("opt/MARLEN/marlen", entries)
        self.assertIn("opt/MARLEN/resources/runtime/bin/marlen", entries)
        self.assertIn(self.long_member_name, entries)
        self.assertGreater(len(self.long_member_name), 100)
        self.assertIn("usr/share/applications/marlen.desktop", entries)
        if os.name != "nt":
            self.assertTrue(entries["opt/MARLEN/marlen"].mode & 0o111)
        self.assertTrue(entries["usr/bin/marlen"].issym())
        self.assertEqual(entries["usr/bin/marlen"].linkname, "/opt/MARLEN/marlen")
        for name, member in entries.items():
            self.assertFalse(name.startswith("/"))
            self.assertNotIn("..", Path(name).parts)
            self.assertEqual((member.uid, member.gid, member.mtime), (0, 0, 0))

    def test_secret_files_are_rejected(self):
        secret = self.source / "resources" / "runtime" / "config" / "remnux.local.json"
        secret.write_text("{}\n", encoding="utf-8")
        with self.assertRaises(RuntimeError):
            self.build()


if __name__ == "__main__":
    unittest.main()

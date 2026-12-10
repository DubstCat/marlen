from __future__ import annotations

import json
from pathlib import Path
import unittest

from tools import fetch_windows_dependencies


ROOT = Path(__file__).resolve().parents[1]


class InstallerTests(unittest.TestCase):
    def test_runtime_downloads_are_pinned_https_and_hashed(self):
        for runtime in fetch_windows_dependencies.RUNTIMES.values():
            self.assertTrue(runtime["url"].startswith("https://"), runtime["url"])
            self.assertEqual(len(runtime["sha256"]), 64)
            int(runtime["sha256"], 16)
        self.assertEqual(fetch_windows_dependencies.OPENCODE_VERSION, "1.19.6")
        self.assertEqual(fetch_windows_dependencies.PLUGIN_VERSION, "2.4.4")

    def test_installer_is_per_user_and_has_no_install_mode_dialog(self):
        script = (ROOT / "installer" / "marlen.iss").read_text(encoding="utf-8")
        self.assertIn("PrivilegesRequired=lowest", script)
        self.assertNotIn("PrivilegesRequiredOverridesAllowed", script)
        self.assertIn("{localappdata}\\Programs\\MARLEN", script)
        self.assertIn("Launch-Marlen.ps1", script)

    def test_runtime_provenance_excludes_secrets(self):
        path = ROOT / "dist" / "marlen-windows-amd64" / "runtime-provenance.json"
        if not path.is_file():
            self.skipTest("runtime bundle was not built")
        provenance = json.loads(path.read_text(encoding="utf-8"))
        self.assertFalse(provenance["secrets_included"])
        for forbidden in ("remnux.local.json", "attribution.local.json", "virustotal.local.json", "remnux_known_hosts"):
            self.assertFalse((path.parent / "config" / forbidden).exists(), forbidden)


if __name__ == "__main__":
    unittest.main()

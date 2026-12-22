from __future__ import annotations

import json
from pathlib import Path
import unittest

from tools import build_installer, fetch_windows_dependencies


ROOT = Path(__file__).resolve().parents[1]


class InstallerTests(unittest.TestCase):
    def test_application_versions_and_runtime_contract_are_aligned(self):
        self.assertEqual(build_installer.application_version(), "0.4.0")
        lock = json.loads((ROOT / "desktop" / "package-lock.json").read_text(encoding="utf-8"))
        self.assertEqual(lock["version"], "0.4.0")
        manifest = json.loads((ROOT / "packaging" / "runtime-manifest.json").read_text(encoding="utf-8"))
        for relative in [*manifest["files"], *manifest["trees"], *manifest["portable_files"]]:
            self.assertTrue((ROOT / relative).exists(), relative)
        for required in ("config/harness.json", "config/unpack-strategies.json", "config/yara-sources.json", "tools/render_pdf.py", "tools/extract_inno_setup.py"):
            self.assertIn(required, manifest["files"])
        for forbidden in ("cases", "logs", "quarantine"):
            self.assertNotIn(forbidden, manifest["trees"])
        desktop = (ROOT / "desktop" / "scripts" / "build-backend.mjs").read_text(encoding="utf-8")
        portable = (ROOT / "tools" / "build_portable.py").read_text(encoding="utf-8")
        self.assertIn("runtime-manifest.json", desktop)
        self.assertIn("runtime-manifest.json", portable)

    def test_production_python_constraints_avoid_layout_and_ml_stack(self):
        constraints = (ROOT / "packaging" / "runtime-constraints.txt").read_text(encoding="utf-8")
        self.assertIn("PyMuPDF==1.28.2", constraints)
        self.assertNotIn("onnxruntime", constraints)
        self.assertNotIn("numpy", constraints)
        pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('PyMuPDF>=1.24,<2', pyproject)
        fetcher = (ROOT / "tools" / "fetch_windows_dependencies.py").read_text(encoding="utf-8")
        self.assertIn("runtime-constraints.txt", fetcher)
        self.assertLess(fetcher.rindex("write_launch_notes"), fetcher.rindex("make_zip"))

    def test_runtime_downloads_are_pinned_https_and_hashed(self):
        for runtime in fetch_windows_dependencies.RUNTIMES.values():
            self.assertTrue(runtime["url"].startswith("https://"), runtime["url"])
            self.assertEqual(len(runtime["sha256"]), 64)
            int(runtime["sha256"], 16)
        self.assertEqual(fetch_windows_dependencies.OPENCODE_VERSION, "1.19.6")
        self.assertEqual(fetch_windows_dependencies.PLUGIN_VERSION, "2.6.7")

    def test_installer_is_per_user_and_has_no_install_mode_dialog(self):
        script = (ROOT / "installer" / "marlen.iss").read_text(encoding="utf-8")
        self.assertIn("PrivilegesRequired=lowest", script)
        self.assertNotIn("PrivilegesRequiredOverridesAllowed", script)
        self.assertIn("{localappdata}\\Programs\\MARLEN", script)
        self.assertIn("Launch-Marlen.ps1", script)

    def test_installer_maps_staged_launcher_and_uses_versioned_output(self):
        script = (ROOT / "installer" / "marlen.iss").read_text(encoding="utf-8")
        self.assertIn('#ifndef AppVersion\n#define AppVersion "0.4.0"\n#endif', script)
        self.assertIn("OutputBaseFilename=MARLENSetup-{#AppVersion}", script)
        self.assertIn('Excludes: "installer\\Launch-Marlen.ps1,installer\\marlen.ico"', script)
        self.assertIn('Source: "..\\dist\\marlen-windows-amd64\\installer\\Launch-Marlen.ps1"; DestDir: "{app}"', script)
        self.assertIn('Source: "..\\dist\\marlen-windows-amd64\\installer\\marlen.ico"; DestDir: "{app}"', script)
        self.assertEqual(script.count('-File ""{app}\\{#Launcher}""'), 3)
        self.assertEqual(script.count('IconFilename: "{app}\\marlen.ico"'), 2)

    def test_windows_build_and_smoke_expose_launcher_options(self):
        build = (ROOT / "tools" / "build_windows_installer.ps1").read_text(encoding="utf-8")
        smoke = (ROOT / "tools" / "smoke_windows_installer.ps1").read_text(encoding="utf-8")
        self.assertIn("python tools/build_installer.py --target windows", build)
        self.assertNotIn("tools/build_portable.py", build)
        self.assertNotIn("tools/fetch_windows_dependencies.py", build)
        self.assertIn("[switch]$UseLauncher", smoke)
        self.assertIn("[switch]$ValidateStartMenuShortcut", smoke)
        self.assertIn('Join-Path $stagingPath "Launch-Marlen.ps1"', smoke)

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

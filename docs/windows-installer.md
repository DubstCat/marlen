# Windows installer

`MARLENSetup-<version>.exe` installs MARLEN as a standard per-user program in `%LOCALAPPDATA%\Programs\MARLEN` and creates shortcuts in the Start Menu and, optionally, on the desktop. Administrator privileges and system-wide Python/Node are not required. Updates are installed over the existing directory; the user's workspace is not deleted during an update or uninstallation.

Windows intentionally retains the lightweight browser-based frontend and native Inno Setup installer. Adding Electron/Chromium to Windows would duplicate the browser runtime and substantially increase the package for no analysis benefit. Linux uses the Electron desktop shell; both platforms share the same runtime manifest and release entry point.

## Included components

- Go `marlen.exe`, `harness.py`, templates, and current UI static assets;
- CPython 3.13.9 with `pe`, `remnux`, `report`, and `docx` dependencies from the shared `packaging/runtime-constraints.txt`;
- lightweight PyMuPDF 1.x without the 2.x layout/ONNX stack; pip, setuptools and other build-only tools are removed after staging;
- Node.js 22.24.0 and production `sidecar/node_modules` without TypeScript sources, declarations or maps;
- OpenCode CLI 1.19.6 and `@opencode/plugin` 2.6.7 from the committed plugin lockfile;
- root-level `Launch-Marlen.ps1`, application icon and `runtime-provenance.json`.

Secrets, cases, samples, logs, quarantine, `remnux.local.json`, `virustotal.local.json`, `attribution.local.json`, host keys, preflight and downloaded YARA vendor rules are not included. Python/Node/OpenCode are downloaded only during the build and verified against SHA-256. Users do not need to perform a dependency bootstrap.

## Installation and first launch

1. Download `MARLENSetup-<version>.exe` from the GitHub Actions artifact `marlen-windows-installer` and verify its `.sha256` file or `SHA256SUMS-windows-<version>.txt`.
2. Run the installer. Authenticode signing is not yet configured, so Windows SmartScreen may display a warning—verify the hash and source.
3. The shortcut launches `Launch-Marlen.ps1` with `-ExecutionPolicy Bypass` only for this file, without changing the system policy.
4. On first launch, select a light or dark theme, a working folder and, if necessary, a REMnux password.
5. The default workspace is `Documents\MARLEN`, and UI preferences are in `%LOCALAPPDATA%\MARLEN\config`. The application directory does not require write access.

Silent installation: `MARLENSetup-<version>.exe /VERYSILENT /NORESTART`. Uninstallation is performed through Apps & Features or `unins000.exe`; user cases are not deleted.

The runtime-enriched portable ZIP is regenerated after dependency staging, so its `PORTABLE.md`, `SHA256SUMS.txt` and `runtime-provenance.json` describe the same files as the installer. The release artifact uploads only the installer/checksums/provenance to avoid storing a second large archive.

## REMnux and providers

VirtualBox, the REMnux OVA, and provider credentials are not included in the installer because of size and security requirements. The wizard can prepare an existing VM, but does not download or import it. First:

1. Install VirtualBox and the official REMnux VM `remnux-noble-amd64-virtualbox`.
2. Configure `127.0.0.1:2222 -> guest:22`, without shared folders, clipboard, or drag-and-drop.
3. In the wizard, enter the local SSH password and select “Save and prepare REMnux”, or select “Sandbox → Prepare” later.

Prepare changes the firewall/persistent lockdown in the VM and runs only after an explicit action. It does not create a VM or snapshot, or guarantee isolation. See `docs/remnux.md`.

OpenCode/provider model configuration is performed separately; there is no automatic model fallback. The VirusTotal API key can be saved in the Git-ignored workspace `config/virustotal.local.json`.

## Build and CI

`.github/workflows/installers.yml` runs manually and on `v*` tags with native Windows and Ubuntu jobs. The Windows job runs tests, creates the runtime-enriched portable bundle, compiles Inno Setup, performs a silent install and validates Python/Node/OpenCode imports, authenticated loopback HTTP, theme saving, the actual PowerShell launcher, the Start Menu shortcut and secret exclusions. REMnux preparation and real samples are not run in CI.

Local build on Windows:

```powershell
choco install innosetup -y
python tools/build_installer.py --target windows
```

The historical wrapper remains available:

```powershell
& tools/build_windows_installer.ps1
# Add -SkipTests to omit its optional pre-build test run.
```

`tools/build_installer.py` is the single implementation used by local builds and CI. It derives the version from `desktop/package.json`, verifies it against Python metadata, installs missing npm dependencies from lockfiles, creates checksums and writes `dist/installer-manifest-windows.json`.

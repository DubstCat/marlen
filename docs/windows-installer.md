# Windows installer

`MARLENSetup.exe` installs MARLEN as a standard per-user program in `%LOCALAPPDATA%\Programs\MARLEN` and creates shortcuts in the Start Menu and, optionally, on the desktop. Administrator privileges and system-wide Python/Node are not required. Updates are installed over the existing directory; the user's workspace is not deleted during an update or uninstallation.

## Included components

- Go `marlen.exe`, `harness.py`, templates, and current UI static assets;
- CPython 3.13.9 with `pe`, `remnux`, `report`, and `docx` dependencies;
- Node.js 22.24.0 and `sidecar/node_modules`;
- OpenCode CLI 1.19.6 and `@opencode/plugin` 2.4.4;
- Launcher with paths to bundled runtimes and `runtime-provenance.json`.

Secrets, cases, samples, logs, quarantine, `remnux.local.json`, `virustotal.local.json`, `attribution.local.json`, host keys, and preflight are not included. Python/Node/OpenCode are downloaded only during the CI build and verified against SHA-256. Users do not need to perform a dependency bootstrap.

## Installation and first launch

1. Download `MARLENSetup.exe` from the GitHub Actions artifact `marlen-windows-installer` and verify `MARLENSetup.sha256`.
2. Run the installer. Authenticode signing is not yet configured, so Windows SmartScreen may display a warning—verify the hash and source.
3. The shortcut launches `Launch-Marlen.ps1` with `-ExecutionPolicy Bypass` only for this file, without changing the system policy.
4. On first launch, select a **light or dark theme**, a working folder, and, if necessary, a REMnux password. The theme can be changed later with the **“Theme”** button in the left menu.
5. The default workspace is `Documents\MARLEN`, and UI preferences are in `%LOCALAPPDATA%\MARLEN\config`. The application directory does not require write access.

Silent installation: `MARLENSetup.exe /VERYSILENT /NORESTART`. Uninstallation is performed through Apps & Features or `unins000.exe`; user cases are not deleted.

## REMnux and providers

VirtualBox, the REMnux OVA, and provider credentials are not included in the installer because of size and security requirements. The wizard can **prepare an existing VM**, but does not download or import it. First:

1. Install VirtualBox and the official REMnux VM `remnux-noble-amd64-virtualbox`.
2. Configure `127.0.0.1:2222 -> guest:22`, without shared folders, clipboard, or drag-and-drop.
3. In the wizard, enter the local SSH password and select **“Save and prepare REMnux”**, or skip this step and select “Sandbox → Prepare” later.

Prepare changes the firewall/persistent lockdown in the VM and runs only after an explicit action. It does not create a VM or snapshot, or guarantee isolation. See `docs/remnux.md`.

OpenCode/provider model configuration is performed separately; there is no automatic model fallback. The VirusTotal API key can be saved directly in the chat's VT card in the Git-ignored `config/virustotal.local.json` in the working folder.

## CI

`.github/workflows/windows-installer.yml` runs manually and on `v*` tags. The build runs Python/Go/Node tests, creates a portable bundle, downloads runtimes pinned by SHA-256, compiles Inno Setup, performs a silent install and smoke test: Python package imports, Node/OpenCode versions, authenticated HTTP, theme saving, and absence of secrets in the install tree. REMnux preparation and real samples are not run in CI.

Local equivalent:

```powershell
python tools/build_portable.py --target windows-amd64
python tools/fetch_windows_dependencies.py dist/marlen-windows-amd64
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" /Qp installer/marlen.iss
& tools/smoke_windows_installer.ps1 -Staging dist/marlen-windows-amd64
```

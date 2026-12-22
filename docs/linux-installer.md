# Linux installers

Linux releases provide two equivalent desktop packages, built from the same staged runtime:

- `MARLEN-<version>-<arch>.AppImage` — portable, per-user, no installation; requires FUSE 2 on distributions that do not provide it by default.
- `MARLEN-<version>-<arch>.deb` — native Debian/Ubuntu package with a launcher and runtime under `/opt/MARLEN`.

Neither package contains cases, samples, quarantine, logs, workspace configuration, downloaded YARA vendor rules, SSH host keys, tokens or `*.local.json` secrets. The default workspace remains `~/MARLEN`; writable UI preferences are stored in the Electron user-data directory.

## Install

### AppImage

```bash
chmod +x MARLEN-<version>-<arch>.AppImage
./MARLEN-<version>-<arch>.AppImage
```

On Arch/Omarchy install FUSE 2 with `pacman -S fuse2` if it is not already present. The AppImage can be moved to `~/Applications` and launched from the existing desktop entry.

### Debian/Ubuntu

```bash
sudo apt install ./MARLEN-<version>-<arch>.deb
```

Remove the application with `sudo apt remove marlen`. The user workspace is not removed. System-wide installation does not make the Go backend externally accessible: it still binds only to `127.0.0.1` on a random port with a per-process token.

## Runtime and first launch

The packages include the Go backend, a clean production CPython runtime, PDF/DOCX/reporting dependencies, the Node sidecar and application resources. Node.js 22+, an OpenCode installation/provider configuration and REMnux remain separate prerequisites for AI/VM features. PyMuPDF intentionally uses the lightweight 1.x line; the layout/ONNX stack and development tools are not shipped.

Verify the checksum from `SHA256SUMS` before installation. Packages are not yet platform-signed; a checksum verifies the downloaded artifact, not publisher identity.

## Build

```bash
npm ci --prefix sidecar
npm ci --prefix desktop
python tools/build_installer.py --target linux
```

The build must run on Linux for the target architecture. Repeating `npm run build --prefix desktop` skips unchanged staging. To rebuild only AppImage/deb from already staged resources:

```bash
npm run package:installers --prefix desktop
```

CI builds Linux on a native Ubuntu runner and Windows on a native Windows runner; Wine is not part of the trusted release process. See `docs/windows-installer.md` for the Windows artifact and `docs/devops.md` for the release workflow.

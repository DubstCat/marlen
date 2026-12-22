# MARLEN Desktop (Electron)

Electron shell around the existing Go/Python MARLEN backend. It does not reimplement analysis: the backend still performs static analysis and REMnux isolation.

## Security boundaries

- Backend listens only on `127.0.0.1` with a random port and per-process token.
- Renderer has `nodeIntegration=false`, `contextIsolation=true`, `sandbox=true` and `webSecurity=true`.
- No Node, filesystem, shell or backend administration API is exposed to the page.
- External navigation, window creation and permission requests are denied.
- Backend token and backend output are not written to the desktop log.
- AppImage excludes cases, quarantine, logs and local secrets. Workspace is created separately.

## Run from source

Requirements: Go, Node.js/npm, Python with project extras and sidecar dependencies.

```bash
npm ci --prefix sidecar
npm --prefix desktop ci
npm --prefix desktop start
```

`desktop start` rebuilds the Go backend and starts Electron. The window loads the backend URL from its stdout without logging the token.

## Build AppImage and Debian package

```bash
python tools/build_installer.py --target linux
# Or, from this directory:
npm run build:installers
```

Artifacts are written to `desktop/dist/`. They contain the Go binary, Node sidecar, clean production Python interpreter/stdlib/packages, templates and runtime files from `packaging/runtime-manifest.json`, but no cases, logs, local secrets or downloaded YARA vendor rules. Build on Linux for the target architecture. The Python environment is installed from `packaging/runtime-constraints.txt`, not copied from the developer `.venv`; `MARLEN_DESKTOP_PYTHON` can select the base Python used for staging. Node.js and an OpenCode provider configuration remain host prerequisites for AI analysis.

Unchanged staging is skipped on repeated builds. To package AppImage/deb again without rebuilding resources:

```bash
npm run package:installers
```

The `.deb` is written directly by `tools/build_deb_package.py` using Python's standard library, without FPM/Ruby. `tools/smoke_linux_runtime.py` validates Python imports, sidecar syntax, authenticated loopback HTTP and secret exclusions.

Running the AppImage requires FUSE 2 (`fuse2` on Arch/Omarchy). The `.deb` installs under `/opt/MARLEN` and does not require FUSE. On the first run the desktop shell creates `~/MARLEN` as its workspace and stores writable UI preferences under the Electron user-data directory instead of the read-only application resources. Override defaults with `MARLEN_WORKSPACE`, `MARLEN_PYTHON`, `MARLEN_NODE` or `MARLEN_CONFIG_HOME` if needed.

## Tests

```bash
npm --prefix desktop test
```

Tests cover sandbox settings, loopback-only navigation, permission denial and secret-free logging.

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

## Build AppImage

```bash
npm --prefix desktop run build:appimage
```

The artifact is written to `desktop/dist/`. It contains the Go binary, Node sidecar, Python interpreter/stdlib/packages, templates and runtime files, but no cases, logs or local secrets. Build it on Linux with the same architecture as the target; the project `.venv` supplies the Python packages. Node.js and an OpenCode provider configuration remain host prerequisites for AI analysis.

Running the AppImage requires FUSE 2 (`fuse2` on Arch/Omarchy). On the first run the desktop shell creates `~/MARLEN` as its workspace and stores writable UI preferences under the Electron user-data directory instead of the read-only AppImage mount. Override defaults with `MARLEN_WORKSPACE`, `MARLEN_PYTHON`, `MARLEN_NODE` or `MARLEN_CONFIG_HOME` if needed.

## Tests

```bash
npm --prefix desktop test
```

Tests cover sandbox settings, loopback-only navigation, permission denial and secret-free logging.

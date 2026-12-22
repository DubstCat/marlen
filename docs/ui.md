# MARLEN — Local Web UI

## Running

Two modes are available: Go Web UI through a browser (`go run ./cmd/marlen --no-browser`) and Electron desktop (`npm --prefix desktop start`). Electron uses the same Go backend on a random loopback port, a sandboxed renderer, and separate Linux AppImage/deb packages through `python tools/build_installer.py --target linux` (`build:appimage` remains available for AppImage-only builds).

## Running

```powershell
go run ./cmd/marlen --no-browser
```

The Go command starts the dashboard on `127.0.0.1:8765` (or another selected port), prints a URL with a random access token, and opens the browser if `--no-browser` is omitted. For an alternative port:

```powershell
go run ./cmd/marlen --port 0 --no-browser
```

Stop with `Ctrl+C`. The token remains valid until the process stops; a new one is created on the next launch. Only loopback hosts are allowed: `127.0.0.1`, `localhost`, `::1`. Do not use `0.0.0.0` or expose the dashboard through port forwarding.

## Features

- **Application settings:** the gear button in the sidebar opens a separate dialog for workspace, light/dark theme, and language selection. Settings are saved in `MARLEN_CONFIG_HOME` or `%LOCALAPPDATA%\MARLEN\config`, not in Program Files. REMnux prepare never starts automatically.
- **Interface language:** the `EN/RU` button in the settings dialog switches between Russian and English without a restart. The selection is saved as `language` in the user's `ui.local.json`, including Electron with a random loopback port. New AI responses and report narratives receive the selected language as an explicit instruction. Evidence, sample names, existing chat history, and model-generated source data remain verbatim.

- **Workspace:** the sidebar button accepts an absolute Windows/Linux path, creates the folder if missing, and saves the selection. Switching is prohibited while jobs are active; existing cases and templates are not overwritten.
- **Analyses:** a single page with a list of investigations and an upload area; opening an analysis shows the file, stages, and chat. Automatic ID, status changes, verify, and summary. Cards are sorted by `created_utc` with a deterministic tie-breaker, so a status change does not change their position. The **“Active / Inactive”** toggle in the file card and in each “My Analyses” list card saves `open`/`closed` through the backend and is disabled during an active job. Clicking the toggle does not open the card. The **“Delete”** button requires the exact case ID to be entered, is disabled during any active job/chat, and moves the entire case without changing its contents to `quarantine/deleted-cases/<case-id>-<unique>`.
- **Pre-analysis settings:** the panel above the upload area allows the coordinator model, reasoning variant, Swarm, and worker model to be selected before the case is created. The controls use the same state/localStorage as the chat inside the analysis.
- **Auto-intake:** drag-and-drop onto the “Analyses” page creates the ID `CASE-YYYYMMDD-HHMMSS-xxxxxx`, uses the filename as the title, and immediately starts basic triage + static analysis + OpenCode AI analysis.
- **Model selection:** a single OpenCode-style dialog with search and provider grouping is used for both roles. Settings display identical `Coordinator → Workers` cards, a compact accessible switch, and clear descriptions; reasoning variants are offered only for the coordinator. The model and reasoning apply to the next message through an explicit `session.switchModel` or to a new analysis. The selection is saved in `localStorage`; an unavailable model is not replaced automatically. The default for a new browser is `kimi-code-plan-cn/k3.1-pro-highspeed` with `high`, which supports streaming reasoning and read-only tools; provider/429 errors are shown as errors, not `unknown`.
- **Chat-centric analysis:** the main page is a single conversation, without a separate stage feed or second AI window. Lightweight scripts first collect triage/IOC/ZIP Evidence, followed by collapsible technical details, a normal text response without verdict badges, and a completed-report card.
- **Minimal data:** only the filename, stages, and report actions; hashes, entropy, and operational metrics are not displayed on the main screen.
- **Reports:** PDF preview and PDF/DOCX download on the same screen; Markdown/JSON are also available in the library. For ZIP, the report subject is the content from recursive/archive Evidence, while the outer container is retained only for provenance.
- **VirusTotal in chat:** as its first stage, the pipeline checks the SHA-256 in VirusTotal API v3 and displays the result directly in chat: detections, possible family, and engine details. There is no separate window. The key is set through `MARLEN_VIRUSTOTAL_API_KEY`, Git-ignored `config/virustotal.local.json`, or the **“Save Key”** button directly in the chat's VT card; after it is saved, the lookup is refreshed immediately if the pipeline has finished, or otherwise performed on the next run. Without a key, local analysis continues. The result is included in the AI prompt as external context, not independent evidence. Details are in `docs/virustotal.md`.
- **Samples:** a shared library of files and reports with search and verdict filters.
- **Intake within an existing analysis:** drag-and-drop or file picker, streaming upload through quarantine, and SHA-256 provenance.
- **Static:** triage, IOC candidate extraction, and automatic card generation.
- **Dynamic REMnux:** runtime, timeout, verdict, confidence, a separate acknowledgment, and the exact phrase `EXECUTE_IN_REMNUX`.
- **Sandbox:** clear connection and network-protection status; live SSH/sudo/tool inventory, Speakeasy, and lockdown service status are hidden under “Technical Details”; a separate prepare operation.
- **Cards:** verdict/confidence/rationale selection, PDF viewer in a dialog, and JSON Evidence download.
- **Background operations:** status is displayed directly in the analysis stages and on the Sandbox page; there is no separate jobs tab.
- **Unified AI transcript:** the initial pipeline and subsequent messages are displayed chronologically in one OpenCode-style chat. Responses and reasoning are separated by `sessionID + assistantMessageID + ordinal`, so parallel workers do not mix text. The main response is shown before the technical details, and if a terminal event is lost, the result is restored from `job.result`. Reasoning and responses update in real time through an authenticated NDJSON stream, without waiting for the terminal state; REST polling is used only as a fallback. Reasoning, tool calls, and completed permission cards are grouped into one “Work Details” block; a pending permission remains separate and does not display the SHA-256. Block expansion and scroll position are preserved during polling; completed events are restored after a restart from the local job journal.
- **Messages during processing:** after the AI session is created, messages can be sent with the same model. Messages use `queue` to avoid corrupting the JSON verdict; response events are correlated by inboxID. Draft, focus/caret, and chat scroll are preserved during streaming updates. Auto-scroll occurs only if the viewport was within 64 px of the bottom before the event; when reading higher up, the position does not change, and the floating `↓` button returns to the latest message.
- **Permissions always at the bottom:** all pending permission requests from any tool calls and messages are grouped into one “Permissions Required (N)” block after the last message. The “Allow All” button applies `once` to every current request and is accompanied by a brief explanation; there is no permanent blanket allow. Static REA is allowed in all modes, while execute/debug/run remain denied. When a new request appears, the chat scrolls to it once; completed permissions remain in the collapsed work details.
- **Markdown and smooth interactions:** model responses are safely rendered as headings, lists, bold/italic, code, quotes, and pre without raw HTML or clickable IOCs. Small card/dialog animations and hover states are disabled through `prefers-reduced-motion`.
- **AI Python and MCP approval:** a separate SHA-256 is not displayed in the permission card; the source preview remains available for manual review. In `Ask if needed`/`Never ask`, REMnux permissions are applied automatically, static REA is allowed in all modes, and host Ghidra prompts or is blocked according to the mode. The once/reject buttons undergo server-side case/session validation. On rejection, code is not transferred to the VM; the rejection is displayed as a user decision, not a model fallback.

## Storage and Execution Model

Samples remain in `cases/<auto-id>/samples/original/<sha256>.bin`, and cards remain in `cases/<auto-id>/report/<sha256>/Отчёт.pdf` or `Карточка ВПО.pdf`. Cases removed from the active list are retained in `quarantine/deleted-cases/`; final deletion from the trash is performed only as a separate manual operation according to local policy. These are paths within the workspace; the “Samples” tab gathers them into a single library but does not duplicate the binary files. The source `samples/original` cannot be downloaded through the UI.

Case-mutating jobs use a sequential worker. Chat jobs run independently and are not blocked by a long pipeline. Dynamic/archive/prepare/AI Python additionally use the shared OS-backed `config/remnux-run.lock`, including calls from the OpenCode plugin outside the Go process. While a case has an active job, analysis, upload, and status changes for it return `409 Conflict`. Reading the dashboard, jobs, and existing Evidence remains available.

The Go UI saves snapshots in `logs/go-ui-jobs.jsonl`, including session control and chat events. Completed jobs are restored after a restart; stale queued/running jobs are marked `server_restarted`. The cases themselves, `case.json`, Evidence, and reports are unaffected by a UI restart. The Python Web UI still uses the separate `logs/ui-jobs.jsonl`.

## Security

- Every API request requires `X-Malre-Token` or a Bearer token.
- `Host` and, for browser mutations, `Origin` are validated.
- There are no external CDNs, web fonts, analytics, or third-party scripts.
- CSP prohibits inline scripts/styles and `object`; a PDF iframe is allowed only through `blob:` and a same-origin PDF response.
- The query with the bootstrap token is removed from the address bar; the token is stored in the current localhost origin's `sessionStorage`.
- Artifact downloads use authenticated fetch, so the token does not appear in PDF/Evidence URLs.
- Only `report/`, `artifacts/`, `iocs/`, and `evidence/` paths within the case are allowed. The resolved path is validated, and traversal/symlink escapes are prohibited.
- `samples/original` cannot be downloaded through the UI. Inline preview is available only for PDFs from `report/`.
- HTTP query strings, including the bootstrap token, are not written to the server log.
- Sample names, errors, and metadata are escaped during rendering; IOCs do not become active links.

## Dynamic Confirmation

The Dynamic REMnux button does not execute the file immediately. You must:

1. Acknowledge that execution will occur only in the REMnux VM.
2. Enter `EXECUTE_IN_REMNUX`.
3. If necessary, select the runtime/timeout and verdict.

The server rechecks both conditions—hiding the button or a manual `fetch` without confirmation does not bypass the guard. Host execution is unavailable through both the UI and CLI.

## Viewing Reports

PDF no longer depends on the built-in Chromium PDF viewer, which could display a blank screen. The Go endpoint `/api/report-preview` invokes `tools/render_pdf.py`, caches PNG pages next to the report, and returns them one at a time with `X-Page-Count`. The UI loads all pages and displays them as a continuous vertical feed without “Forward/Back”, with 50–300% zoom (the `−`, `+`, and “Fit” buttons), wheel zoom relative to the cursor, and document panning by dragging with the left mouse button. Rendering is available only for PDFs inside `report/`, with the same token auth and path validation. Blob PNGs are allowed through `img-src ... blob:`; when the dialog closes, the blob URL is revoked.

## Validation

```powershell
python -m unittest discover -s tests -v
node --check "src\malware_harness\assets\web\app.js"
```

Web tests start a separate server on a free loopback port and verify token auth, security headers, case creation, upload, job execution, PDF, and denial of access to `samples/original`. Dynamic execution is not performed in unit tests.

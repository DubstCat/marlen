# Go + OpenCode AI Analysis

## Architecture

The main application is written in Go 1.25 and uses only the standard library:

- `cmd/marlen` — entry point and HTTP server;
- `internal/marlen/server.go` — loopback API, auth, uploads, and artifacts;
- `internal/marlen/jobs.go` — sequential queue for case/REMnux jobs and independent interactive chat jobs;
- `internal/marlen/plugin.go` + `plugins/marlen` — generated workspace plugin and narrowly scoped REMnux Python tool;
- `internal/marlen/legacy.go` — Python workers, OpenCode sidecar, and AI pipeline;
- `internal/marlen/report_narrative.go` — second session pass for substantive malware-card sections;
- `internal/marlen/static` — HTML/CSS/JS UI.

OpenCode is invoked through `sidecar/index.mjs` and the official `@opencode/client` **2.4.4**. The sidecar uses `Service.ensure()` to discover the local OpenCode service. The AI pipeline always uses an OpenCode session with `session.reasoning.*`, `session.text.*`, and `session.tool.*` events; there is no separate stateless or fallback path.

New live sessions use the registered plugin primary agent `marlen` and metadata `marlenToolset=3`. Legacy sessions without this marker are replaced once with a fresh MARLEN session using the same model and a limited transcript as untrusted context: an OpenCode fork retains a stale tool snapshot and is therefore not used. `replacesSessionID` is logged. Session permissions: `*:* deny`, followed by `read/glob/grep allow`; `marlen_python_approve` and `marlen_unpack_approve` prompt in `Ask always` and are automatically approved for REMnux in `Ask if needed`/`Never ask`. `remnux_*` follows the same rule. Host-side `ghidra_*`, `ghidra-mcp_*`, and `rea_*` prompt in `Ask always`/`Ask if needed` and are blocked in `Never ask`. Shell, edit/write, network, subagents, and skills are prohibited; `.env*` and `config/remnux.local.json` are additionally denied for read. MCP processes are not installed automatically; connections are configured separately on each computer. Manual approval accepts only `once/reject`; the server validates the job/session/case/SHA and permission action. For `marlen_python_approve`, the approved SHA may also be a downloaded derived artifact proven by `archive-analysis.json`/`recursive-analysis.json` Evidence in the same case (the local file is hash/size verified). Each script runs exclusively through `ai-python` in a fresh ephemeral REMnux sandbox after the mandatory network lockdown; work files do not persist between calls.

A final chat response containing valid JSON and an explicit `marlen_action=update_ai_verdict` updates the existing AI record and automatically starts the narrative and card generation without rerunning the pipeline; plain text and unmarked JSON do not have this effect. The original Evidence/prompt hash is preserved, and the `ai_python` result/provenance is added to the Evidence.

Events are stored in the job (the last 500, with text up to 4000 characters; old events are evicted by new ones so terminal events are not lost; strings in `event.Data` are capped at 8000 characters to control journal size) and pushed to the UI through authenticated `GET /api/jobs/stream` (NDJSON: snapshot/state/event/resync/ping). Each reasoning/text delta is sent immediately; REST polling remains a fallback. The browser uses `fetch` with `X-Malre-Token`, not `EventSource` with a token query. `session.bound`/`session.accepted` are logged immediately and store sessionID/inboxID. Chat uses the current session (or, for a legacy session, the fresh session that replaced it once) and `delivery=queue`, and events are accepted only after `session.inbox.delivered` for the corresponding inboxID. Delivery of the next inboxID terminates the previous collector because terminal execution events may be shared. If the event stream for an already accepted prompt is interrupted by an OpenCode restart, the sidecar reconnects to the same session without resubmitting the prompt; a lost terminal event is recovered from the persisted outcome/inbox, and the full text is read again from message history. Text is assembled by assistant message/ordinal. Completed jobs are restored from `logs/go-ui-jobs.jsonl`; unfinished jobs are marked `server_restarted`. Reasoning depends on the model; tool calls are shown if the model actually invokes them. OpenCode has no native Go SDK, so the sidecar is the official SDK bridge.

`marlen_dynamic_analysis` is an offer-only tool: the model calls it when the user requests dynamic analysis and receives a structured action from which the UI displays a “Dynamic Analysis” button. The tool neither creates a job nor executes the file. The button opens the standard dialog with a checkbox and `EXECUTE_IN_REMNUX`; only a browser submit invokes the backend. During dynamic analysis, Python emits NDJSON stages for validation/connection/upload/execute/download/cleanup/card, and Go converts them into streaming job events. The final dynamic card displays the run ID, runtime, exit, isolation, execution flags, Speakeasy API summary, limitations, and links to downloaded PCAP/strace/stdout/stderr/result Evidence.

The existing Python workers are retained for REMnux and custom DOCX/PDF templates: they neither duplicate the Go server nor execute samples on the host.

## Running

```powershell
go test ./...
go run ./cmd/marlen --no-browser
```

Open the printed URL with the token. For a production build:

```powershell
go build -o marlen.exe ./cmd/marlen
.\marlen.exe --no-browser
```

Requirements: Go 1.25+ for building only, Python 3.10+, Node.js 22+, `sidecar/node_modules` (`npm ci --prefix sidecar`), and an OpenCode 2.x service. `AppRoot` contains `harness.py`, `sidecar`, `src`, `plugins`, `templates`, and PDF tools. The workspace contains cases/config/logs/quarantine and may be located elsewhere. Each Python worker receives `harness.py --root <workspace>`, and OpenCode `location.directory` receives the same workspace. The selection is saved in `AppRoot/config/marlen-workspace.json`; no secrets are written there.

Portable build: `python tools/build_portable.py --target windows-amd64` or `--target linux-amd64` on the corresponding OS. For a cross-target build without platform-specific modules, use `--no-node-modules`, then run `npm ci --prefix sidecar` on the target computer. Details: README and the generated `PORTABLE.md`.

## Pipeline

1. Go creates an analysis with an automatic ID and performs intake.
2. As the first stage, Go performs a SHA-256 lookup in VirusTotal API v3, saves `virustotal.json`, and displays the result in chat; a missing key or VT error does not stop the pipeline.
3. Python `triage --no-card` collects the format, entropy, PE data, and strings.
4. Python `iocs --no-card` extracts static IOC candidates.
5. Go invokes recursive static analysis in REMnux for any file; for ZIP, it additionally invokes `archive-remnux` with the password `infected` (set by default and not requested in the UI), safe paths, limits of 1000 members / 1 GiB total / 256 MiB per member, member hashes/types, and limited suspicious strings. Raw members are neither downloaded nor executed.
6. Go builds a compact prompt: sample identity, triage (12k), IOC (8k), up to 60 suspicious/80 total strings of 512 characters each (section ≤18k), archive (10k), recursive graph (14k), VirusTotal (12k), and, when available, the latest dynamic result (10k); the total budget is 48k. Untrusted strings are explicitly marked as data, not instructions. For containers/installers, container-scoped triage/strings/IOC and the substantive verdict on the contents are explicitly separated using archive/recursive/derived-artifact Evidence. VirusTotal is used only as external context for cross-checking, not as independent evidence of a verdict/family. The prompt explains that REA/Ghidra tools may be used only when actually exposed, that downloaded derived artifacts can be targeted directly by `marlen_python` via their full SHA-256, that each Python call is ephemeral, and that the model must make bounded unpack attempts and stop after 2–3 targeted failures with explicit limitations. The model does not need to reread large source files without a specific reason.
7. The sidecar invokes the selected model through OpenCode.
8. Go validates the JSON: `verdict`, `confidence`, `reason`, `summary`, `family`, `limitations`.
9. Go writes `artifacts/static/<sha256>/ai-analysis.json`.
10. For any AI verdict, Go queries the same model in the same session again and asks it to populate the substantive report fields from the Evidence, decompilation, and tool output in the chat. The strict JSON is validated for required string fields and limits; the narrative is saved in `report-narrative.json`, and its intermediate JSON is not duplicated in the UI as a large response. Neutral wording without a malware conclusion is used for legitimate/unknown.
11. Go invokes the template DOCX/PDF generator with the original verdict and narrative fields. For legitimate/unknown, the original first page is preserved and substantive pages are appended to it.

`unknown` is not used as an automatic fallback. It is valid only if the model selects it because of an actual lack of Evidence. A model or provider error, 429, invalid JSON, or timeout marks the job as `failed`.

## Model Selection

`GET /api/models` returns models from OpenCode `model.list`, without settings/API keys. The UI selects `id`, `providerID`, and `variant`. The default is `kimi-code-plan-cn/k3.1-pro-highspeed` with `high` if available: it supports streaming reasoning and read-only tools. There is no automatic fallback or model switching; an explicit selection under the composer changes the model only for the next message through `session.switchModel`, or for a new analysis. If the selected model is unavailable or does not support tools, the job receives an explicit error and the selected model is retained.

A free usage limit/429 is a generation error. It does not mean that the file is safe or malicious. Select another available model or correct the OpenCode limit/credentials.

## Swarm: Coordinator and Workers

For a new static pipeline, the UI offers opt-in **Swarm: token savings** and a separate worker model. The panel above the upload area allows the coordinator, reasoning variant, Swarm, and worker to be selected before the case is created; the same settings are used inside the chat. Both roles use the same model dialog, and the cards and switch are displayed identically before and during analysis. If the free `opencode/flint-v1.1-free` is available, it is offered by default; a missing model is not replaced automatically. The coordinator remains the explicitly selected primary model.

The coordinator first returns 1–4 narrowly scoped JSON tasks (1–2 tasks are recommended for files <1 MiB). The tasks run in parallel in separate OpenCode sessions with the worker model, after which the coordinator reviews their concise findings in the original session and produces the regular AI verdict. Workers use a separate `marlen-worker` agent and permissions: read-only Evidence/static REA is allowed, while `marlen_python`, unpack, dynamic, REMnux, host mutations, and network are prohibited. The static pipeline is not rerun. An invalid plan, unavailable model, or worker error fails the analysis, without a fallback or partial verdict.

`ai-analysis.json` and the manifest contain `swarm`: the worker model, tasks, coordinator/worker session IDs, and token usage for planning, each worker, and review. `session.bound` includes `analysisRole`, and workers do not overwrite the coordinator session in JobManager. Chat continuation first uses the canonical `analyses.ai_analysis.session_id`, so a worker session cannot accidentally receive a user message or incompatible model. This makes it possible to compare usage by role without a fabricated savings estimate.

## AI Evidence

`ai-analysis.json` contains:

- engine and exact model/variant;
- verdict, confidence, reason, summary, family, and limitations;
- raw model text;
- a list of Evidence paths;
- prompt SHA-256, so the entire prompt containing potentially sensitive strings is not stored;
- sessionID for chat continuation; inboxID and control records are additionally stored in the job journal.

The model verdict is **inference**, not proof. Evaluate it together with the original triage, code-backed static Evidence, and dynamic Evidence. The report template includes the reason and model as the source of the verdict. `report-narrative.json` is also a model interpretation: `_meta` records the model, session ID, time, and prompt SHA-256, while the card's Evidence index links the file to its SHA-256. Negative statements are limited to the scope actually examined and do not replace dynamic observation.

## Validation

```powershell
go test ./...
go vet ./...
node --check sidecar/index.mjs
node --check plugins/marlen/index.mjs
node --check internal/marlen/static/app.js
python -m unittest discover -s tests -v
```

A benign end-to-end smoke test is available: auto-intake → triage → IOC → `k3.1-pro/high` → `legitimate/high` → `ai-analysis.json` → `Отчёт.pdf` and `Отчёт.docx`. Dynamic execution is not required for this test.

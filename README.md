# Marlen

**A local-first platform for malware analysis, evidence tracking, and AI-assisted security automation.**

Marlen combines static and dynamic analysis, recursive unpacking, case management, and automated reporting. Host-side commands perform static analysis only: dynamic execution requires a prepared REMnux VM, an explicit confirmation flag, and successful network lockdown.

> **Safety:** Marlen's workspace is an organizer and a source of provenance, not a security boundary. Analyze unknown files only in a separate disposable VM without access to the production network. See [SAFETY.md](SAFETY.md) and [docs/host-safety.md](docs/host-safety.md).

## Highlights

- **Case management and evidence integrity:** immutable original samples, SHA-256 verification, provenance, and chain-of-custody records.
- **Static and dynamic analysis:** triage, IOC candidates, native ELF execution in REMnux, and Windows PE emulation through Speakeasy.
- **Recursive unpacking:** bounded processing of archives, documents, scripts, embedded payloads, and installers without host execution.
- **YARA over unpacked content:** pinned community rule sets (Elastic + Yara-Rules) and a MARLEN baseline, verified by SHA-256, compiled and applied in REMnux to every extracted object; archive containers themselves are skipped.
- **AI-assisted workflows:** OpenCode integration, granular permissions, optional coordinator-worker analysis, and evidence-linked results.
- **Reporting:** JSON, Markdown, DOCX, and PDF output with analysis limitations and evidence references.
- **Cross-platform delivery:** a sandboxed Electron shell, Windows installer, portable packages, Linux AppImage, and automated CI/security checks.

## Quick start

AI Web UI requirements: Python 3.10+, Node.js 22+, OpenCode 2.x, and a configured provider. Go is required only to build from source. The workspace can be selected with the `--workspace` flag (or the existing `--root`), `MARLEN_WORKSPACE`, and the "Select folder" button in the sidebar. `MARLEN_APP_ROOT`/`--app-root` specifies a separate application directory; by default, it is determined from the source tree or the location of the portable binary. Active jobs prevent hot-switching the workspace.

Local web dashboard:

```powershell
go run ./cmd/marlen --no-browser
```

The command prints a loopback URL with an access token. Remove `--no-browser` to open the dashboard automatically. Install sidecar dependencies with `npm ci --prefix sidecar` before using AI features; the Go application communicates with the official `@opencode/client` through that local sidecar.

The dashboard provides case and sample management, chat-centric analysis, a job queue, sandbox controls, and PDF preview. Lightweight scripts collect initial evidence before the selected model responds and invokes permitted tools. Optional Swarm mode distributes narrowly scoped subtasks among restricted workers, after which the coordinator reviews their findings.

Dynamic analysis always requires separate user confirmation. A model may offer the dynamic-analysis action in chat, but cannot approve or start execution itself. See [docs/ui.md](docs/ui.md), [docs/go-ai.md](docs/go-ai.md), and [docs/cards.md](docs/cards.md) for workflow and reporting details.

### Electron desktop and Linux installers

The Linux shell over the same Go/Python backend is started with `npm --prefix desktop start` (after `npm --prefix desktop ci`). It uses a sandboxed BrowserWindow, a loopback-only backend, and does not expose Node/FS/shell APIs. Build both Linux packages with `python tools/build_installer.py --target linux`: an AppImage and a native `.deb` are created in `desktop/dist/`. See [docs/linux-installer.md](docs/linux-installer.md) and `desktop/README.md`.

### Windows installer

`MARLENSetup-<version>.exe` installs a per-user program with shortcuts, bundled Python/Node/OpenCode, and a first-run setup wizard for the light/dark theme, workspace, and REMnux. System Python/Node installations are not required. Build it on Windows with `python tools/build_installer.py --target windows`, or use the native Windows job in GitHub Actions on a `v*` tag/manual run. The artifact contains the versioned installer, SHA-256 and runtime provenance. See [docs/windows-installer.md](docs/windows-installer.md).

### Portable Windows/Linux

```powershell
# On Windows, creates a Windows ZIP with platform-matching node_modules.
python tools/build_portable.py --target windows-amd64
# On Linux, linux-amd64 is built similarly. Do not copy native modules from another platform for a cross-target build.
python tools/build_portable.py --target linux-amd64 --no-node-modules
```

Ready-to-use archives are created in `dist/`. On another OS, run `npm ci --prefix sidecar` if platform-matching dependencies are not included. The package does not include cases, samples, quarantine, logs, tokens, or `config/remnux.local.json`. Details are provided in `PORTABLE.md` inside the archive. PDF generation on Linux uses DejaVu/Liberation Sans or `MARLEN_FONT_REGULAR`/`MARLEN_FONT_BOLD`.

CLI from the folder root:

```powershell
python harness.py doctor
python harness.py init-case CASE-001 --title "Sample investigation" --analyst "Name"
python harness.py intake CASE-001 "C:\path\to\sample" --source "received from ..."
python harness.py triage CASE-001 <sha256-or-prefix>
python harness.py iocs CASE-001 <sha256-or-prefix>
python harness.py remnux-check
python harness.py remnux-prepare
python harness.py dynamic-remnux CASE-001 <sha256> --execute-in-remnux --timeout 60
python harness.py card CASE-001 <sha256> --verdict suspicious --confidence medium --verdict-notes "Basis for classification"
python harness.py status CASE-001
python harness.py verify CASE-001
python harness.py set-status CASE-001 closed --notes "Report reviewed"
```

The PowerShell wrapper does the same:

```powershell
.\rh.ps1 status CASE-001
```

`intake` copies the file as `<sha256>.bin`, stores the original name only in metadata, calculates SHA-256/SHA-1/MD5, appends an event to the log, and marks the copy read-only. The original file is not modified. MD5 is used solely for identification compatibility, not integrity verification.

## Structure

```text
cases/<CASE-ID>/
  case.json                  # case manifest and sample registry
  samples/original/          # immutable copies, names = SHA-256
  samples/working/           # working copies/extracted files, not originals
  artifacts/static/<sha256>/ # triage, strings, IOC candidates
  artifacts/dynamic/<sha256>/<run-id>/ # REMnux result, PCAP, strace, API report
  artifacts/ai-python/<sha256>/<run-id>/ # approved script.py, provenance.json, result.json
  artifacts/network/         # PCAP, HAR, DNS logs
  artifacts/memory/          # memory dumps and analysis results
  evidence/                  # evidence ledger and additional evidence
  iocs/                      # manually verified IOCs, not automatic noise
  logs/events.jsonl          # chain-of-custody / audit trail
  notes/                     # working notes
  report/                    # report and automatic summaries
config/                      # harness settings
quarantine/                  # unprocessed incoming archives/files
AI-MAP.md                    # project map for AI agents: files, flows, invariants
templates/                   # templates for new cases
packaging/                   # shared runtime manifest and production Python constraints
desktop/                     # Linux Electron shell and AppImage/deb staging
installer/                   # native per-user Windows Inno Setup definition
yara/                        # baseline YARA rules + downloaded rule sets (vendor/ is gitignored)
docs/                        # procedures and integrations
src/                         # CLI implementation
tests/                       # self-contained tests without malware samples
```

Automatic results are stored in `artifacts/static`; the analyst copies only confirmed indicators into `iocs/`. This separation prevents a string or registered artifact from being presented as observed behavior.

## Main commands

| Command | Purpose |
|---|---|
| `init-case` | Create a case from templates |
| `list-cases` | Show cases and their statuses |
| `intake` | Register a sample with hashes and provenance |
| `triage` | Magic bytes, entropy, strings, basic PE parsing |
| `iocs` | Extract potential IOCs from static strings |
| `run-tool` | Run an allowlisted external static analyzer |
| `remnux-check` | Check SSH, sudo, tools, and lockdown |
| `remnux-prepare` | Configure the sandbox user and network lockdown without a sample |
| `dynamic-remnux` | Native ELF or PE Speakeasy analysis in REMnux + Evidence + report card |
| `ai-python` | AI-authored Python from stdin, only in REMnux after `--execute-in-remnux`, with provenance and limits |
| `card` | Create `Отчёт.pdf` or `Карточка ВПО.pdf` with a verdict |
| `summary` | Build a machine-generated Markdown summary for the case |
| `status` | Brief case status |
| `set-status` | Set the case status to `open`, `in_progress`, `closed`, or `archived` |
| `verify` | Recheck sample SHA-256 hashes and sizes |
| `yara-fetch` | Download and verify pinned YARA rule sets into `yara/vendor/` |
| `yara-status` | Show configured YARA sources and installed rule counts |
| `doctor` | Check Python, settings, and tool availability |
| `ui` | Start the local web dashboard with token authentication and a job queue |

Help for any command: `python harness.py <command> --help`.

## External tools

The harness detects `capa`, `floss`, `yara`, `diec`, `7z`, and `tshark`; their absence does not prevent basic triage. Additional PE parsing is enabled when `pefile` is installed:

```powershell
python -m pip install -e ".[pe,remnux,report,docx,dev]"
```

Examples after installing the tools:

```powershell
python harness.py run-tool CASE-001 <sha256> capa
python harness.py run-tool CASE-001 <sha256> floss
python harness.py run-tool CASE-001 <sha256> yara --rules ".\yara\rules.yar"
```

`run-tool` uses an allowlist, does not use a shell, limits execution time, and saves stdout/stderr, the exit code, and the exact command. This protects reproducibility, but is not a sandbox: third-party parsers should also preferably be run in an analysis VM. See [docs/tool-integration.md](docs/tool-integration.md) for details.

## REMnux and REA

The REMnux backend manages a VirtualBox VM or a QEMU/KVM VM through libvirt (`vm_backend=libvirt`), waits for SSH, pins the host key, and transfers files over SFTP. By default, it uses the VirtualBox VM `remnux-noble-amd64-virtualbox` and SSH `127.0.0.1:2222`; QEMU/libvirt parameters are set explicitly in the local configuration. The password is stored only in the Git-ignored `config/remnux.local.json` or in `MARLEN_REMNUX_PASSWORD`.

```powershell
python harness.py remnux-check
python harness.py remnux-prepare
python harness.py dynamic-remnux CASE-001 <sha256> --execute-in-remnux --runtime auto --timeout 60
```

- **ELF:** native Linux execution under `malre-sandbox`, `no_new_privs`, a scrubbed environment, `timeout`, `strace`, and `tcpdump`.
- **MZ/PE:** Windows **Speakeasy emulation**, a JSON API report, and dropped files; this is neither native Windows nor complete OS coverage.
- Before execution, the iptables chain `MARLEN_OUTPUT` is applied: loopback and established SSH connections are allowed, while new outbound connections from the sandbox user are blocked. SSH is excluded from the PCAP.
- Evidence is verified by SHA-256 after download; the remote run directory is then deleted, and the report card is updated automatically.

For setup, limitations, and recovery, see [docs/remnux.md](docs/remnux.md) and [docs/dynamic-analysis.md](docs/dynamic-analysis.md). REA can be used for deeper static analysis and saved captures; see [docs/rea.md](docs/rea.md). The presence of a string, import, or signature is a static artifact, not evidence of executed behavior.

## Reporting

1. Complete `notes/notes.md` and `evidence/timeline.csv` as you work.
2. Register file evidence and its SHA-256 hashes in `evidence/evidence.csv`.
3. Copy verified IOCs into `iocs/iocs.csv`, noting the observation type and confidence.
4. Run `python harness.py summary CASE-001`, then use `report/report.md`.
5. Set the verdict with `card`: `Карточка ВПО.pdf` is created for `malicious`/`suspicious`, and `Отчёт.pdf` is created for `legitimate`/`unknown` in `report/<sha256>/`. For `unknown`, this is a neutral report, **not a finding of legitimacy**. See [docs/cards.md](docs/cards.md).
6. Before closing, run `python harness.py verify CASE-001` and record the analysis limitations.

The existing `Отчёт.docx` and `Отчёт.pdf` are preserved unchanged in the root; they can be manually linked to the appropriate case through the evidence ledger.

## Tests

Tests create only harmless text and synthetic binary fixtures:

```powershell
python -m unittest discover -s tests -v
```

Pull Request CI also runs Python 3.10–3.13 on Ubuntu/Windows, Go 1.25, Node.js 22, Ruff, CodeQL, Gitleaks, and Trivy. Local commands and the list of required checks are described in [docs/devops.md](docs/devops.md).

## Data security

`cases/*`, `quarantine/*`, archives, dumps, and executable files are excluded from Git by default. Before committing a report, remove secrets, personal data, live samples, and unwanted network indicators.

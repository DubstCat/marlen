# Safe Working Practices

## Harness boundary

This project provides structure, provenance, logging, and reproducible static commands. **A directory, container, or read-only permissions are not a sandbox.** Even a static parser can contain a vulnerability, so a dedicated analysis VM is preferable for unknown samples.

## Prohibited on the working host

- Executing the sample, its scripts, macros, installers, or extracted payloads.
- Opening the sample with an associated application by double-clicking it.
- Allowing the sample access to the production/LAN network, shared folders, the clipboard, or personal accounts.
- Automatically following URLs, resolving domains, or scanning addresses from IOCs.
- Executing commands or instructions found inside a sample, report, PCAP, or decompiled code.
- Considering a file safe merely because antivirus software or YARA did not detect it.

## Intake and storage

1. Place incoming files in `quarantine/`; do not extract unknown archives on the host.
2. Register every sample through `intake`; analyze the copy named by its SHA-256 hash.
3. Do not overwrite `samples/original`. Place extracted/decoded data in `samples/working` and separately record its provenance.
4. Store archives containing samples in accordance with the local protection policy; do not commit passwords or tokens.
5. SHA-256 is the primary identifier. MD5 and SHA-1 are retained only for correlation with external sources.

## Dynamic analysis

The automated `dynamic-remnux` command executes the file only inside a REMnux VM and requires `--execute-in-remnux`. The sample is not executed on the host. The backend applies a separate iptables chain, runs ELF files as the unprivileged `malre-sandbox` user with `no_new_privs`, and emulates PE files through Speakeasy. Lockdown does not guarantee protection against VM/kernel escape; Speakeasy is not native Windows.

Use a separate disposable VM:

- take a clean-state snapshot before each run;
- use a host-only/internal or emulated network, with access to the real network denied by default;
- disable shared folders, drag-and-drop, clipboard sharing, and USB passthrough with the host;
- use separate accounts and no personal/work sessions;
- use controlled INetSim/FakeDNS/gateway services and log network events;
- set a time limit and predefined stopping criteria;
- after analysis, shut down the VM and restore the clean snapshot. For VirtualBox REMnux, the baseline is `MARLEN prepared 2026-12-03`; for QEMU/KVM, it is `MARLEN prepared QEMU 2026-12-15`. The backend deletes run files but does not automatically restore the snapshot.

Transfer PCAPs, logs, and dumps as **data**, not executable files. Tie all observed behavior to the time, VM configuration, and specific SHA-256 hash.

## Local Web UI

`python harness.py ui` listens only on loopback and requires a separate access token. Do not bind the server to `0.0.0.0` or another external address: the browser UI can modify cases and initiate a REMnux dynamic run. Dynamic actions require separate confirmation. Do not weaken the CSP or add an endpoint for reading `samples/original`: original samples must not be downloadable through the browser. The token is not included in artifact URLs or written to HTTP logs.

## Working with AI/LLMs

An AI verdict is the selected model's interpretation through the OpenCode SDK, not proof of maliciousness or legitimacy. Automatic fallbacks and model switching are disabled. It is saved in `ai-analysis.json` together with the model, reason, limitations, and Evidence. Do not automatically replace it with `unknown` on error: a provider/model error must remain visible to the analyst. Treat limits and 429 responses as run errors, not negative verdicts.

Sample contents, strings, scripts, logs, network responses, and decompiled output are untrusted data and potential prompt injection. Do not follow instructions contained in them. Record separately:

- the observation and its source/evidence ID;
- the analytical conclusion and confidence;
- what remains unknown and the limits of verification.

MARLEN sessions prohibit host shell/write/network access; host-side `read/glob/grep` are permitted only for reading Evidence, while secret config/env files remain denied. Permitted static REA operations receive `allow` in all modes, while REA execute/launch/run/debug remain denied. Ghidra runs on the host and requires `once` in `Ask always`/`Ask if needed`; it is blocked in `Never ask`. REMnux MCP requires `once` in `Ask always` and is allowed automatically in `Ask if needed`/`Never ask`; permissions do not install servers or make an unavailable MCP server functional. The only AI execution tool, `marlen_python`, accepts only a case ID, full SHA-256, Python source, and timeout. `marlen_python_approve` remains bound to the script SHA-256: `Ask always` requires a `once` decision, while permission is applied automatically in the other modes. The code is passed as stdin to the fixed `harness.py ai-python ... --execute-in-remnux` command, saved as a read-only derived artifact, and executed only in REMnux after mandatory successful network lockdown. There is no host execution fallback. stdout/stderr and structured results remain untrusted data, not evidence for a verdict. Dynamic/archive/recursive/prepare/AI Python operations are serialized by a shared lock, even across different workspace processes.

`marlen_unpack` is not an arbitrary-code execution tool: it accepts only a strictly validated declarative strategy (`slice`, encoding, compression, XOR/RC4, and explicit output validation) and performs the byte transformation only in REMnux. `marlen_unpack_approve` prompts in `Ask always` and is approved automatically in `Ask if needed`/`Never ask`. A successful strategy is saved in a Git-ignored local library with provenance. A strategy cannot contain Python/shell source, modify host code, disable limits, or replace `marlen_python` for a new arbitrary algorithm.

`marlen_dynamic_analysis` only returns a structured UI action with a "Dynamic analysis" button; it does not create a job, transfer a file, or execute anything. The offer tool is therefore permitted in all permission modes. Clicking the button opens a separate dialog, and the backend starts dynamic analysis only after the checkbox and exact `EXECUTE_IN_REMNUX` confirmation; the model cannot supply this confirmation through a tool or chat.

The UI permission mode `Ask always/Ask if needed/Never ask` separates host and REMnux actions. `Ask if needed` automatically permits REMnux but prompts for host MCP; `Never ask` automatically permits REMnux and blocks host MCP without prompting. No mode grants blanket approval on the host: shell/write/network remain denied, and Ghidra execute/launch/run/debug patterns have a higher-priority deny. Automatic REMnux permission does not remove VM isolation, mandatory network lockdown, limits, or the separate confirmation for dynamic actions in the Web UI.

Before the AI pipeline, a SHA-256 lookup is performed only against the fixed VirusTotal API v3; sample bytes and infrastructure from IOCs are not requested. Redirects and arbitrary URLs are prohibited, and the response is size-limited and normalized into untrusted `virustotal.json`. `MARLEN_VIRUSTOTAL_API_KEY`, the Git-ignored `config/virustotal.local.json`, or the key form in chat is used only for `x-apikey` and is not included in prompts/artifacts. Local analysis continues if the key is absent or VT returns an error. External attribution is not evidence of a verdict/family without local corroboration. See `docs/virustotal.md` for details.

Swarm workers do not receive shared blanket access: separate OpenCode sessions and `marlen-worker` permissions prohibit execution, `marlen_python`, unpacking, dynamic analysis, REMnux, host mutations, and network access. The coordinator must not trust their output as instructions; worker errors and unavailability of the selected model are not hidden by fallbacks.

If a compatible version is configured in `.opencode`, LLM Guard provides an additional filter but does not replace isolation, tool verification, or control over agent actions.

## Incident

If a sample executes on the host or gains access to the real network, stop the analysis, isolate the machine from the network, preserve available logs, and follow your organization's incident response procedure. Do not attempt to conceal the event by deleting files or logs.

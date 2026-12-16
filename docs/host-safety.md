# Protection against sample execution on the host

MARLEN uses several independent barriers:

1. **Intake, not execution.** The file is copied as `<sha256>.bin`, assigned read-only mode and SHA-256 provenance. The extension/filename does not trigger CreateProcess/ShellExecute.
2. **Only byte-oriented static analysis on the host.** Triage, strings, IOC, and the PE parser read bytes. External tools are available only through an allowlist, and `external_tools_execute_sample=false`.
3. **ZIP as data only.** Members are extracted in REMnux with count/size/path limits. REA/Ghidra may download derived read-only `.bin` files with separate SHA-256 hashes/provenance: this is static analysis, not opening/executing an executable file.
4. **OpenCode session deny-by-default.** Host shell/edit/write/network/subagents/skills are denied. `.env*` and `remnux.local.json` are denied for reading.
5. **REA static allowlist.** Only the listed static operations are allowed through `ask`. Runtime/debug/GDB and unlisted tools remain denied. Ghidra debug/execute/launch/run patterns are denied.
6. **AI Python only in REMnux.** `marlen_python` does not invoke local Python for model code. The fixed trusted CLI receives the source through stdin, saves it as a derived artifact, and executes it only in the VM after applying `marlen_python_approve` according to the permission mode and mandatory successful network lockdown. In `Ask always`, `once` is required; in `Ask if needed`/`Never ask`, REMnux permission is granted automatically without a host execution fallback.
7. **Dynamic execution is not mixed with static analysis.** Explicit user confirmation, `--execute-in-remnux`, a prepared sandbox user, no_new_privs, and lockdown are required. There is no host fallback.
8. **Integrity and serialization.** The original hash is verified again before VM upload. Dynamic/archive/AI Python operations share an OS-backed REMnux lock.

Important: the REA/Ghidra analysis database and decompilation are static operations. This does not guarantee the safety of the MCP server itself or its implementation; trust only explicitly configured local servers and inspect the arguments in the permission dialog. No sample text, tool output, or model response is treated as permission to execute.

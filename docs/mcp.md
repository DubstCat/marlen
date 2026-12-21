# MCP tools in MARLEN

MARLEN does not download MCP servers or modify their global configuration. OpenCode itself connects the configured servers for the selected workspace. Session rules add `ask` for `remnux_*`, `ghidra_*`, `ghidra-mcp_*`, and a limited REA static allowlist (`open/close binary`, symbols/strings/imports/sections/xref/disassemble/decompile/read/search/get/list). Other REA tools receive no permission; Ghidra debugger/GDB/execute/launch/run paths are additionally denied. The UI shows the action/resources before `once` or `reject`.

## Current options

- **REA**: static reverse engineering, symbols, pseudocode/decompilation, and other read-only analysis operations. This is a working alternative to a separate Ghidra MCP if the REA provider is connected.
- **REMnux**: VM-backed operations. Dynamic execution requires an existing safe REMnux configuration and lockdown; permission does not waive these requirements.
- **Ghidra MCP**: supported by action name, but requires a working local installation and the correct bridge path. MARLEN does not automatically repair or rewrite third-party absolute paths.

Example machine-local Ghidra entry in `opencode.jsonc` (do not copy it into a portable archive):

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "ghidra": {
      "type": "local",
      "command": ["python", "{env:GHIDRA_MCP_SCRIPT}", "--ghidra-server", "http://127.0.0.1:8080/"],
      "enabled": true
    }
  }
}
```

Passwords and sample-specific ingest roots are not included in the MARLEN portable package. Use environment variables and a separate configuration on each computer. Check `opencode mcp list`: `connected` refers to the MCP transport, not the correctness of a particular analysis. All tool output remains untrusted data.

export const PERMISSION_MODES = Object.freeze(["always", "needed", "never"])

export function normalizePermissionMode(value) {
  const mode = String(value || "always").trim().toLowerCase()
  return PERMISSION_MODES.includes(mode) ? mode : "always"
}

const reaStaticActions = [
  "rea_open_binary", "rea_binary_session", "rea_close_binary", "rea_batch_decompile",
  "rea_list_*", "rea_get_*", "rea_read_*", "rea_search_*", "rea_find_*",
  "rea_decompile_*", "rea_disassemble_*", "rea_xref*", "rea_strings_*",
  "rea_symbols_*", "rea_imports_*", "rea_exports_*", "rea_sections_*",
  "rea_callgraph_*", "rea_analyze_*", "rea_inspect_*",
]

const remnuxReadOnlyActions = [
  "remnux_check_tools", "remnux_list_files", "remnux_get_file_info",
  "remnux_suggest_tools", "remnux_analyze_file", "remnux_verify_string_usage",
  "remnux_check_behavior_prerequisites", "remnux_compare_files", "remnux_extract_iocs",
]

export function workerPermissions() {
  // Workers may inspect existing Evidence and static REA data, but cannot invoke
  // MARLEN execution/unpack/dynamic actions or any other mutating capability.
  return sessionPermissions("never").filter((rule) => !rule.action.startsWith("marlen_") && !rule.action.startsWith("remnux_"))
}

export function sessionPermissions(value = "always") {
  const mode = normalizePermissionMode(value)
  const remnuxEffect = mode === "always" ? "ask" : "allow"
  const hostMCPEffect = mode === "never" ? "deny" : "ask"
  const rules = [
    { action: "*", resource: "*", effect: "deny" },
    { action: "read", resource: "*", effect: "allow" },
    { action: "glob", resource: "*", effect: "allow" },
    { action: "grep", resource: "*", effect: "allow" },
    { action: "read", resource: "*.env", effect: "deny" },
    { action: "read", resource: "*.env.*", effect: "deny" },
    { action: "read", resource: "*remnux.local.json", effect: "deny" },
    { action: "marlen_python", resource: "*", effect: "allow" },
    { action: "marlen_python_approve", resource: "*", effect: remnuxEffect },
    { action: "marlen_unpack", resource: "*", effect: "allow" },
    { action: "marlen_unpack_approve", resource: "*", effect: remnuxEffect },
    { action: "marlen_dynamic_analysis", resource: "*", effect: "allow" },
    { action: "remnux_*", resource: "*", effect: remnuxEffect },
    ...remnuxReadOnlyActions.map((action) => ({ action, resource: "*", effect: remnuxEffect })),
    { action: "ghidra_*", resource: "*", effect: hostMCPEffect },
    { action: "ghidra-mcp_*", resource: "*", effect: hostMCPEffect },
    ...reaStaticActions.map((action) => ({ action, resource: "*", effect: "allow" })),
    { action: "rea_*debug*", resource: "*", effect: "deny" },
    { action: "rea_*execute*", resource: "*", effect: "deny" },
    { action: "rea_*launch*", resource: "*", effect: "deny" },
    { action: "rea_*run*", resource: "*", effect: "deny" },
    { action: "ghidra_*debug*", resource: "*", effect: "deny" },
    { action: "ghidra-mcp_*debug*", resource: "*", effect: "deny" },
    { action: "ghidra_*execute*", resource: "*", effect: "deny" },
    { action: "ghidra-mcp_*execute*", resource: "*", effect: "deny" },
    { action: "ghidra_*launch*", resource: "*", effect: "deny" },
    { action: "ghidra-mcp_*launch*", resource: "*", effect: "deny" },
    { action: "ghidra_*run*", resource: "*", effect: "deny" },
    { action: "ghidra-mcp_*run*", resource: "*", effect: "deny" },
  ]
  return rules
}

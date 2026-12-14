import test from "node:test"
import assert from "node:assert/strict"
import { normalizePermissionMode, sessionPermissions, workerPermissions } from "./permissions.mjs"

function effect(rules, action) {
  return rules.find((rule) => rule.action === action && rule.resource === "*")?.effect ?? rules.find((rule) => rule.action === "*" && rule.resource === "*")?.effect
}

test("permission mode normalization is fail-closed to current behavior", () => {
  assert.equal(normalizePermissionMode(undefined), "always")
  assert.equal(normalizePermissionMode("needed"), "needed")
  assert.equal(normalizePermissionMode("never"), "never")
  assert.equal(normalizePermissionMode("invalid"), "always")
  assert.equal(normalizePermissionMode("ALWAYS"), "always")
})

test("Ask always preserves approval prompts except static REA", () => {
  const rules = sessionPermissions("always")
  assert.equal(effect(rules, "rea_open_binary"), "allow")
  assert.equal(effect(rules, "remnux_analyze_file"), "ask")
  assert.equal(effect(rules, "marlen_python_approve"), "ask")
  assert.equal(effect(rules, "marlen_unpack_approve"), "ask")
  assert.equal(effect(rules, "marlen_dynamic_analysis"), "allow")
})

test("Ask if needed allows REMnux but asks for host MCP operations", () => {
  const rules = sessionPermissions("needed")
  assert.equal(effect(rules, "rea_open_binary"), "allow")
  assert.equal(effect(rules, "ghidra_*"), "ask")
  assert.equal(effect(rules, "remnux_analyze_file"), "allow")
  assert.equal(effect(rules, "marlen_python_approve"), "allow")
  assert.equal(effect(rules, "marlen_unpack_approve"), "allow")
  assert.equal(effect(rules, "remnux_*"), "allow")
  assert.equal(effect(rules, "marlen_dynamic_analysis"), "allow")
  assert.equal(effect(rules, "read"), "allow")
  assert.equal(effect(rules, "*"), "deny")
})

test("Swarm workers deny execution, unpacking, dynamic and REMnux actions", () => {
  const rules = workerPermissions()
  assert.equal(effect(rules, "read"), "allow")
  assert.equal(effect(rules, "rea_get_*"), "allow")
  for (const action of ["marlen_python", "marlen_python_approve", "marlen_unpack", "marlen_dynamic_analysis", "remnux_analyze_file", "write", "network"]) {
    assert.equal(effect(rules, action), "deny", action)
  }
})

test("Never ask allows isolated REMnux operations but blocks host MCP prompts", () => {
  const rules = sessionPermissions("never")
  assert.equal(effect(rules, "rea_open_binary"), "allow")
  assert.equal(effect(rules, "ghidra_*"), "deny")
  assert.equal(effect(rules, "remnux_analyze_file"), "allow")
  assert.equal(effect(rules, "marlen_python_approve"), "allow")
  assert.equal(effect(rules, "marlen_unpack_approve"), "allow")
  assert.equal(effect(rules, "remnux_*"), "allow")
  assert.equal(effect(rules, "ghidra_*debug*"), "deny")
  assert.equal(effect(rules, "ghidra-mcp_*run*"), "deny")
  assert.equal(effect(rules, "rea_*debug*"), "deny")
  assert.equal(effect(rules, "marlen_dynamic_analysis"), "allow")
  assert.equal(effect(rules, "read"), "allow")
  assert.equal(effect(rules, "*"), "deny")
})

# Permission modes

The chat composer has a **Permissions** selector next to the model and reasoning settings. The selection is saved in the browser's `localStorage` and passed as `permission_mode` to `/api/analysis` and `/api/chat`. The sidecar records the mode in session metadata `marlenPermissionMode` and applies it to the next message; the model and chat history do not change.

## Ask always

A permission prompt is shown for Ghidra/REMnux, `marlen_python_approve`, `marlen_unpack_approve`, and other actions requiring a decision. Allowed static REA operations receive `allow` without a prompt. `once/reject` decisions continue to work manually.

## Ask if needed

REMnux operations receive `allow`, including `remnux_run_tool`, AI-authored Python through `marlen_python_approve`, and new unpack strategies through `marlen_unpack_approve`. VM isolation, network lockdown, limits, and schemas continue to apply.

Allowed static REA operations receive `allow` in all modes. Ghidra/Ghidra MCP runs on the host and receives `ask`. Host-side `read/glob/grep` remains `allow`; shell/write/network and unknown host actions remain `deny`. REA/Ghidra execute/launch/run/debug is always `deny`.

## Never ask

Permission prompts are not displayed. REMnux operations receive `allow` under the same isolation conditions, while Ghidra host MCP receives `deny`:

- allowed static REA operations receive `allow`, but REA execute/launch/run/debug remains `deny`;
- Ghidra/Ghidra MCP does not run;
- AI-authored Python and unpack strategies execute only in REMnux;
- host shell/write/network and execute/launch/run/debug patterns remain `deny`.

This mode **is not blanket approval on the host** and does not bypass SAFETY.md. It is intended for autonomous operation inside an isolated REMnux VM without host-side MCP.

## Implementation

- `sidecar/permissions.mjs` — ordered permission rules and `normalizePermissionMode`; an invalid mode falls back to `always`.
- `sidecar/index.mjs` — applies the rules when creating and updating a session.
- `internal/marlen/legacy.go` — passes the mode to the sidecar.
- `internal/marlen/static/app.js` — selector, persistence, and submission of the mode.
- `sidecar/permissions.test.mjs` — verifies effects and hard-deny precedence.

The last matching rule takes precedence, so execute/launch/run/debug patterns remain `deny` regardless of the mode.

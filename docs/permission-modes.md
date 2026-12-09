# Permission modes

В chat composer рядом с моделью и reasoning находится переключатель **Permissions**. Выбор сохраняется в `localStorage` браузера и передаётся как `permission_mode` в `/api/analysis` и `/api/chat`. Sidecar записывает режим в session metadata `marlenPermissionMode` и применяет его к следующему сообщению; модель и история чата не меняются.

## Ask always

Permission-запрос показывается для Ghidra/REMnux, `marlen_python_approve`, `marlen_unpack_approve` и других действий, требующих решения. Разрешённые static REA operations получают `allow` без запроса. Решения `once/reject` продолжают работать вручную.

## Ask if needed

REMnux operations получают `allow`, включая `remnux_run_tool`, AI-authored Python через `marlen_python_approve` и новые unpack strategies через `marlen_unpack_approve`. Изоляция VM, network lockdown, лимиты и schemas продолжают применяться.

Разрешённые static REA operations получают `allow` во всех режимах. Ghidra/Ghidra MCP выполняются на хосте и получают `ask`. Host-side `read/glob/grep` остаются `allow`; shell/write/network и неизвестные host actions остаются `deny`. REA/Ghidra execute/launch/run/debug всегда `deny`.

## Never ask

Permission-запросы не отображаются. REMnux operations получают `allow` на тех же условиях изоляции, а Ghidra host MCP получают `deny`:

- разрешённые static REA operations получают `allow`, но REA execute/launch/run/debug остаются `deny`;
- Ghidra/Ghidra MCP не запускаются;
- AI-authored Python и unpack strategies выполняются только в REMnux;
- host shell/write/network и execute/launch/run/debug patterns остаются `deny`.

Этот режим **не является blanket approval на хосте** и не обходит SAFETY.md. Он предназначен для автономной работы внутри изолированной REMnux VM без host-side MCP.

## Реализация

- `sidecar/permissions.mjs` — ordered permission rules и `normalizePermissionMode`; недействительный режим возвращается к `always`.
- `sidecar/index.mjs` — применение правил при создании и обновлении сессии.
- `internal/marlen/legacy.go` — передача режима в sidecar.
- `internal/marlen/static/app.js` — select, сохранение и отправка режима.
- `sidecar/permissions.test.mjs` — проверка effects и hard-deny приоритетов.

Последнее matching правило имеет приоритет, поэтому execute/launch/run/debug patterns остаются `deny` независимо от режима.

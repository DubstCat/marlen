# Permission modes

В chat composer рядом с моделью и reasoning находится переключатель **Permissions**. Выбор сохраняется в `localStorage` браузера и передаётся как `permission_mode` в `/api/analysis` и `/api/chat`. Sidecar записывает режим в session metadata `marlenPermissionMode` и применяет его к следующему сообщению; модель и история чата не меняются.

## Ask always

Текущее поведение: permission-запрос показывается для REA/Ghidra/REMnux, `marlen_python_approve`, `marlen_unpack_approve` и других действий, требующих решения. Решения `once/reject` продолжают работать вручную.

## Ask if needed

Read-only static actions получают `allow`: разрешённые REA/Ghidra static operations и узкий список REMnux read-only inspections. Это не разрешение runtime/debug/write/network операций.

`marlen_python_approve`, `marlen_unpack_approve`, `remnux_run_tool` и прочие не-whitelisted или потенциально опасные операции получают `ask`.

## Never ask

Permission-запросы не отображаются. Read-only static actions получают `allow`, но обязательные approval-операции получают `deny`:

- AI-authored Python через `marlen_python_approve`;
- новые unpack strategies через `marlen_unpack_approve`;
- `remnux_run_tool` и другие не-whitelisted действия;
- execute/launch/run/debug patterns.

Этот режим **не является blanket approval** и не обходит SAFETY.md. Он предназначен для read-only анализа; защищённые операции завершатся с ошибкой разрешения вместо скрытого запуска.

## Реализация

- `sidecar/permissions.mjs` — ordered permission rules и `normalizePermissionMode`; недействительный режим возвращается к `always`.
- `sidecar/index.mjs` — применение правил при создании и обновлении сессии.
- `internal/marlen/legacy.go` — передача режима в sidecar.
- `internal/marlen/static/app.js` — select, сохранение и отправка режима.
- `sidecar/permissions.test.mjs` — проверка effects и hard-deny приоритетов.

Последнее matching правило имеет приоритет, поэтому execute/launch/run/debug patterns остаются `deny` независимо от режима.

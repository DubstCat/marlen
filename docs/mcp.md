# MCP tools в MARLEN

MARLEN не скачивает MCP-серверы и не меняет их глобальную конфигурацию. OpenCode сам подключает настроенные серверы для выбранного workspace. Session rules добавляют `ask` для `remnux_*`, `ghidra_*`, `ghidra-mcp_*` и ограниченного static allowlist REA (`open/close binary`, symbols/strings/imports/sections/xref/disassemble/decompile/read/search/get/list). Другие REA tools не получают разрешения; debugger/GDB/execute/launch/run-пути Ghidra дополнительно deny. UI показывает action/resources перед `once` или `reject`.

## Текущие варианты

- **REA**: static reverse engineering, symbols, pseudocode/decompile и другие read-only analysis operations. Это рабочая альтернатива отдельному Ghidra MCP, если provider REA подключён.
- **REMnux**: VM-backed operations. Dynamic execution требует существующей безопасной REMnux конфигурации и lockdown; permission не отменяет эти требования.
- **Ghidra MCP**: поддерживается по имени action, но требует рабочей локальной установки и корректного пути к bridge. MARLEN не исправляет и не переносит чужие absolute paths автоматически.

Пример machine-local Ghidra entry в `opencode.jsonc` (не копируйте его в portable archive):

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

Пароли и sample-specific ingest roots не включаются в MARLEN portable package. Используйте переменные окружения и отдельную конфигурацию на каждом компьютере. Проверяйте `opencode mcp list`: `connected` относится к транспорту MCP, а не к правильности конкретного анализа. Любой tool output остаётся недоверенными данными.

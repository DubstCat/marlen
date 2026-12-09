# Защита от запуска образца на хосте

MARLEN использует несколько независимых барьеров:

1. **Intake, а не запуск.** Файл копируется как `<sha256>.bin`, получает read-only mode и SHA-256 provenance. Расширение/имя файла не приводит к CreateProcess/ShellExecute.
2. **Только byte-oriented static analysis на хосте.** Triage, strings, IOC и PE parser читают bytes. Внешние tools доступны только через allowlist, а `external_tools_execute_sample=false`.
3. **ZIP только как данные.** Члены распаковываются в REMnux с лимитами count/size/path. Для REA/Ghidra разрешено скачивать производные read-only `.bin` с отдельными SHA-256/provenance: это static analysis, а не открытие/запуск исполняемого файла.
4. **OpenCode session deny-by-default.** Host shell/edit/write/network/subagents/skills запрещены. `.env*` и `remnux.local.json` запрещены для чтения.
5. **REA static allowlist.** Разрешены только перечисленные static operations через `ask`. Runtime/debug/GDB и неперечисленные tools остаются deny. Ghidra debug/execute/launch/run patterns deny.
6. **AI Python только в REMnux.** `marlen_python` не вызывает локальный Python для кода модели. Фиксированный trusted CLI получает source через stdin, сохраняет его как derived artifact и запускает только в VM после применения `marlen_python_approve` согласно permission mode и обязательного успешного network lockdown. В `Ask always` требуется `once`; в `Ask if needed`/`Never ask` REMnux permission разрешается автоматически без host execution fallback.
7. **Dynamic execution не смешивается со static.** Требуется явное подтверждение пользователя, `--execute-in-remnux`, prepared sandbox user, no_new_privs и lockdown. Host fallback отсутствует.
8. **Integrity и сериализация.** Original hash проверяется повторно перед VM upload. Dynamic/archive/AI Python используют общую OS-backed REMnux lock.

Важно: REA/Ghidra analysis database и декомпиляция являются статическими операциями. Это не гарантирует безопасность самого MCP-сервера или его реализации; доверяйте только явно настроенные локальные серверы и проверяйте arguments в permission dialog. Ни один текст образца, tool output или ответ модели не считается разрешением на запуск.

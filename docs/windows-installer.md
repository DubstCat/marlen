# Windows installer

`MARLENSetup.exe` устанавливает MARLEN как обычную per-user программу в `%LOCALAPPDATA%\Programs\MARLEN` и создаёт ярлыки в Start Menu и, опционально, на рабочем столе. Права администратора и системные Python/Node не требуются. Обновление выполняется поверх той же версии каталога; workspace пользователя не удаляется при обновлении или удалении.

## Что включено

- Go `marlen.exe`, `harness.py`, templates и текущая статика UI;
- CPython 3.13.9 с `pe`, `remnux`, `report`, `docx` dependencies;
- Node.js 22.24.0 и `sidecar/node_modules`;
- OpenCode CLI 1.19.6 и `@opencode/plugin` 2.4.4;
- launcher с путями к bundled runtimes и `runtime-provenance.json`.

Секреты, cases, samples, logs, quarantine, `remnux.local.json`, `virustotal.local.json`, `attribution.local.json`, host keys и preflight не включаются. Python/Node/OpenCode скачиваются только на этапе CI build и проверяются по SHA-256. Пользователю не нужно выполнять dependency bootstrap.

## Установка и первый запуск

1. Скачайте `MARLENSetup.exe` из GitHub Actions artifact `marlen-windows-installer` и проверьте `MARLENSetup.sha256`.
2. Запустите installer. Подпись Authenticode пока не настроена, поэтому Windows SmartScreen может показать предупреждение — проверяйте hash и источник.
3. Ярлык запускает `Launch-Marlen.ps1` с `-ExecutionPolicy Bypass` только для этого файла, без смены системной политики.
4. При первом запуске выберите **светлую или тёмную тему**, рабочую папку и при необходимости REMnux password. Тема переключается позже кнопкой **«Тема»** в левом меню.
5. Workspace по умолчанию — `Documents\MARLEN`, UI preferences — `%LOCALAPPDATA%\MARLEN\config`. Каталог приложения не требует записи.

Тихая установка: `MARLENSetup.exe /VERYSILENT /NORESTART`. Удаление выполняется через Apps & Features или `unins000.exe`; пользовательские кейсы не удаляются.

## REMnux и провайдеры

VirtualBox, REMnux OVA и provider credentials не входят в installer из-за размера и правил безопасности. Мастер может **подготовить уже существующую VM**, но сам не скачивает и не импортирует её. Сначала:

1. Установите VirtualBox и официальную REMnux VM `remnux-noble-amd64-virtualbox`.
2. Настройте `127.0.0.1:2222 -> guest:22`, без shared folders, clipboard и drag-and-drop.
3. В мастере введите локальный SSH password и выберите **«Сохранить и подготовить REMnux»** или пропустите этот шаг и выполните «Песочница → Подготовить» позже.

Prepare изменяет firewall/persistent lockdown в VM и выполняется только по явному действию. Он не создаёт VM, snapshot или гарантирует изоляцию. См. `docs/remnux.md`.

OpenCode/provider model configuration выполняется отдельно; автоматических fallback модели нет. VirusTotal API key можно сохранить прямо в VT-карточке чата в Git-ignored `config/virustotal.local.json` рабочей папки.

## CI

`.github/workflows/windows-installer.yml` запускается вручную и по тегам `v*`. Сборка выполняет Python/Go/Node tests, создаёт portable bundle, скачивает runtimes по pinned SHA-256, компилирует Inno Setup, выполняет silent install и smoke test: импорт Python packages, Node/OpenCode versions, authenticated HTTP, theme save и отсутствие секретов в install tree. REMnux prepare и реальные образцы в CI не запускаются.

Локальный аналог:

```powershell
python tools/build_portable.py --target windows-amd64
python tools/fetch_windows_dependencies.py dist/marlen-windows-amd64
& "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" /Qp installer/marlen.iss
& tools/smoke_windows_installer.ps1 -Staging dist/marlen-windows-amd64
```

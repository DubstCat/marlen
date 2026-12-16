# Malware Reverse Engineering Harness

Воспроизводимое рабочее пространство для статического и динамического анализа вредоносных программ. Базовые команды работают на Python 3.10+ и **никогда не запускают исследуемый образец на Windows-хосте**. Dynamic analysis выполняется только внутри подготовленной REMnux VM после явного флага подтверждения.

> Эта папка — органайзер и источник provenance, а не граница безопасности. Динамический анализ выполняйте только в отдельной одноразовой VM без доступа к рабочей сети. См. [SAFETY.md](SAFETY.md) и [docs/host-safety.md](docs/host-safety.md).

## Быстрый старт

Требования AI Web UI: Python 3.10+, Node.js 22+, OpenCode 2.x и настроенный provider. Go нужен только для сборки из исходников. Workspace можно выбрать флагом `--workspace` (или существующим `--root`), `MARLEN_WORKSPACE` и кнопкой «Выбрать папку» в sidebar. `MARLEN_APP_ROOT`/`--app-root` задаёт отдельный каталог приложения; по умолчанию он определяется из исходного дерева или расположения portable binary. Активные jobs блокируют горячую смену workspace.

Локальная веб-панель:

```powershell
go run ./cmd/marlen --no-browser
```

Команда выведет URL с access token и откроет браузер (уберите `--no-browser`, чтобы открыть автоматически). Go-приложение использует официальный `@opencode/client` через локальный sidecar; модель AI-анализа выбирается в UI. Подробности — [docs/go-ai.md](docs/go-ai.md). Панель слушает только loopback и включает список «Анализы» со стабильным порядком и восстановимым удалением в `quarantine/deleted-cases`, chat-centric анализ образца, библиотеку «Образцы», «Песочницу» и PDF viewer. Страница анализа — единая беседа: дешёвые scripts сначала собирают компактные стартовые Evidence, затем модель отвечает и может вызывать разрешённые tools. Опциональный Swarm разделяет узкие подзадачи между отдельными worker-моделями, после чего основная coordinator-модель проверяет их выводы; worker permissions запрещают execution, unpack, dynamic и host mutations. Coordinator, reasoning variant, Swarm и worker model выбираются на панели настроек ещё до загрузки файла, а не только после создания анализа. ID анализа создаётся автоматически. Drag-and-drop файла на «Анализ» сразу запускает базовый и статический анализ; на экране остаются только имя файла, этапы и кнопки отчёта. Поддерживаются ZIP-архивы с паролем по умолчанию `infected`; распаковка выполняется только в REMnux с лимитами и без запуска членов. PDF и DOCX формируются по шаблонам `Отчёт.docx/.pdf` для легитимных/unknown и `Карточка ВПО пустая.docx` для suspicious/malicious. Для любого AI-вердикта модель дополнительно использует всю сессию анализа и результаты tools, чтобы заполнить предметные разделы о функционале, процессах, ФС, реестре, сети и защите от анализа; результат с provenance сохраняется в `report-narrative.json`, а для legitimate/unknown предметные страницы добавляются к исходному шаблону с нейтральными заголовками. Preview поддерживает страницы, масштаб кнопками/колёсиком и drag-to-pan. Динамический анализ запускается отдельной кнопкой с подтверждением; модель может предложить эту кнопку в чате, но не может подтвердить запуск. Этапы REMnux и скачанные Evidence отображаются в деталях работы. См. [docs/ui.md](docs/ui.md) и [docs/cards.md](docs/cards.md).

### Electron desktop

Нативная оболочка поверх того же Go/Python backend запускается через `npm --prefix desktop start` (после `npm --prefix desktop ci`). Она использует sandboxed BrowserWindow, только loopback backend и не раскрывает Node/FS/shell API. AppImage для Omarchy собирается через `npm --prefix desktop run build:appimage`; артефакт создаётся в `desktop/dist/`. Подробности — `desktop/README.md`.

### Windows installer

`MARLENSetup.exe` устанавливает per-user программу с ярлыками, bundled Python/Node/OpenCode и мастером первой настройки светлой/тёмной темы, workspace и REMnux. Системные Python/Node не нужны. Сборка выполняется в GitHub Actions по тегу `v*` или вручную; артефакт содержит installer, SHA-256, portable ZIP и runtime provenance. Подробности — [docs/windows-installer.md](docs/windows-installer.md).

### Portable Windows/Linux

```powershell
# На Windows создаёт Windows ZIP с platform-matching node_modules.
python tools/build_portable.py --target windows-amd64
# На Linux аналогично собирается linux-amd64. Для cross-target не копируйте чужие native modules.
python tools/build_portable.py --target linux-amd64 --no-node-modules
```

Готовые архивы создаются в `dist/`. На другой ОС выполните `npm ci --prefix sidecar`, если platform-matching зависимости не включены. В пакет не входят cases, samples, quarantine, логи, tokens и `config/remnux.local.json`. Подробности будут в `PORTABLE.md` внутри архива. Для PDF на Linux используются DejaVu/Liberation Sans либо `MARLEN_FONT_REGULAR`/`MARLEN_FONT_BOLD`.

CLI из корня папки:

```powershell
python harness.py doctor
python harness.py init-case CASE-001 --title "Исследование образца" --analyst "Имя"
python harness.py intake CASE-001 "C:\путь\к\образцу" --source "получен из ..."
python harness.py triage CASE-001 <sha256-или-префикс>
python harness.py iocs CASE-001 <sha256-или-префикс>
python harness.py remnux-check
python harness.py remnux-prepare
python harness.py dynamic-remnux CASE-001 <sha256> --execute-in-remnux --timeout 60
python harness.py card CASE-001 <sha256> --verdict suspicious --confidence medium --verdict-notes "Основание классификации"
python harness.py status CASE-001
python harness.py verify CASE-001
python harness.py set-status CASE-001 closed --notes "Отчёт проверен"
```

Оболочка PowerShell делает то же самое:

```powershell
.\rh.ps1 status CASE-001
```

`intake` копирует файл как `<sha256>.bin`, сохраняет исходное имя только в метаданных, вычисляет SHA-256/SHA-1/MD5, добавляет событие в журнал и помечает копию только для чтения. Исходный файл не изменяется. MD5 используется исключительно для совместимости идентификации, не для проверки целостности.

## Структура

```text
cases/<CASE-ID>/
  case.json                  # карточка кейса и реестр образцов
  samples/original/          # неизменяемые копии, имена = SHA-256
  samples/working/           # рабочие копии/распаковка, не исходники
  artifacts/static/<sha256>/ # triage, строки, IOC-кандидаты
  artifacts/dynamic/<sha256>/<run-id>/ # REMnux result, PCAP, strace, API report
  artifacts/ai-python/<sha256>/<run-id>/ # одобренный script.py, provenance.json, result.json
  artifacts/network/         # PCAP, HAR, DNS-логи
  artifacts/memory/          # дампы и результаты анализа памяти
  evidence/                  # evidence ledger и дополнительные доказательства
  iocs/                      # вручную проверенные IOC, не автоматический шум
  logs/events.jsonl          # chain-of-custody / audit trail
  notes/                     # рабочие заметки
  report/                    # отчёт и автоматические сводки
config/                      # настройки harness
quarantine/                  # необработанные входящие архивы/файлы
AI-MAP.md                    # карта проекта для AI-агентов: файлы, потоки, инварианты
templates/                   # шаблоны новых кейсов
yara/                        # собственные правила YARA
docs/                        # процедуры и интеграции
src/                         # реализация CLI
tests/                       # автономные тесты без вредоносных образцов
```

Автоматические результаты попадают в `artifacts/static`, а в `iocs/` аналитик переносит только подтверждённые индикаторы. Это разделение не даёт выдать строку или зарегистрированный артефакт за наблюдаемое поведение.

## Основные команды

| Команда | Назначение |
|---|---|
| `init-case` | Создать кейс из шаблонов |
| `list-cases` | Показать кейсы и их статус |
| `intake` | Принять образец с хешами и provenance |
| `triage` | Magic bytes, энтропия, строки, базовый PE-разбор |
| `iocs` | Извлечь потенциальные IOC из статических строк |
| `run-tool` | Запустить allowlisted внешний статический анализатор |
| `remnux-check` | Проверить SSH, sudo, инструменты и lockdown |
| `remnux-prepare` | Настроить sandbox user и сетевой lockdown без образца |
| `dynamic-remnux` | ELF native или PE Speakeasy в REMnux + Evidence + карточка |
| `ai-python` | AI-authored Python из stdin только в REMnux после `--execute-in-remnux`, с provenance и лимитами |
| `card` | Создать `Отчёт.pdf` или `Карточка ВПО.pdf` с verdict |
| `summary` | Собрать машинную Markdown-сводку по кейсу |
| `status` | Краткое состояние кейса |
| `set-status` | Перевести кейс в `open`, `in_progress`, `closed` или `archived` |
| `verify` | Повторно проверить SHA-256 и размеры образцов |
| `doctor` | Проверить Python, настройки и доступность инструментов |
| `ui` | Запустить локальную веб-панель с token auth и очередью задач |

Справка по любой команде: `python harness.py <команда> --help`.

## Внешние инструменты

Harness обнаруживает `capa`, `floss`, `yara`, `diec`, `7z` и `tshark`; их отсутствие не мешает базовому triage. Дополнительный PE-разбор включается при установленном `pefile`:

```powershell
python -m pip install -e ".[pe,remnux,report,docx,dev]"
```

Примеры после установки инструментов:

```powershell
python harness.py run-tool CASE-001 <sha256> capa
python harness.py run-tool CASE-001 <sha256> floss
python harness.py run-tool CASE-001 <sha256> yara --rules ".\yara\rules.yar"
```

`run-tool` использует allowlist, не использует shell, ограничивает время выполнения и сохраняет stdout/stderr, код возврата и точную команду. Это защита воспроизводимости, а не sandbox: сторонние парсеры тоже желательно запускать в аналитической VM. Подробности — [docs/tool-integration.md](docs/tool-integration.md).

## REMnux и REA

REMnux backend управляет VirtualBox VM либо QEMU/KVM VM через libvirt (`vm_backend=libvirt`), ожидает SSH, закрепляет host key и передаёт файлы по SFTP. По умолчанию используется VirtualBox VM `remnux-noble-amd64-virtualbox` и SSH `127.0.0.1:2222`; параметры QEMU/libvirt задаются явно в локальном конфиге. Пароль находится только в Git-ignored `config/remnux.local.json` либо в `MARLEN_REMNUX_PASSWORD`.

```powershell
python harness.py remnux-check
python harness.py remnux-prepare
python harness.py dynamic-remnux CASE-001 <sha256> --execute-in-remnux --runtime auto --timeout 60
```

- **ELF:** native Linux execution под `malre-sandbox`, `no_new_privs`, scrubbed environment, `timeout`, `strace`, `tcpdump`.
- **MZ/PE:** Windows **эмуляция Speakeasy**, JSON API report и dropped files; это не native Windows и не полное покрытие ОС.
- Перед запуском применяется iptables chain `MARLEN_OUTPUT`: loopback и established SSH разрешены, новые исходящие соединения sandbox user блокируются. SSH исключён из PCAP.
- Evidence проверяется по SHA-256 после скачивания; затем удалённый run-каталог удаляется, а карточка обновляется автоматически.

Настройка, ограничения и recovery — [docs/remnux.md](docs/remnux.md) и [docs/dynamic-analysis.md](docs/dynamic-analysis.md). REA применим для более глубокого статического анализа и сохранённых captures; см. [docs/rea.md](docs/rea.md). Наличие строки, импорта или сигнатуры — статический артефакт, а не доказательство исполненного поведения.

## Отчётность

1. Заполните `notes/notes.md` и `evidence/timeline.csv` по ходу работы.
2. Регистрируйте файловые доказательства и их SHA-256 в `evidence/evidence.csv`.
3. В `iocs/iocs.csv` переносите проверенные IOC, помечая тип наблюдения и уверенность.
4. Выполните `python harness.py summary CASE-001`, затем используйте `report/report.md`.
5. Задайте verdict через `card`: для `malicious`/`suspicious` создаётся `Карточка ВПО.pdf`, для `legitimate`/`unknown` — `Отчёт.pdf` в `report/<sha256>/`. При `unknown` это нейтральный отчёт, **не заключение о легитимности**. См. [docs/cards.md](docs/cards.md).
6. Перед закрытием выполните `python harness.py verify CASE-001` и зафиксируйте ограничения анализа.

Существующие `Отчёт.docx` и `Отчёт.pdf` сохранены в корне без изменений; их можно вручную связать с нужным кейсом через evidence ledger.

## Тесты

Тесты создают только безвредные текстовые и синтетические бинарные fixtures:

```powershell
python -m unittest discover -s tests -v
```

Pull Request CI дополнительно запускает Python 3.10–3.13 на Ubuntu/Windows, Go 1.25, Node.js 22, Ruff, CodeQL, Gitleaks и Trivy. Локальные команды и список required checks описаны в [docs/devops.md](docs/devops.md).

## Безопасность данных

`cases/*`, `quarantine/*`, архивы, дампы и исполняемые файлы исключены из Git по умолчанию. Перед коммитом отчёта удалите секреты, персональные данные, живые образцы и нежелательные сетевые индикаторы. Папка пока не является Git-репозиторием; Git не инициализировался автоматически.

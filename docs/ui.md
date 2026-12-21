# MARLEN — локальная Web UI

## Запуск

Доступны два режима: Go Web UI через браузер (`go run ./cmd/marlen --no-browser`) и Electron desktop (`npm --prefix desktop start`). Electron использует тот же Go backend на случайном loopback-порту, sandboxed renderer и отдельный AppImage через `npm --prefix desktop run build:appimage`.

## Запуск

```powershell
go run ./cmd/marlen --no-browser
```

Go-команда запускает панель на `127.0.0.1:8765` (или другом выбранном порту), печатает URL со случайным access token и открывает браузер, если убрать `--no-browser`. Для альтернативного порта:

```powershell
go run ./cmd/marlen --port 0 --no-browser
```

Остановка — `Ctrl+C`. Токен действует до остановки процесса; при следующем запуске создаётся новый. Разрешены только loopback hosts: `127.0.0.1`, `localhost`, `::1`. Не используйте `0.0.0.0` и не публикуйте панель через port forwarding.

## Возможности

- **Настройки приложения:** кнопка с шестерёнкой в sidebar открывает отдельный dialog с выбором workspace, светлой/тёмной темы и языка. Настройки сохраняются в `MARLEN_CONFIG_HOME` или `%LOCALAPPDATA%\MARLEN\config`, а не в Program Files. REMnux prepare никогда не запускается автоматически.
- **Язык интерфейса:** кнопка `EN/RU` в окне настроек переключает русский и английский UI без перезапуска. Выбор сохраняется в `language` пользовательского `ui.local.json`, включая Electron со случайным loopback-портом. Evidence, имена образцов и ответы модели не переводятся автоматически.

- **Workspace:** кнопка в sidebar принимает абсолютный путь Windows/Linux, создаёт отсутствующую папку и сохраняет выбор. Переключение запрещено при активных jobs; существующие кейсы и шаблоны не перезаписываются.
- **Анализы:** одна страница со списком исследований и областью загрузки; открытие анализа показывает файл, этапы и чат. Автоматический ID, смена статуса, verify и summary. Карточки сортируются по `created_utc` с детерминированным tie-breaker, поэтому смена статуса не меняет их позицию. Переключатель **«Активный / Неактивный»** в карточке файла и в каждой карточке списка «Мои анализы» сохраняет `open`/`closed` через backend и блокируется во время активной задачи. Нажатие на toggle не открывает карточку. Кнопка **«Удалить»** требует ввода точного case ID, блокируется при любой активной задаче/чате и перемещает весь кейс без изменения содержимого в `quarantine/deleted-cases/<case-id>-<unique>`.
- **Настройки до анализа:** панель над загрузкой позволяет до создания кейса выбрать coordinator model, reasoning variant, Swarm и worker model. Контролы используют тот же state/localStorage, что и чат внутри анализа.
- **Auto-intake:** drag-and-drop на страницу «Анализы» создаёт ID `CASE-YYYYMMDD-HHMMSS-xxxxxx`, использует имя файла как название и сразу запускает базовый triage + статический анализ + OpenCode AI-анализ.
- **Выбор модели:** единый OpenCode-style dialog с поиском и группировкой по провайдерам используется для обеих ролей. Настройки показывают одинаковые карточки `Coordinator → Workers`, компактный accessible switch и понятные описания; reasoning variants предлагаются только coordinator. Модель и reasoning применяются к следующему сообщению через явный `session.switchModel` или к новому анализу. Выбор сохраняется в `localStorage`; недоступная модель не заменяется автоматически. По умолчанию для нового браузера используется `kimi-code-plan-cn/k3.1-pro-highspeed` с `high`, поддерживающая streaming reasoning и read-only tools; ошибки provider/429 показываются как ошибки, а не `unknown`.
- **Chat-centric анализ:** основная страница — единая беседа, без отдельной ленты этапов и второго AI-окна. Дешёвые scripts сначала собирают triage/IOC/ZIP Evidence, затем появляются сворачиваемые технические детали, обычный текстовый ответ без verdict-бейджей и карточка готового отчёта.
- **Минимум данных:** только имя файла, этапы и действия с отчётом; хеши, энтропия и служебные метрики на основном экране не выводятся.
- **Отчёты:** просмотр PDF и скачивание PDF/DOCX на том же экране; в библиотеке также доступны Markdown/JSON. Для ZIP предметом отчёта становится содержимое из recursive/archive Evidence, а внешний контейнер сохраняется только для provenance.
- **VirusTotal в чате:** pipeline первым этапом проверяет SHA-256 в VirusTotal API v3 и показывает результат прямо в чате: детекты, возможное семейство и engine details. Отдельного окна нет. Ключ задаётся через `MARLEN_VIRUSTOTAL_API_KEY`, Git-ignored `config/virustotal.local.json` или кнопку **«Сохранить ключ»** прямо в VT-карточке чата; после сохранения lookup обновляется сразу, если pipeline завершён, иначе выполняется при следующем запуске. При его отсутствии локальный анализ продолжается. Результат включается в AI prompt как внешний контекст, а не самостоятельное доказательство. Подробности — `docs/virustotal.md`.
- **Образцы:** общая библиотека файлов и отчётов с поиском и фильтрами по вердикту.
- **Intake внутри существующего анализа:** drag-and-drop или file picker, streaming upload через quarantine, SHA-256 provenance.
- **Static:** triage, извлечение IOC-кандидатов и автоматическая карточка.
- **Dynamic REMnux:** runtime, timeout, verdict, confidence, отдельное acknowledgement и точная фраза `EXECUTE_IN_REMNUX`.
- **Песочница:** понятное состояние подключения и сетевой защиты; live SSH/sudo/tool inventory, Speakeasy и lockdown service status спрятаны в «Технические детали»; отдельная prepare-операция.
- **Карточки:** выбор verdict/confidence/обоснования, PDF viewer в dialog, скачивание JSON Evidence.
- **Фоновые операции:** состояние отображается непосредственно в этапах анализа и на странице Sandbox; отдельной вкладки задач нет.
- **Единый AI transcript:** стартовый pipeline и последующие сообщения отображаются хронологически в одном OpenCode-style чате. Ответы и reasoning разделяются по `sessionID + assistantMessageID + ordinal`, поэтому parallel workers не смешивают текст. Основной ответ показывается перед техническими деталями, а при потере terminal event итог восстанавливается из `job.result`. Reasoning и ответ обновляются в реальном времени через authenticated NDJSON stream, без ожидания terminal state; REST polling используется только как fallback. Reasoning, tool calls и завершённые permission cards собираются в один блок «Детали работы»; ожидающее разрешение остаётся отдельно и не показывает SHA-256. Раскрытие блоков и scroll сохраняются при polling; завершённые события восстанавливаются после restart из локального job journal.
- **Сообщения во время работы:** после создания AI-сессии можно писать с той же моделью. Сообщения используют `queue`, чтобы не испортить JSON verdict; события ответа коррелируются по inboxID. Draft, focus/caret и chat scroll сохраняются при streaming updates. Auto-scroll срабатывает только если перед событием viewport был в пределах 64 px от низа; при чтении выше позиция не меняется, а плавающая кнопка `↓` возвращает к последнему сообщению.
- **Разрешения всегда внизу:** все ожидающие permission-запросы из любых tool calls и сообщений собираются в один блок «Нужны разрешения (N)» после последнего сообщения. Кнопка «Разрешить все» применяет `once` к каждому текущему запросу и сопровождается кратким пояснением; постоянного blanket allow нет. Статический REA разрешён во всех режимах, execute/debug/run остаются deny. При появлении нового запроса чат один раз прокручивается к нему; завершённые разрешения остаются в свёрнутых деталях работы.
- **Markdown и плавность:** ответы модели безопасно рендерятся как заголовки, списки, bold/italic, code, цитаты и pre без raw HTML или кликабельных IOC. Небольшие анимации карточек/dialogs и hover-состояния отключаются через `prefers-reduced-motion`.
- **AI Python и MCP approval:** отдельный SHA-256 в permission card не выводится; source preview остаётся доступен для ручной проверки. В `Ask if needed`/`Never ask` REMnux permissions применяются автоматически, static REA разрешён во всех режимах, host Ghidra спрашивает или блокируется согласно режиму. Кнопки once/reject проходят server-side case/session validation. При отказе код не передаётся в VM; отказ отображается как решение пользователя, не как model fallback.

## Хранение и модель выполнения

Образцы остаются в `cases/<auto-id>/samples/original/<sha256>.bin`, а карточки — в `cases/<auto-id>/report/<sha256>/Отчёт.pdf` или `Карточка ВПО.pdf`. Удалённые из активного списка кейсы сохраняются в `quarantine/deleted-cases/`; окончательное удаление из корзины выполняется только отдельной ручной операцией по локальной политике. Это пути внутри workspace; вкладка «Образцы» собирает их в единую библиотеку, но не дублирует бинарные файлы. Исходный `samples/original` через UI не скачивается.

Case-mutating jobs используют последовательный worker. Chat-jobs выполняются независимо и не блокируются длительным pipeline. Dynamic/archive/prepare/AI Python дополнительно используют общую OS-backed `config/remnux-run.lock`, включая вызовы из OpenCode plugin вне Go process. Пока у кейса есть активная задача, analysis, upload и status change для него возвращают `409 Conflict`. Чтение dashboard, jobs и существующих Evidence остаётся доступным.

Go UI сохраняет snapshots в `logs/go-ui-jobs.jsonl`, включая session control и chat events. Завершённые jobs восстанавливаются после restart; stale queued/running помечаются `server_restarted`. Сами кейсы, `case.json`, Evidence и отчёты от перезапуска UI не зависят. Python Web UI по-прежнему использует отдельный `logs/ui-jobs.jsonl`.

## Безопасность

- Каждый API-запрос требует `X-Malre-Token` или Bearer token.
- Проверяются `Host` и, для browser mutations, `Origin`.
- Нет внешних CDN, web fonts, analytics или third-party scripts.
- CSP запрещает inline scripts/styles и `object`; PDF iframe разрешён только через `blob:` и same-origin PDF response.
- Query с bootstrap token удаляется из адресной строки; token хранится в `sessionStorage` текущего localhost origin.
- Artifact downloads используют authenticated fetch, поэтому token не попадает в PDF/Evidence URL.
- Разрешены только пути `report/`, `artifacts/`, `iocs/`, `evidence/` внутри кейса. Проверяется resolved path и запрещаются traversal/symlink escapes.
- `samples/original` через UI не скачивается. Inline preview доступен только для PDF из `report/`.
- HTTP query strings, включая bootstrap token, не пишутся в server log.
- Имена образцов, ошибки и метаданные экранируются при рендере; IOC не становятся активными ссылками.

## Dynamic confirmation

Кнопка Dynamic REMnux не запускает файл сразу. Нужно:

1. Подтвердить понимание запуска только в REMnux VM.
2. Ввести `EXECUTE_IN_REMNUX`.
3. При необходимости выбрать runtime/timeout и verdict.

Server повторно проверяет оба условия — скрытие кнопки или ручной `fetch` без подтверждения не обходит guard. Host execution отсутствует и через UI, и через CLI.

## Просмотр отчёта

PDF больше не зависит от встроенного Chromium PDF viewer, который мог показывать пустой экран. Go endpoint `/api/report-preview` вызывает `tools/render_pdf.py`, кэширует PNG-страницы рядом с отчётом и возвращает их по одной с `X-Page-Count`. UI загружает все страницы и показывает их непрерывной вертикальной лентой без «Вперёд/Назад», с масштабом 50–300% (кнопки `−`, `+`, «По размеру»), zoom колёсиком относительно курсора и перемещением документа перетаскиванием левой кнопкой мыши. Рендер доступен только для PDF внутри `report/`, с той же token auth и path validation. Blob PNG разрешён через `img-src ... blob:`; при закрытии dialog blob URL освобождается.

## Проверка

```powershell
python -m unittest discover -s tests -v
node --check "src\malware_harness\assets\web\app.js"
```

Web tests запускают отдельный server на свободном loopback-порту и проверяют token auth, security headers, создание кейса, upload, job execution, PDF и запрет доступа к `samples/original`. Dynamic execution в unit tests не выполняется.

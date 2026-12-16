# Go + OpenCode AI-анализ

## Архитектура

Основное приложение написано на Go 1.25 и использует только стандартную библиотеку:

- `cmd/marlen` — entrypoint и HTTP server;
- `internal/marlen/server.go` — loopback API, auth, uploads и artifacts;
- `internal/marlen/jobs.go` — последовательная очередь case/REMnux jobs и независимые интерактивные chat-jobs;
- `internal/marlen/plugin.go` + `plugins/marlen` — generated workspace plugin и узкий REMnux Python tool;
- `internal/marlen/legacy.go` — Python workers, OpenCode sidecar и AI pipeline;
- `internal/marlen/report_narrative.go` — второй проход по сессии для предметных разделов карточки ВПО;
- `internal/marlen/static` — HTML/CSS/JS UI.

OpenCode вызывается через `sidecar/index.mjs` и официальный `@opencode/client` **2.4.4**. Sidecar использует `Service.ensure()` для discovery локального OpenCode service. AI-pipeline всегда использует OpenCode session с `session.reasoning.*`, `session.text.*` и `session.tool.*` событиями; отдельного stateless- или fallback-пути нет.

Новые live-сессии используют зарегистрированного plugin primary-агента `marlen` и metadata `marlenToolset=3`. Legacy sessions без этого marker однократно заменяются свежей MARLEN-session с той же моделью и ограниченным transcript как untrusted context: OpenCode fork сохраняет stale tool snapshot, поэтому не используется. `replacesSessionID` журналируется. Session permissions: `*:* deny`, затем `read/glob/grep allow`; `marlen_python_approve` и `marlen_unpack_approve` спрашивают в `Ask always` и автоматически разрешаются для REMnux в `Ask if needed`/`Never ask`. `remnux_*` следует тому же правилу. Host-side `ghidra_*`, `ghidra-mcp_*` и `rea_*` спрашивают в `Ask always`/`Ask if needed` и блокируются в `Never ask`. Shell, edit/write, network, subagents и skills запрещены; `.env*` и `config/remnux.local.json` дополнительно deny на read. MCP процессы не устанавливаются автоматически; подключение настраивается отдельно для каждого компьютера. Ручной approval принимает только `once/reject`; server проверяет job/session/case/SHA и permission action. Скрипт запускается исключительно через `ai-python` в REMnux после обязательного network lockdown.

Итоговый ответ chat с целым JSON и явным `marlen_action=update_ai_verdict` обновляет существующий AI record и автоматически запускает narrative + card без повторного pipeline; обычный текст и непомеченный JSON не имеют этого эффекта. Исходные Evidence/prompt hash сохраняются, а `ai_python` result/provenance добавляются в Evidence.

События сохраняются в job (последние 500, текст до 4000 символов; старые события вытесняются новыми, чтобы terminal events не терялись; строки в `event.Data` ограничены 8000 для контроля размера журнала) и push-ятся в UI через authenticated `GET /api/jobs/stream` (NDJSON: snapshot/state/event/resync/ping). Каждая reasoning/text delta отправляется немедленно; REST polling остаётся fallback. Browser использует `fetch` с `X-Malre-Token`, не `EventSource` с token query. `session.bound`/`session.accepted` журналируются сразу и хранят sessionID/inboxID. Chat использует текущую (при legacy — однократно обновлённую свежую) session и `delivery=queue`, а события принимаются только после `session.inbox.delivered` соответствующего inboxID. Доставка следующего inboxID завершает предыдущий collector, поскольку terminal execution events могут быть общими. Если уже принятый prompt обрывает event stream при restart OpenCode, sidecar переподключается к той же session без повторной отправки; потерянный terminal event восстанавливается по persisted outcome/inbox, а полный текст заново читается из message history. Текст собирается по assistant message/ordinal. Завершённые jobs восстанавливаются из `logs/go-ui-jobs.jsonl`; незавершённые помечаются `server_restarted`. Reasoning зависит от модели; tool calls показываются, если модель их реально вызывает. Нативного Go SDK у OpenCode нет, поэтому sidecar является официальным SDK-мостом.

`marlen_dynamic_analysis` — offer-only tool: модель вызывает его по просьбе пользователя о dynamic analysis и получает структурированное action, из которого UI показывает кнопку «Динамический анализ». Tool не создаёт job и не запускает файл. Кнопка открывает стандартный dialog с checkbox и `EXECUTE_IN_REMNUX`; только browser submit вызывает backend. Во время dynamic Python выдаёт NDJSON-этапы validation/connection/upload/execute/download/cleanup/card, Go превращает их в streaming job events. Итоговая dynamic-карточка показывает run ID, runtime, exit, isolation, execution flags, Speakeasy API summary, ограничения и ссылки на скачанные PCAP/strace/stdout/stderr/result Evidence.

Существующие Python workers сохранены для REMnux и пользовательских DOCX/PDF-шаблонов: они не дублируют Go server и не запускают образцы на хосте.

## Запуск

```powershell
go test ./...
go run ./cmd/marlen --no-browser
```

Откройте напечатанный URL с токеном. Для production build:

```powershell
go build -o marlen.exe ./cmd/marlen
.\marlen.exe --no-browser
```

Требования: Go 1.25+ только для сборки, Python 3.10+, Node.js 22+, `sidecar/node_modules` (`npm ci --prefix sidecar`) и OpenCode 2.x service. `AppRoot` содержит `harness.py`, `sidecar`, `src`, `plugins`, `templates` и PDF tools. Workspace содержит cases/config/logs/quarantine и может находиться elsewhere. Каждый Python worker получает `harness.py --root <workspace>`, а OpenCode `location.directory` — тот же workspace. Выбор сохраняется в `AppRoot/config/marlen-workspace.json`; секреты туда не записываются.

Portable сборка: `python tools/build_portable.py --target windows-amd64` или `--target linux-amd64` на соответствующей ОС. Для cross-target без platform-specific modules используйте `--no-node-modules`, затем `npm ci --prefix sidecar` на целевом компьютере. Подробности: README и generated `PORTABLE.md`.

## Pipeline

1. Go создаёт анализ с автоматическим ID и делает intake.
2. Go первым этапом выполняет SHA-256 lookup в VirusTotal API v3, сохраняет `virustotal.json` и показывает результат в чате; отсутствие ключа или ошибка VT не останавливает pipeline.
3. Python `triage --no-card` собирает формат, entropy, PE и строки.
4. Python `iocs --no-card` извлекает статические IOC-кандидаты.
5. Go вызывает recursive static analysis в REMnux для любого файла; для ZIP дополнительно вызывает `archive-remnux` с паролем `infected` (задаётся по умолчанию, в UI не спрашивается), безопасными путями, лимитами 1000 members / 1 GiB total / 256 MiB per member, member hashes/types и ограниченными suspicious strings. Raw members не скачиваются и не исполняются.
6. Go формирует компактный prompt: sample identity, triage (12k), IOC (8k), до 60 suspicious/80 total строк по 512 символов (секция ≤18k), archive (10k), recursive graph (14k), VirusTotal (12k) и, при наличии, последний dynamic result (10k); общий budget 48k. Недоверенные строки явно помечаются как данные, а не инструкции. Для ZIP явно разграничиваются container-scoped triage/strings/IOC и предметный verdict по содержимому archive/recursive Evidence. VirusTotal используется только как внешний контекст для сверки, а не самостоятельное доказательство verdict/family. Модели не нужно повторно читать большие исходные файлы без конкретной причины.
7. Sidecar вызывает выбранную модель через OpenCode.
8. Go проверяет JSON: `verdict`, `confidence`, `reason`, `summary`, `family`, `limitations`.
9. Go записывает `artifacts/static/<sha256>/ai-analysis.json`.
10. Для любого AI verdict Go повторно обращается к той же модели в той же session и просит заполнить предметные поля отчёта по Evidence, декомпиляции и tool output из чата. Строгий JSON проверяется на обязательные строковые поля и лимиты; narrative сохраняется в `report-narrative.json`, а его промежуточный JSON не дублируется в UI как большой ответ. Для legitimate/unknown используются нейтральные формулировки без заключения о вредоносности.
11. Go вызывает шаблонный DOCX/PDF generator с исходным verdict и narrative-полями. Для legitimate/unknown исходная первая страница сохраняется, а предметные страницы добавляются к ней.

`unknown` не используется как автоматический fallback. Он допустим только если модель выбрала его из-за реального недостатка Evidence. Ошибка модели, provider, 429, invalid JSON или timeout завершает job как `failed`.

## Выбор модели

`GET /api/models` возвращает модели из OpenCode `model.list`, без settings/API keys. UI выбирает `id`, `providerID` и `variant`. По умолчанию используется `kimi-code-plan-cn/k3.1-pro-highspeed` с `high`, если она доступна: она поддерживает streaming reasoning и read-only tools. Автоматических fallback или переключений модели нет; явный выбор под composer меняет её только для следующего сообщения через `session.switchModel` либо для нового анализа. Если выбранная модель недоступна или не поддерживает tools, job получает явную ошибку, а выбранная модель сохраняется.

Free usage limit/429 — ошибка генерации. Она не означает, что файл безопасен или вредоносен. Выберите другую доступную модель или исправьте лимит/учётные данные OpenCode.

## Swarm: coordinator и workers

Для нового static pipeline UI предлагает opt-in **Swarm: экономия токенов** и отдельный worker model. Панель над загрузкой позволяет выбрать coordinator, reasoning variant, Swarm и worker ещё до создания кейса; те же настройки используются внутри чата. Обе роли используют один model dialog, а карточки и switch одинаково отображаются до и во время анализа. Если бесплатная `opencode/flint-v1.1-free` доступна, она предлагается по умолчанию; отсутствие модели не заменяется автоматически. Coordinator остаётся явно выбранной основной моделью.

Coordinator сначала возвращает 1–4 узкие задачи JSON (для файлов <1 MiB рекомендуется 1–2 задачи). Задачи выполняются параллельно в отдельных OpenCode sessions с worker model, затем coordinator в исходной сессии проверяет их краткие выводы и формирует обычный AI verdict. Workers используют отдельного `marlen-worker` агента и permissions: read-only Evidence/static REA разрешены, а `marlen_python`, unpack, dynamic, REMnux, host mutations и network запрещены. Повторный static pipeline не запускается. Невалидный план, недоступная модель и ошибка worker завершают анализ как ошибку, без fallback или частичного verdict.

`ai-analysis.json` и manifest содержат `swarm`: worker model, задачи, coordinator/worker session IDs и token usage по planning, каждому worker и review. `session.bound` включает `analysisRole`, а workers не перезаписывают coordinator session в JobManager. Продолжение чата сначала использует canonical `analyses.ai_analysis.session_id`, поэтому worker session не может случайно получить пользовательское сообщение или несовместимую модель. Это позволяет сравнивать расход по ролям без выдуманной оценки экономии.

## AI Evidence

`ai-analysis.json` содержит:

- engine и точную модель/variant;
- verdict, confidence, reason, summary, family и limitations;
- raw model text;
- список Evidence paths;
- SHA-256 prompt, чтобы не сохранять весь prompt с потенциально чувствительными строками;
- sessionID для продолжения чата; inboxID и control records дополнительно находятся в job journal.

Вердикт модели — **inference**, а не доказательство. Оценивайте его вместе с исходными triage, code-backed static и dynamic Evidence. Шаблон отчёта включает reason и модель как источник verdict. `report-narrative.json` также является интерпретацией модели: `_meta` фиксирует модель, session ID, время и SHA-256 prompt, а Evidence index карточки связывает файл с его SHA-256. Отрицательные формулировки ограничиваются фактически проверенной областью и не заменяют dynamic observation.

## Проверка

```powershell
go test ./...
go vet ./...
node --check sidecar/index.mjs
node --check plugins/marlen/index.mjs
node --check internal/marlen/static/app.js
python -m unittest discover -s tests -v
```

Доступен benign end-to-end smoke: auto-intake → triage → IOC → `k3.1-pro/high` → `legitimate/high` → `ai-analysis.json` → `Отчёт.pdf` и `Отчёт.docx`. Динамический запуск для этого теста не требуется.

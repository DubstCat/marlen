# Динамический анализ

## Автоматический REMnux workflow

1. Зарегистрируйте образец и выполните static triage.
2. Проверьте чистый snapshot VM, SSH и isolation:

   ```powershell
   python harness.py remnux-check
   python harness.py remnux-prepare
   ```

3. Сформулируйте гипотезу и явно подтвердите запуск:

   ```powershell
   python harness.py dynamic-remnux CASE-001 <sha256> `
     --execute-in-remnux --runtime auto --timeout 60 `
     --verdict unknown --analyst "Имя"
   ```

4. Изучите первичные Evidence в `artifacts/dynamic/<sha256>/<run-id>`, затем карточку в `report/<sha256>`.
5. Не делайте clean verdict по отсутствию активности: возможны anti-analysis, недостающие зависимости, слишком короткий timeout или неподходящий runtime.

В Go Web UI модель может вызвать offer-only `marlen_dynamic_analysis`, после чего в чате появляется кнопка «Динамический анализ». Сам вызов ничего не запускает: пользователь обязан открыть кнопкой стандартный dialog, отметить isolated VM и ввести `EXECUTE_IN_REMNUX`. Во время выполнения чат показывает server-side этапы validation/connection/upload/execute/download/cleanup/card. Итоговая карточка содержит runtime, exit, isolation, execution flags, Speakeasy summary и ссылки на Evidence; `--progress-json` предназначен для машинного NDJSON-моста Go, а не для выполнения другого сценария.

Подробности изоляции и recovery — `remnux.md`.

## Native ELF

`runtime=native` запускает ELF как процесс Linux от отдельного непривилегированного UID. `strace` показывает host-side syscalls, PCAP — фактические пакеты в рамках разрешённой изолированной сети. Loopback разрешён для контролируемых сервисов, новые внешние соединения блокируются.

## Windows PE через Speakeasy

`runtime=speakeasy` не запускает PE как процесс настоящей Windows. Это эмуляция инструкций и Windows API:

- `speakeasy-report.json` — основной Evidence эмулированных API;
- `strace.log` — действия самого эмулятора на Linux, не эквивалент Windows syscall trace;
- `filesystem.json` и dropped files — только покрытые эмулятором/рабочим каталогом изменения;
- `unsupported_api`, unmapped memory, ошибки эмуляции и раннее завершение ограничивают выводы.

Для persistence, драйверов, реестра реальной Windows, UAC, Windows services, browser credential theft и полноценного C2 требуется отдельная одноразовая Windows victim VM. Не переносите отсутствие поведения в Speakeasy на реальную Windows без оговорки.

## Ручной сценарий в другой VM

Если используется не REMnux backend, создайте `artifacts/dynamic/<run-id>/run.json` из `run-template.json`. Зафиксируйте VM/snapshot, ОС, сеть, мониторинг, разрешённые действия, timeout и stop criteria. Отключите shared folders, clipboard, drag-and-drop и личные аккаунты. Не используйте реальный Internet по умолчанию.

## После запуска

1. Остановите сценарий по критериям и завершите процессы образца.
2. Вычислите SHA-256 Evidence и зарегистрируйте пути в `evidence/evidence.csv` при необходимости.
3. Опишите потери данных: фильтры, timeout, `download_skipped`, неподдержанные API, отсутствие пакетов и покрытие файловой системы.
4. Верните victim VM к чистому snapshot после проверки экспорта Evidence. Подготовленный REMnux baseline сохраняет sandbox user, а `malre-lockdown.service` восстанавливает firewall при загрузке; run-каталоги backend удаляет после проверенного скачивания.

## Формулировки

- «В run-id … наблюдался syscall/API/пакет …» — observation.
- «Вероятно, это persistence/C2 …» — inference с уверенностью и основанием.
- «Не наблюдалось в этом 60-секундном Speakeasy run с unsupported API X» — корректный bounded negative.
- «C2 отсутствует» без ограничений — некорректно.

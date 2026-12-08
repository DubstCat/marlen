# Evidence и chain of custody

## Автоматические журналы

- `case.json` — канонический реестр образцов и ссылки на анализы.
- `logs/events.jsonl` — создание кейса, intake, анализы, verify, внешние инструменты.
- `logs/tools.jsonl` — точные команды внешних анализаторов, stdout/stderr hashes, return code и timeout.
- `artifacts/dynamic/<sha256>/<run-id>/result.json` — REMnux runtime, sandbox UID, isolation rules, exit status, hashes и download coverage.
- `logs/events.jsonl` также получает `dynamic_remnux_completed` и `sample_card_generated`; пароль SSH в события не записывается.
- `evidence/timeline.csv` — аналитическая временная шкала; автоматически заполняется при создании и intake.

JSONL предназначен для append-only работы. Не редактируйте старые события для исправления ошибки: добавьте новое событие с пояснением.

## Evidence ledger

Для каждого значимого файла заполните `evidence/evidence.csv`:

- `evidence_id` — стабильный ID, например `E-001`;
- `registered_utc` — время регистрации, не предполагаемое время создания;
- `sha256` — хеш всего файла;
- `path` — относительный путь внутри кейса;
- `description` — что именно содержится;
- `source` — VM/run-id/образец/операция;
- `tool` — название и версия;
- `limitations` — фильтры, потери, усечение, неполный период.

Вычисление SHA-256 в PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 ".\path\to\evidence"
# Для воспроизводимого лога также сохраните Length и LastWriteTimeUtc, не меняя Evidence:
Get-Item ".\path\to\evidence" | Select-Object FullName,Length,LastWriteTimeUtc
```

## Уровни утверждений

| Уровень | Пример | Что можно утверждать |
|---|---|---|
| Static artifact | Строка URL, импорт, ресурс | Присутствует в указанном диапазоне/таблице |
| Code-backed static | xref и код вызова API | Код содержит путь выполнения; факт запуска не установлен |
| Runtime observation | PCAP, process log | Наблюдалось в конкретном run-id и конфигурации |
| Inference | Назначение протокола/семейство | Вывод с evidence, уверенностью и альтернативами |

Всегда сохраняйте ограничения анализа и полноту покрытия. Один инструмент или один запуск не доказывает отсутствие поведения.

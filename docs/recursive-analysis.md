# Рекурсивный анализ и learned unpacking

`analyze-remnux` запускает для **любого зарегистрированного файла** статический recursive runner в REMnux. Go pipeline вызывает его автоматически после triage/IOC; ZIP дополнительно проходит прежний специализированный `archive-remnux` путь.

Ни образец, ни derived payload, ни скрипт, ни макрос не исполняются. Host-код только проверяет целостность, передаёт байты по SFTP, скачивает Evidence и обновляет библиотеку декларативных стратегий.

## Evidence graph

Каждый узел `recursive-analysis.json` содержит SHA-256/SHA-1/MD5, размер, magic/worker, родителя, операцию происхождения и локальный derived path. `recursive-summary.json` — компактная версия для AI и карточек. Каждый run имеет отдельный `recursive/<run-id>/derived/`, поэтому повторный анализ не перезаписывает прежние read-only Evidence. Ошибка скачивания необязательной derived-копии заносится в `download_skipped` и не отменяет гостевой graph; обязательный result.json и проверки хешей остаются обязательными.

Лимиты: 128 узлов, глубина 7, 128 MiB на derived node, 512 MiB суммарно, 48 children на узел. Статусы `analyzed`, `needs_strategy`, `worker_error` и `rejected_limits` разделяются явно. `needs_strategy` не выдаётся за неудачную или успешную распаковку.

## Автоматические probes

- ZIP/OOXML и доступные 7z/RAR через проверенные static parsers; ZIP encryption обрабатывается с `MARLEN_ARCHIVE_PASSWORD` (по умолчанию `infected`) без сохранения пароля в отчёте;
- TAR через bounded `tarfile` reader только в памяти, с проверкой путей/размеров и без записи членов в filesystem;
- PE overlay, PNG/JPEG/GIF trailing data;
- встроенные PE/ELF/PDF/ZIP/gzip/7z по структурным сигнатурам;
- gzip/bzip2/XZ;
- single-byte XOR только для неизвестных буферов до 4 MiB и только при получении recognized structure;
- Base64/hex только при recognized structure после декодирования;
- UPX и Inno 6.4.x как статические преобразования байтов.

## Document/browser workers

| Тип | Static Evidence |
|---|---|
| JavaScript/JSE, VBScript/VBE/WSF, HTA/HTML/SVG | dynamic-code, DOM, ActiveX/COM, shell, network, Base64, persistence и credential markers; URL только defang, без переходов |
| PowerShell/batch/shell/Python | исполнение команд, сеть, encoded content, persistence markers без запуска |
| PDF | JavaScript/OpenAction/Launch/EmbeddedFile/RichMedia/XFA markers; `pdfid`/`pdf-parser`, если установлены |
| OLE/legacy Office | macro/object markers; `oleid`/`olevba`, если установлены |
| OOXML | vbaProject, embeddings, ActiveX и external relationships; selected members рекурсивно анализируются |
| RTF | object/objdata/pict/bin/math markers; `rtfdump`, если установлен |
| LNK/CHM | type routing и static strings; другие форматы продолжают generic/AI route |

Строка или marker — артефакт, а не наблюдение исполненного поведения. Отсутствие специализированного worker не означает легитимность: файл остаётся в generic/AI маршруте.

## Learned strategy library

Встроенные стратегии: `config/unpack-strategies.json`. Автоматически изученные: Git-ignored `config/unpack-strategies.local.json`.

Стратегия — данные строгой схемы, не Python и не shell:

```json
{
  "strategy_id": "example-xor-pe",
  "match": {"kind": "data", "magic_prefix": "1700", "min_size": 512},
  "operations": [{"op": "xor", "key_hex": "5a"}],
  "validation": {"kind_in": ["pe"], "magic_prefix": "4d5a"}
}
```

Разрешены `slice`, `xor`, `not`, `reverse`, `base64`, `hex`, `zlib`, `deflate`, `gzip`, `bzip2`, `xz`, `lzma` и `rc4`. Произвольные поля, source code и raw-LZMA без reviewed decoder profile отклоняются. Обязательная `validation` должна подтвердить SHA-256 или recognized structure. Сохраняются только стратегии, реально давшие валидный узел в REMnux; запись включает source sample и strategy digest.

При следующих запусках matcher применяет стратегию к подходящим узлам на любой глубине. Несовпавший ключ/алгоритм остаётся failed attempt и не становится learned behavior. Библиотека ограничена 256 стратегиями и 16 операциями на стратегию.

## AI iteration

В MARLEN session доступен `marlen_unpack`. Модель может по `needs_strategy` предложить candidate, получить результат, изменить параметры и повторить. `marlen_unpack_approve` спрашивает `once/reject` в `Ask always` и применяется автоматически для REMnux в `Ask if needed`/`Never ask`; SHA-256 candidate остаётся в provenance, но не выводится отдельной строкой в permission card. После успеха стратегия автоматически пополняет local library.

`marlen_unpack` не исполняет произвольный код. Если нужен новый алгоритм, используется существующий `marlen_python`: permission применяется согласно режиму, network lockdown обязателен, выполнение возможно только в REMnux. Host self-modification и host execution fallback отсутствуют.

## CLI

```powershell
python harness.py analyze-remnux CASE-001 <sha256>
Get-Content candidate.json -Raw | python harness.py strategy-remnux CASE-001 <sha256>
```

Неизвестный упаковщик не гарантирует успешную распаковку: новые параметры/ключи и алгоритм должны следовать из Evidence. Система расширяет покрытие через проверенные стратегии и reviewed built-in decoders, а не через неограниченный перебор или выдумывание результата.

# Карточки образцов

Карточка создаётся после `triage`, `iocs`, `dynamic-remnux` и вручную командой `card`. Путь:

```text
cases/<CASE>/report/<sha256>/
```

Форматы: JSON для машинной обработки, Markdown для редактирования/просмотра, PDF и DOCX с кириллицей. Существующий корневой `Отчёт.pdf` и ручной `report/report.md` не перезаписываются.

Используются пользовательские шаблоны из workspace:

- `legitimate` и `unknown` без narrative: `Отчёт.docx` и `Отчёт.pdf` с исходной таблицей из пяти строк. При наличии AI narrative используется подробный фирменный шаблон с шестью таблицами и нейтральными заголовками, без дополнительной титульной страницы.
- `suspicious` и `malicious`: `Карточка ВПО пустая.docx` — общая информация, вредоносная активность, файловая система, сетевая активность и защита от анализа. PDF создаётся в landscape с теми же шестью таблицами/разделами.
- В подробных отчётах шапка содержит логотип life из `Карточка ВПО пустая.docx`, центрированное название организации и три отдельные строки метаданных. Весь текст шапки использует `#1F4E79`; DOCX использует Times New Roman. PDF выбирает Times New Roman через font resolver, с Times-совместимым Liberation Serif как fallback при его отсутствии. Пустое поле обфускации больше не заменяется строкой об энтропии.

Если шаблон отсутствует в другом workspace, используется резервный встроенный генератор. Шаблоны не изменяются: каждый отчёт создаётся как новый файл. DOCX создаётся через `python-docx` (опция `docx`), PDF — ReportLab/PyMuPDF (опция `report`).

## Имя и verdict

| Verdict | Имя PDF | Смысл |
|---|---|---|
| `malicious` | `Карточка ВПО.pdf` / `.docx` | Аналитик задал вредоносную классификацию |
| `suspicious` | `Карточка ВПО.pdf` / `.docx` | Подозрительный/потенциально вредоносный, не окончательная атрибуция |
| `legitimate` | `Отчёт.pdf` / `.docx` | Аналитик задал легитимную классификацию |
| `unknown` | `Отчёт.pdf` / `.docx` | Нейтральный отчёт; **не утверждение о легитимности** |

Пример:

```powershell
python harness.py card CASE-001 <sha256> `
  --verdict malicious --confidence high `
  --analyst "Имя" `
  --verdict-notes "Конкретные наблюдения и ссылки на run-id/Evidence"
```

Допустимая уверенность: `low`, `medium`, `high`. Если verdict не передан, используется сохранённый в `case.json`, иначе `unknown/low`. Harness не присваивает вредоносный verdict автоматически по entropy, строкам, имени файла, exit code или одной сигнатуре. При AI pipeline verdict задаёт выбранная модель OpenCode с reason/limitations и сохраняется в `ai-analysis.json`; это inference, а не автоматическая атрибуция. При ошибке модели job завершается ошибкой вместо подмены verdict на `unknown`.

## Содержимое

- SHA-256/SHA-1/MD5, размер, исходное имя и case ID;
- verdict, confidence, аналитик и обоснование;
- статический тип, entropy, PE, секции, ограниченные imports/string coverage;
- dynamic run-id, backend, runtime, exit и isolation status;
- Speakeasy entry points, число API calls и первые 100 API names — как эмуляция, а не native Windows;
- до 20 IOC-кандидатов medium/high confidence в defanged виде; low-confidence шум из сжатых данных в отчёт не включается;
- состав ZIP, размеры/SHA-256/type членов и конкретные indicators;
- Evidence index с путями, SHA-256 и размерами.

## Предмет отчёта для ZIP

Для ZIP карточка выбирает содержимое по REMnux `recursive-summary.json`, а при его отсутствии — по инвентарю `archive-analysis.json`. Один основной объект становится `sample` отчёта: его путь, SHA-256/SHA-1/MD5, размер и тип используются в JSON/Markdown/PDF/DOCX. Несколько объектов образуют сводку `content_objects`; их индивидуальные хеши не подменяются хешами контейнера. Внешний ZIP сохраняется отдельно в `container` для provenance, а путь вывода остаётся `report/<outer-sha256>/`. Если содержимое не развёрнуто, `report_scope=archive_container_unresolved` и limitation виден явно.

Отчёт содержит только предметные наблюдения по файлу. Разделы ограничений, следующих шагов и пустого dynamic analysis не выводятся. AI `reason` сохраняется в `verdict_notes`; summary/limitations остаются только в исходном `ai-analysis.json` и не дублируются в PDF/DOCX/MD. AI `deep_analysis` объединяется с REA/Ghidra Evidence (приоритет у последних).

Для любого AI verdict (`legitimate`, `unknown`, `suspicious`, `malicious`) после классификации выполняется второй запрос в **той же OpenCode-сессии**. Модель использует первоначальные Evidence, результаты REA/Ghidra и декомпиляцию из чата, чтобы заполнить все разделы карточки связными абзацами: тип, средства разработки, базовый функционал, зависимости, закрепление, привилегии, загрузчики, сбор данных, процессы, ФС, реестр, сеть и защита от анализа. Отсутствие доказанного поведения оформляется как отрицательное наблюдение с областью проверки, а не как догадка. Результат сохраняется отдельно в `artifacts/static/<sha256>/report-narrative.json` с моделью, session ID и SHA-256 prompt; исходные `ai-analysis.json` и `deep-analysis.json` не перезаписываются. В шаблоне narrative имеет приоритет над краткими fallback-полями, а технические payload/addresses из deep Evidence сохраняются.

Если продолжение чата возвращает итоговую классификацию с явным `marlen_action=update_ai_verdict`, Go обновляет существующий `ai-analysis.json`, добавляет Evidence REMnux Python-запусков и повторно вызывает narrative + генератор отчёта без повторного static pipeline. Обычный текст, prose вокруг JSON и JSON без маркера не запускают обновление. Ошибки narrative/card остаются видимыми и не подменяются прежним verdict.

Если verdict меняется, создаётся файл с соответствующим новым именем; предыдущий автоматический отчёт не удаляется автоматически, чтобы не уничтожить историю/работу аналитика. Актуальные пути находятся в `case.json -> samples[].analyses.sample_card.paths` и в событии `sample_card_generated`.

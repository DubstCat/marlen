# Открытая атрибуция

Кнопка **«Атрибуция»** на странице образца и в библиотеке открывает отдельную панель поиска по SHA-256. Запрос выполняется только явным нажатием **«Найти»**: внешним сервисам отправляется хеш, но не содержимое файла, его имя, case notes или IOC из образца. Переходы по найденным ссылкам и обращения к инфраструктуре образца не выполняются.

## Источники

- **CIRCL hashlookup** — публичный known-file lookup без API key: имя, продукт, источник и `hashlookup:trust`. Совпадение само по себе не доказывает легитимность или вредоносность.
- **MalwareBazaar** — signature, имя/тип, даты и теги через `get_info`.
- **ThreatFox** — семейство, confidence и связанные IOC через `search_hash`.

Для abuse.ch нужен бесплатный Auth-Key с `auth.abuse.ch`. Он вводится в разделе **«Доступ к abuse.ch»** и сохраняется в Git-ignored `config/attribution.local.json` с режимом `0600`. Возможен fallback `MALRE_ABUSECH_AUTH_KEY`. Ключ не записывается в Evidence, prompt, case.json, логи задач или Git и отправляется только в `Auth-Key` header фиксированным abuse.ch API endpoints.

Статусы `found`, `not_found`, `requires_key` и `error` независимы. Отсутствие ключа или ошибка одного источника не отменяет остальные.

## Границы backend

Используются только фиксированные HTTPS endpoints `hashlookup.circl.lu`, `mb-api.abuse.ch` и `threatfox-api.abuse.ch`. Redirects запрещены, timeout — 12 секунд, ответ — до 1 MiB. Произвольный URL от пользователя, модели или образца не принимается. SSRF и загрузка malware samples не поддерживаются.

В `artifacts/static/<sha256>/open-attribution.json` сохраняется нормализованная схема, а не сырой ответ: семейство, файл/продукт, тип, размер, даты, trust/confidence, теги и максимум 20 defanged IOC. Поле `sample_uploaded` всегда `false`. Запись регистрируется в `case.json -> samples[].analyses.open_attribution`.

## Использование агентом

`buildPrompt` добавляет сохранённый результат как `OPEN ATTRIBUTION / OSINT` с отдельным лимитом 12k и Evidence path. Внешняя атрибуция явно помечена как untrusted context: модель должна сверять её с локальными Evidence, отмечать расхождения в limitations и не назначать verdict/family только по внешней базе.

Кнопка **«Обновить AI-анализ»** запускает новый pipeline после сохранения результата. Текущий ответ модели и уже созданный отчёт задним числом не изменяются.

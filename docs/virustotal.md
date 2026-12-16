# VirusTotal в анализе

После сохранения ключа inline-форма заменяется индикацией настроенного ключа и кнопкой «Изменить ключ». Повторный lookup обновляет существующую карточку вместо добавления ещё одной формы. Сам ключ не возвращается в browser/API: `overview` содержит только boolean `virustotal_key_configured`. При активном анализе сохранение отмечает lookup как pending; индикация ключа всё равно обновляется сразу.

При запуске static/AI pipeline первым этапом выполняется `GET /api/v3/files/<sha256>` в VirusTotal API v3. Запрашивается только SHA-256: файл, его содержимое и IOC-инфраструктура не отправляются. Результат появляется непосредственно в чате как стадия/карточка **VirusTotal**, без отдельного окна.

## API key

Нужен собственный API key VirusTotal. Доступны два способа настройки без сохранения ключа в Git:

```powershell
$env:MARLEN_VIRUSTOTAL_API_KEY = "<api-key>"
```

или `config/virustotal.local.json` (Git-ignored):

```json
{"api_key": "<api-key>"}
```

Ключ используется только в `x-apikey` header фиксированного `https://www.virustotal.com/api/v3/files/` endpoint и не записывается в `virustotal.json`, prompt, case.json или job events. Если ключ отсутствует или отклонён, карточка показывает `requires_key`, а локальный анализ продолжается. Прямо в этой карточке можно вставить ключ и нажать **«Сохранить и проверить»**: `POST /api/virustotal` сохраняет его в Git-ignored config с режимом `0600` и сразу повторяет lookup, если pipeline завершён. Во время активного pipeline lookup откладывается до следующего запуска, чтобы не было конкурентной перезаписи case manifest.

## Evidence и AI

`artifacts/static/<sha256>/virustotal.json` содержит нормализованные поля: status, family, file name/type/size, dates, reputation, malicious/suspicious/harmless/undetected/total counts, tags и до 20 malicious/suspicious engine results. Сырой ответ и другие движки не раздувают prompt. `sample_uploaded` всегда `false`.

Статусы: `found`, `not_found`, `requires_key`, `error`. HTTP 404 означает `not_found`; 401/403 — `requires_key`; остальные HTTP/network/JSON ошибки не останавливают локальный pipeline. Redirects запрещены, timeout — 12 секунд, ответ — до 1 MiB.

`buildPrompt` включает сохранённый результат в раздел `VIRUSTOTAL` с лимитом 12k. Внешняя атрибуция является untrusted context: модель должна сверять её с локальными Evidence, отмечать расхождения в limitations и не назначать verdict/family только по VirusTotal.

# VirusTotal in analysis

After the key is saved, the inline form is replaced by a configured-key indicator and a “Change key” button. A repeated lookup updates the existing card instead of adding another form. The key itself is never returned to the browser/API: `overview` contains only the boolean `virustotal_key_configured`. During an active analysis, saving marks the lookup as pending; the key indicator still updates immediately.

When the static/AI pipeline starts, its first step is `GET /api/v3/files/<sha256>` against the VirusTotal API v3. Only the SHA-256 is queried: the file, its contents, and the IOC infrastructure are not sent. The result appears directly in the chat as a **VirusTotal** stage/card, without a separate window.

## API key

Your own VirusTotal API key is required. Two configuration methods are available without saving the key in Git:

```powershell
$env:MARLEN_VIRUSTOTAL_API_KEY = "<api-key>"
```

or `config/virustotal.local.json` (Git-ignored):

```json
{"api_key": "<api-key>"}
```

The key is used only in the `x-apikey` header of the fixed `https://www.virustotal.com/api/v3/files/` endpoint and is not written to `virustotal.json`, the prompt, case.json, or job events. If the key is missing or rejected, the card shows `requires_key` and local analysis continues. You can paste a key directly into this card and click **“Save and check”**: `POST /api/virustotal` saves it in the Git-ignored config with mode `0600` and immediately retries the lookup if the pipeline has finished. During an active pipeline, the lookup is deferred until the next run to avoid concurrent overwrites of the case manifest.

## Evidence and AI

`artifacts/static/<sha256>/virustotal.json` contains normalized fields: status, family, file name/type/size, dates, reputation, malicious/suspicious/harmless/undetected/total counts, tags, and up to 20 malicious/suspicious engine results. The raw response and other engines do not inflate the prompt. `sample_uploaded` is always `false`.

Statuses: `found`, `not_found`, `requires_key`, `error`. HTTP 404 means `not_found`; 401/403 means `requires_key`; other HTTP/network/JSON errors do not stop the local pipeline. Redirects are prohibited, the timeout is 12 seconds, and the response is limited to 1 MiB.

`buildPrompt` includes the saved result in the `VIRUSTOTAL` section with a 12k limit. External attribution is untrusted context: the model must cross-check it against local Evidence, note discrepancies in limitations, and not assign a verdict/family based solely on VirusTotal.

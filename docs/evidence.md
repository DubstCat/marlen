# Evidence and chain of custody

## Automatic logs

- `case.json` — canonical registry of samples and links to analyses.
- `logs/events.jsonl` — case creation, intake, analyses, verification, and external tools.
- `logs/tools.jsonl` — exact external analyzer commands, stdout/stderr hashes, return code, and timeout.
- `artifacts/dynamic/<sha256>/<run-id>/result.json` — REMnux runtime, sandbox UID, isolation rules, exit status, hashes, and download coverage.
- `logs/events.jsonl` also receives `dynamic_remnux_completed` and `sample_card_generated`; the SSH password is not recorded in events.
- `evidence/timeline.csv` — analytical timeline; populated automatically during case creation and intake.

JSONL is intended for append-only operation. Do not edit old events to correct an error: add a new event with an explanation.

## Evidence ledger

For every significant file, complete `evidence/evidence.csv`:

- `evidence_id` — stable ID, for example `E-001`;
- `registered_utc` — registration time, not the presumed creation time;
- `sha256` — hash of the entire file;
- `path` — relative path within the case;
- `description` — exactly what it contains;
- `source` — VM/run-id/sample/operation;
- `tool` — name and version;
- `limitations` — filters, losses, truncation, and incomplete time period.

Computing SHA-256 in PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 ".\path\to\evidence"
# For a reproducible log, also save Length and LastWriteTimeUtc without modifying the Evidence:
Get-Item ".\path\to\evidence" | Select-Object FullName,Length,LastWriteTimeUtc
```

## Claim levels

| Level | Example | What can be claimed |
|---|---|---|
| Static artifact | URL string, import, resource | Present in the specified range/table |
| Code-backed static | Xref and API call code | The code contains an execution path; actual execution is not established |
| Runtime observation | PCAP, process log | Observed in a specific run-id and configuration |
| Inference | Protocol purpose/family | Conclusion with evidence, confidence, and alternatives |

Always preserve the analysis limitations and coverage completeness. A single tool or run does not prove the absence of behavior.

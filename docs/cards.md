# Sample Cards

A card is created after `triage`, `iocs`, and `dynamic-remnux`, or manually with the `card` command. Path:

```text
cases/<CASE>/report/<sha256>/
```

Formats: JSON for machine processing, Markdown for editing/viewing, and PDF and DOCX with Cyrillic support. An existing root `Отчёт.pdf` and a manually created `report/report.md` are not overwritten.

Custom templates from the workspace are used:

- `legitimate` and `unknown` without a narrative: `Отчёт.docx` and `Отчёт.pdf` preserve the original five-row table. When an AI narrative is available, the detailed corporate template uses six tables with neutral headings and no additional title page.
- `suspicious` and `malicious`: `Карточка ВПО пустая.docx` — general information, malicious activity, file system, network activity, and anti-analysis. The PDF is created in landscape orientation with the same six tables/sections.
- Detailed reports include the life logo from `Карточка ВПО пустая.docx`, a centered organization name, and three separate metadata rows. Header text uses `#1F4E79`; DOCX uses Times New Roman. The PDF font resolver selects Times New Roman with Times-compatible Liberation Serif as a fallback. An empty obfuscation field is no longer replaced with an entropy placeholder.

If a template is missing in another workspace, the built-in fallback generator is used. Templates are not modified: each report is created as a new file. DOCX is generated through `python-docx` (the `docx` option), and PDF through ReportLab/PyMuPDF (the `report` option).

## Name and Verdict

| Verdict | PDF Filename | Meaning |
|---|---|---|
| `malicious` | `Карточка ВПО.pdf` / `.docx` | The analyst assigned a malicious classification |
| `suspicious` | `Карточка ВПО.pdf` / `.docx` | Suspicious/potentially malicious; not a final attribution |
| `legitimate` | `Отчёт.pdf` / `.docx` | The analyst assigned a legitimate classification |
| `unknown` | `Отчёт.pdf` / `.docx` | Neutral report; **not an assertion of legitimacy** |

Example:

```powershell
python harness.py card CASE-001 <sha256> `
  --verdict malicious --confidence high `
  --analyst "Name" `
  --verdict-notes "Specific observations and references to run-id/Evidence"
```

Valid confidence values: `low`, `medium`, `high`. If no verdict is provided, the verdict saved in `case.json` is used; otherwise, `unknown/low` is used. Harness does not automatically assign a malicious verdict based on entropy, strings, filename, exit code, or a single signature. In the AI pipeline, the selected OpenCode model sets the verdict with reason/limitations and saves it in `ai-analysis.json`; this is inference, not automated attribution. If the model fails, the job fails instead of substituting an `unknown` verdict.

## Contents

- SHA-256/SHA-1/MD5, size, original filename, and case ID;
- verdict, confidence, analyst, and rationale;
- static type, entropy, PE, sections, and limited import/string coverage;
- dynamic run-id, backend, runtime, exit, and isolation status;
- Speakeasy entry points, number of API calls, and first 100 API names—as emulation, not native Windows;
- up to 20 medium/high-confidence IOC candidates in defanged form; low-confidence noise from compressed data is excluded from the report;
- ZIP contents, member sizes/SHA-256/types, and specific indicators;
- Evidence index with paths, SHA-256 hashes, and sizes.

## Report Subject for ZIP

For a ZIP, the card selects content based on the REMnux `recursive-summary.json` or, if it is absent, the `archive-analysis.json` inventory. One primary object becomes the report's `sample`: its path, SHA-256/SHA-1/MD5, size, and type are used in JSON/Markdown/PDF/DOCX. Multiple objects form a `content_objects` summary; their individual hashes are not replaced by container hashes. The outer ZIP is stored separately in `container` for provenance, while the output path remains `report/<outer-sha256>/`. If the contents have not been extracted, `report_scope=archive_container_unresolved` and the limitation is shown explicitly.

The report contains only substantive observations about the file. Limitations, next steps, and empty dynamic-analysis sections are omitted. The AI `reason` is saved in `verdict_notes`; summary/limitations remain only in the source `ai-analysis.json` and are not duplicated in PDF/DOCX/MD. AI `deep_analysis` is combined with REA/Ghidra Evidence, with the latter taking precedence.

For any AI verdict (`legitimate`, `unknown`, `suspicious`, `malicious`), a second request is made after classification in **the same OpenCode session**. The model uses the original Evidence, REA/Ghidra results, and decompilation from the chat to fill all card sections with coherent paragraphs: type, development tools, core functionality, dependencies, persistence, privileges, loaders, data collection, processes, file system, registry, network, and anti-analysis. The absence of proven behavior is presented as a negative observation with the scope examined, not as a guess. The result is stored separately in `artifacts/static/<sha256>/report-narrative.json` with the model, session ID, and prompt SHA-256; the source `ai-analysis.json` and `deep-analysis.json` are not overwritten. In the template, the narrative takes precedence over brief fallback fields, while technical payload/addresses from deep Evidence are retained.

If a chat continuation returns a final classification with an explicit `marlen_action=update_ai_verdict`, Go updates the existing `ai-analysis.json`, adds Evidence from REMnux Python runs, and reruns the narrative and report generator without rerunning the static pipeline. Plain text, prose around JSON, and JSON without the marker do not trigger an update. Narrative/card errors remain visible and do not cause the previous verdict to be substituted.

If the verdict changes, a file with the corresponding new name is created; the previous automatically generated report is not deleted automatically, to preserve the history and the analyst's work. Current paths are available in `case.json -> samples[].analyses.sample_card.paths` and in the `sample_card_generated` event.

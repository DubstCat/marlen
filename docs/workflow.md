# Investigation Workflow

## 1. Define Questions and Scope

Before uploading the sample, formulate the questions: format identification, packing, configuration, algorithm, persistence, network protocol, and impact. For each question, specify the required Evidence in advance. Record the authorized environment, network restrictions, and stopping criteria.

## 2. Create a Case and Intake the Sample

```powershell
python harness.py init-case CASE-2026-001 --title "..." --analyst "..."
python harness.py intake CASE-2026-001 ".\quarantine\input" --source "..." --analyst "..."
```

Review `case.json` and `logs/events.jsonl`. Do not use the original filename as evidence of family or function.

## 3. Static Overview

```powershell
python harness.py triage CASE-2026-001 <sha256>
python harness.py iocs CASE-2026-001 <sha256>
```

Review `triage.json`, then examine strings selectively. Do not begin by bulk-reading all strings without a hypothesis. Document coverage: limits, truncated strings, parser errors, and unknown sections.

## 4. In-Depth Analysis

Choose a route based on the type:

- PE/native: imports, resources, sections, functions, xrefs, and pseudocode;
- .NET: metadata, types, methods, and managed IL;
- document/script: container, macros/objects, and static decoding of a copy;
- APK: manifest, resources, DEX, and code;
- archive: inventory and member hashes, followed by separate intake of derivatives;
- PCAP/logs: stored records only, noting losses and filters.

Use REA/Ghidra/IDA/REMnux as needed. Preserve Evidence IDs, versions, and limitations. Pseudocode is not the original source code. If static REA/Ghidra tools are not configured or exposed, state that limitation instead of claiming they were used.

### AI-Assisted Unpacking and Custom Python

Review `ARCHIVE ANALYSIS` and `RECURSIVE STATIC ANALYSIS` Evidence before retrying extraction. Downloaded derived artifacts are listed with their full `sha256` and `local_path` (`downloaded=true` for archive members; `output_path` for recursive nodes). For a packed/installer/nested container, make bounded static unpack attempts when Evidence shows `unpack_required`, `needs_strategy`, or a nested payload, then base the verdict on the most substantive extracted object or record the concrete blocker.

- `marlen_unpack` validates declarative strategies (`slice`, `xor`, `not`, `reverse`, `base64`, `hex`, `zlib`, `deflate`, `gzip`, `bzip2`, `xz`, `lzma`, `rc4`) against the registered original sample and requires explicit output validation; successful strategies enter the local learned library.
- Custom decoding uses `marlen_python` in REMnux only, with session approval and mandatory network lockdown. To analyze a downloaded derived artifact directly, pass its full `sha256` as `sample_sha256` instead of re-extracting the outer container. `marlen_unpack` does not target derived artifacts.
- Each `marlen_python` call runs in a fresh ephemeral sandbox: the working directory and files do not persist between calls. Write self-contained scripts, batch related checks, and return concise findings and hashes. `stdout`/`stderr` are capped at 64 KiB each; optional structured JSON at `MARLEN_RESULT_PATH` is capped at 1 MiB.
- Avoid duplicate scripts and brute-force parameter sweeps. After 2–3 targeted attempts fail or a format/key remains unresolved, stop and record the exact blocker and limitation.

## 5. Dynamic Verification

Perform this only if static data does not answer the question and an isolated VM is available. Check the backend and explicitly confirm execution:

```powershell
python harness.py remnux-check
python harness.py remnux-prepare
python harness.py dynamic-remnux CASE-2026-001 <sha256> --execute-in-remnux --runtime auto --timeout 60
```

ELF runs natively in Linux, and PE is emulated by Speakeasy with a separate limitations note. Evidence is downloaded under the run-id, and the card is updated automatically. See `dynamic-analysis.md`. Do not expand actions beyond the approved scenario.

## 6. Synthesis

For each conclusion, specify:

- **Observation:** the directly observed fact and its source;
- **Inference:** the analytical interpretation and confidence;
- **Unknown:** what was not checked and which data is missing or filtered.

Qualify a negative finding with its scope: “not found in analyzed functions X–Y,” not “absent from the sample.”

## 7. Completion

```powershell
python harness.py summary CASE-2026-001
python harness.py verify CASE-2026-001 --analyst "..."
python harness.py set-status CASE-2026-001 closed --analyst "..." --notes "Report reviewed"
```

Review the IOCs, ATT&CK mapping, Evidence index, and unresolved questions. Save the report without live samples or secrets. Revert the isolated VM to a clean snapshot.

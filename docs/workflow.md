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

Use REA/Ghidra/IDA/REMnux as needed. Preserve Evidence IDs, versions, and limitations. Pseudocode is not the original source code.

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

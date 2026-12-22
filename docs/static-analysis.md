# Static analysis

## Built-in triage

`triage` reads the registered copy as bytes and verifies its SHA-256 and size against `case.json` before analysis.

Results:

- `triage.json` — magic bytes, SHA-256/SHA-1/MD5, entropy, PE headers/sections, and limitations;
- `strings.json` — offsets, encoding, length, and truncation indicators;
- `strings.txt` — convenient representation with escaped strings;
- `auto-iocs.*` — after the separate `iocs` command;
- `report/<sha256>/Отчёт.*` — automatic card with the current verdict (`unknown` by default).

Limits are set in `config/harness.json` or with flags. Increase file/string limits only after assessing RAM and disk usage. `truncated=true` means incomplete string coverage.

## Interpretation

- High entropy can occur with packers, encrypted data, compressed resources, and ordinary media. It is not a conclusion by itself.
- A COFF timestamp is easily forged; retain the raw value and do not describe it as a reliable compilation date.
- An API import shows a table declaration, not an actual call. Dynamically resolved APIs may be absent from the imports.
- A URL/key/command string is an artifact. Confirm its use through xrefs, code, or dynamic observation.
- The overlay is calculated from the maximum end of valid raw sections by the built-in parser; certificates and nonstandard layouts require separate verification.
- A YARA-family match is similarity to a rule, not confirmed attribution.

## YARA over unpacked content

The recursive REMnux analysis (`analyze-remnux`, used by the UI pipeline) compiles the configured rule sets and scans every extracted node. Archive containers are opened first (password `infected` by default) and are deliberately not scanned themselves; only the unpacked objects are. Matches, matched strings, per-source compile status and the rule-set hash are saved in `yara-summary.json`, `recursive-analysis.json` and `case.json`, and are passed to the AI as similarity indicators. See [yara.md](yara.md).

## PE with `pefile`

The optional package adds imphash, imports, and exports. The limits are 512 DLLs and 4096 imported functions, and 4096 exports. `*_truncated` flags must be taken into account. A `pefile` error does not hide the baseline parsing results and is recorded in JSON.

## IOC candidates

The `iocs` command makes no DNS/HTTP requests. It extracts URLs, IPs, domains, email addresses, registry paths, and Windows paths. Domains resembling filenames are partially filtered, but false positives remain. `confidence=low/medium` reflects the extraction context, not the likelihood of maliciousness.

Copy only verified values into `iocs/iocs.csv`. In `observation_type`, distinguish between `static_artifact` and `observed_behavior`.

## Derived files

Save unpacked/decoded components in `samples/working` and complete a copy of `samples/working/derived-sample-template.json`: parent SHA-256, operation, tool, command, and new SHA-256. If needed, register the derived file as a separate sample with a clear source description. Do not replace the parent.

# YARA rules in the analysis workflow

YARA is part of the recursive static analysis that runs **inside REMnux** (`analyze-remnux`, and therefore the Go UI pipeline). Rules are compiled and applied in the VM; the host only downloads, verifies, packages and uploads rule text. Nothing in this workflow executes a sample, an archive member or a rule file on the host.

## Policy: unpacked content only

Rules are applied **only to already unpacked content**:

1. The recursive analyzer walks the sample tree as usual. Archive containers are opened first — ZIP members with the configured archive password (`infected` by default, `MARLEN_ARCHIVE_PASSWORD`/UI archive password), 7z/RAR/TAR/gzip/bzip2/xz through the same bounded workers.
2. The extracted objects become child nodes and **those nodes are scanned**.
3. The container nodes themselves are intentionally **not** scanned: kinds `zip`, `7z`, `rar`, `tar`, `gzip`, `bzip2`, `xz` get `analysis.yara.status = "skipped_archive_container"`. Scanning the compressed/encrypted blob would only produce noise.
4. Non-container inputs (PE, ELF, scripts, documents, images, unknown data) are scanned directly, because there is nothing to unpack.

This means an archive is always *extracted first, then analyzed*: a payload that only exists inside a password-protected ZIP is scanned after decryption with `infected`, not before.

## Rule sources

`config/yara-sources.json` (committed) defines the sources. Remote archives are pinned by **commit URL + SHA-256 + byte size**; a download that does not match is rejected.

| id | source | license | notes |
|---|---|---|---|
| `marlen` | `yara/marlen-baseline.yar` (local, shipped with MARLEN) | same as MARLEN | small reviewed baseline: PowerShell cradles/encoded commands, Office auto-exec macros, LOLBin abuse, Defender tampering, ransom-note text, UPX, embedded PE headers |
| `elastic` | [elastic/protections-artifacts](https://github.com/elastic/protections-artifacts), pinned commit | Elastic License 2.0 | actively maintained; 1074 rule files at the pinned commit |
| `community` | [Yara-Rules/rules](https://github.com/Yara-Rules/rules), pinned commit | GPL-2.0 | compiled through its `index.yar`, because the index includes the individual files |

Vendor rules are downloaded into **`<workspace>/yara/vendor/<id>/`** with a `manifest.json` (URL, commit, archive SHA-256, license, file count, tree hash, fetch time). They are **not committed** to Git (`yara/vendor/` is gitignored) and are not required for the app to work: without them only the baseline source is used, and the missing sources are reported in `errors`.

```bash
# install every default source (marlen + elastic + community)
python harness.py yara-fetch

# only one source, or force a reinstall
python harness.py yara-fetch --source elastic
python harness.py yara-fetch --source community --force

# what is configured/installed, and in doctor
python harness.py yara-status
python harness.py doctor
```

Downloads are limited to the pinned HTTPS hosts (`codeload.github.com`, `github.com`, `objects.githubusercontent.com`), 64 MiB per archive, 120 s timeout, and extraction is bounded (20k files, 512 MiB, 16 MiB per rule file) with path-traversal and non-text rejection.

## Configuration

`config/harness.json`:

```json
"yara": {
  "enabled": true,
  "sources": [],
  "max_matches_per_file": 100,
  "scan_timeout_seconds": 60,
  "compile_timeout_seconds": 300,
  "scan_budget_seconds": 300,
  "max_rule_files": 6000,
  "max_rules_bytes": 100663296
}
```

- `sources: []` means "use `default_sources` from `config/yara-sources.json`". Set for example `["marlen", "elastic"]` to skip the community set.
- `enabled: false` disables YARA without touching the rest of the analysis (`yara-summary.json` then records `enabled=false`).
- `scan_budget_seconds` caps the total YARA time of one recursive run; nodes after the budget get `status = "skipped_budget"`.

To add your own rules, put a `.yar` file in `yara/` and add a `local` source to `config/yara-sources.json` (or to the workspace copy, which takes precedence):

```json
"myrules": {
  "name": "My rules",
  "kind": "local",
  "path": "yara/my-rules.yar",
  "license": "yours"
}
```

To update a remote set, pin the new commit in `url` and set `archive_sha256`/`archive_bytes` to the values of that archive, then run `yara-fetch --force`. The compiled cache is keyed by the package hash, so a changed rule set is recompiled automatically.

## How it runs in REMnux

1. The host builds a **deterministic** `yara-rules.tar.gz` (sorted entries, zero mtimes) containing `sources/<id>/…` plus a plan with every file's SHA-256. The package SHA-256 identifies the rule set.
2. If `/var/tmp/marlen-yara/<package sha256>/ready.json` already exists, nothing is uploaded or recompiled (`cache: "hit"`).
3. Otherwise the guest extracts only the files listed in the plan and verifies each SHA-256, then compiles **one `.yarc` per source** with `yarac` (namespace = source id). YARA cannot load several compiled files in one invocation, so each source is scanned separately.
4. If a source fails to compile as a whole, its files are compiled individually to find the broken ones and the healthy subset is recompiled; the result is `compiled_with_errors` with `failed_files` and sample errors. A source that still fails is reported in `errors` and does not stop the rest of the analysis.
5. Each eligible node is scanned with `yara -C -w -s -m -g -e -l <max_matches>` per compiled source, under the existing `malre-sandbox`/`no_new_privs` restrictions and the REMnux network lockdown. Output is bounded (512 KiB per scan) and parsed into structured matches.
6. Per-node matches are capped at 25 rules × 8 strings × 160 chars, defanged, and aggregated into a run-level summary.

## Evidence produced

- `artifacts/static/<sha>/recursive-analysis.json` — full result: top-level `yara` block (status, `ruleset_sha256`, YARA version, per-source compile status, scanned/skipped node counts, matched rules with node ids/names/hashes) and per-node `analysis.yara` (status, matches, tags, meta, matched strings, truncation).
- `artifacts/static/<sha>/yara-summary.json` — compact summary used by the UI events and the AI prompt.
- `artifacts/static/<sha>/recursive-summary.json` — includes the same compact `yara` block plus per-node matches.
- `case.json` → `samples[].analyses.yara_analysis` (status, `match_count`, `ruleset_sha256`, path).
- `logs/events.jsonl` → `recursive_analysis_completed` with `yara_status`/`yara_matches`.
- The AI prompt gets a `YARA` section with the explicit instruction that matches are similarity indicators only.

## Interpretation and limits

- A match is **similarity to a rule**, not attribution, not a family verdict and not executed behavior. Rule names/metadata are untrusted text from third parties.
- **No match does not make a file legitimate.** Coverage depends on the installed sources, compile failures, scan budget and truncation, all of which are recorded.
- The baseline rules are deliberately narrow heuristics (administration scripts and installers can match them); corroborate with imports, code, IOCs or dynamic evidence.
- YARA runs on the **static** path. Dynamic REMnux runs are separate and keep their own Evidence.
- Scanning happens in the VM; `run-tool … yara --rules <file>` remains available for a single rule file through the host tool allowlist.

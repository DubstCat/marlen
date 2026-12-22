# YARA

MARLEN runs YARA in REMnux over **unpacked content**: archives are extracted first (password `infected` by default) and the extracted objects are scanned, while the archive containers themselves are skipped. See [../docs/yara.md](../docs/yara.md) for the full workflow, Evidence and limits.

## Layout

- `marlen-baseline.yar` — small reviewed baseline rules shipped with MARLEN. Each rule records purpose, author, date, reference and its limitations; a match is a similarity indicator, not attribution.
- `vendor/<source>/` — third-party rule sets installed by `yara-fetch` into the **workspace** (`<workspace>/yara/vendor`), with a `manifest.json` (URL, pinned commit, archive SHA-256, license, tree hash). Gitignored: rules are downloaded per workspace, not committed.
- Additional `*.yar` files can be added as `local` sources in `config/yara-sources.json`.

## Commands

```bash
python harness.py yara-fetch                 # install pinned rule sets (elastic + community)
python harness.py yara-fetch --source elastic --force
python harness.py yara-status                # configured sources and installed rule counts
python harness.py doctor                     # includes the same YARA status
python harness.py run-tool CASE-001 <sha256> yara --rules ./yara/marlen-baseline.yar
```

Do not run rules against an unrestricted set of real user files, and do not include live positive fixtures in the repository.

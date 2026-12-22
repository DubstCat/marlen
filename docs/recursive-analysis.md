# Recursive Analysis and Learned Unpacking

`analyze-remnux` runs the static recursive runner in REMnux for **any registered file**. The Go pipeline invokes it automatically after triage/IOC; ZIP additionally follows the existing specialized `archive-remnux` path.

Neither the sample, a derived payload, a script, nor a macro is executed. Host code only verifies integrity, transfers bytes over SFTP, downloads Evidence, and updates the declarative strategy library.

## Evidence Graph

Each `recursive-analysis.json` node contains SHA-256/SHA-1/MD5, size, magic/worker, parent, provenance operation, and local derived path. `recursive-summary.json` is a compact version for AI and cards. Each run has a separate `recursive/<run-id>/derived/`, so a repeated analysis does not overwrite previous read-only Evidence. Failure to download an optional derived copy is recorded in `download_skipped` and does not invalidate the guest graph; the mandatory result.json and hash checks remain required.

Limits: 128 nodes, depth 7, 128 MiB per derived node, 512 MiB total, and 48 children per node. The statuses `analyzed`, `needs_strategy`, `worker_error`, and `rejected_limits` are explicitly distinguished. `needs_strategy` is not represented as failed or successful unpacking.

## Automatic Probes

- ZIP/OOXML and supported 7z/RAR through validated static parsers; ZIP encryption is handled with `MARLEN_ARCHIVE_PASSWORD` (default `infected`) without storing the password in the report;
- TAR through a bounded, in-memory-only `tarfile` reader, with path/size validation and without writing members to the filesystem;
- PE overlay, PNG/JPEG/GIF trailing data;
- embedded PE/ELF/PDF/ZIP/gzip/7z by structural signatures;
- gzip/bzip2/XZ;
- single-byte XOR only for unknown buffers up to 4 MiB and only when a recognized structure is obtained;
- Base64/hex only when a recognized structure is obtained after decoding;
- UPX and Inno 6.4.x as static byte transformations.

## Document/Browser Workers

| Type | Static Evidence |
|---|---|
| JavaScript/JSE, VBScript/VBE/WSF, HTA/HTML/SVG | dynamic-code, DOM, ActiveX/COM, shell, network, Base64, persistence, and credential markers; URLs are only defanged, with no navigation |
| PowerShell/batch/shell/Python | command execution, network, encoded content, and persistence markers without execution |
| PDF | JavaScript/OpenAction/Launch/EmbeddedFile/RichMedia/XFA markers; `pdfid`/`pdf-parser`, if installed |
| OLE/legacy Office | macro/object markers; `oleid`/`olevba`, if installed |
| OOXML | vbaProject, embeddings, ActiveX, and external relationships; selected members are analyzed recursively |
| RTF | object/objdata/pict/bin/math markers; `rtfdump`, if installed |
| LNK/CHM | type routing and static strings; other formats continue through the generic/AI route |

A string or marker is an artifact, not an observation of executed behavior. The absence of a specialized worker does not imply legitimacy: the file remains on the generic/AI route.

## Learned Strategy Library

Built-in strategies: `config/unpack-strategies.json`. Automatically learned strategies: Git-ignored `config/unpack-strategies.local.json`.

A strategy is strict-schema data, not Python or shell:

```json
{
  "strategy_id": "example-xor-pe",
  "match": {"kind": "data", "magic_prefix": "1700", "min_size": 512},
  "operations": [{"op": "xor", "key_hex": "5a"}],
  "validation": {"kind_in": ["pe"], "magic_prefix": "4d5a"}
}
```

`slice`, `xor`, `not`, `reverse`, `base64`, `hex`, `zlib`, `deflate`, `gzip`, `bzip2`, `xz`, `lzma`, and `rc4` are allowed. Arbitrary fields, source code, and raw LZMA without a reviewed decoder profile are rejected. The required `validation` must confirm a SHA-256 or recognized structure. Only strategies that actually produced a valid node in REMnux are saved; the record includes the source sample and strategy digest.

On subsequent runs, the matcher applies a strategy to matching nodes at any depth. A nonmatching key/algorithm remains a failed attempt and does not become learned behavior. The library is limited to 256 strategies and 16 operations per strategy.

## AI Iteration

`marlen_unpack` is available in the MARLEN session. In response to `needs_strategy`, the model can propose a candidate, obtain the result, adjust parameters, and retry. `marlen_unpack_approve` prompts for `once/reject` in `Ask always` and is applied automatically for REMnux in `Ask if needed`/`Never ask`; the candidate SHA-256 remains in provenance but is not displayed as a separate line in the permission card. After success, the strategy is automatically added to the local library.

`marlen_unpack` does not execute arbitrary code. If a new algorithm is needed, the existing `marlen_python` is used: the permission is applied according to the mode, network lockdown is mandatory, and execution is possible only in REMnux. There is no host self-modification or host execution fallback.

Each `marlen_python` call runs in a fresh ephemeral REMnux sandbox, so scripts must be self-contained and cannot rely on files left by a previous call. When a downloaded derived artifact is recorded in `archive-analysis.json` (`derived_members` with `downloaded=true`, `sha256`, and `local_path`) or `recursive-analysis.json` (`nodes` with `output_path`, `sha256`, and `local_path`), the model can pass its full SHA-256 as `sample_sha256` to `marlen_python` and target that artifact directly instead of re-extracting it from the root container. Permission validation and the harness verify that the derived SHA-256 belongs to the current case Evidence and that the local file matches its recorded hash and size; `marlen_unpack` remains limited to the registered original sample. Keep runs focused, batch related checks, and stop after 2–3 targeted failures to report the unresolved format/key as a limitation rather than brute-forcing.

## CLI

```powershell
python harness.py analyze-remnux CASE-001 <sha256>
Get-Content candidate.json -Raw | python harness.py strategy-remnux CASE-001 <sha256>
```

An unknown packer does not guarantee successful unpacking: new parameters/keys and the algorithm must be derived from Evidence. The system expands coverage through verified strategies and reviewed built-in decoders, not unlimited brute force or fabricated results.

# Deep static analysis Evidence

`artifacts/static/<sha256>/deep-analysis.json` combines derived REA/Ghidra data. It does not replace the original provider Evidence and does not describe execution.

Fields used in the report:

- `provider`: REA/Ghidra provider and version;
- `target_sha256`: the derived PE being analyzed, not just the original ZIP;
- `unpacker`: confirmed UPX/Inno Setup/other tool or `not_packed`/`unsupported`;
- `packing`: specific packer/compression evidence;
- `payload`: extracted components and their purpose, if established;
- `algorithm`: algorithm confirmed by code;
- `key_schedule`: KDF/IV/nonce/key expansion, if established;
- `key_material`: embedded key/secret, if actually present and confirmed by addresses/bytes;
- `addresses`: functions and references supporting the algorithm/key;
- `functions`: selected pseudocode/assembly Evidence;
- `imports`, `certificates`, `resources`: structured PE facts;
- `evidence`: references to provider Evidence IDs and local derived files.

Values such as `EncryptionKDFSalt`, `RandomXorStartOffset`, and similar strings do not automatically establish an algorithm. Xrefs/decompilation are required. `UPX` is compression, not keyed encryption. If evidence is absent, the fields remain empty: the report does not invent an algorithm or key.

Derived PE/unpacked files and OLE/RTF/PDF documents are stored as read-only `.bin` files with separate SHA-256 hashes and provenance. REA/Ghidra and static OLE parsers use them only as data. No member is executed.

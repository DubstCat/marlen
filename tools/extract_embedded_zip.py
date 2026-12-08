#!/usr/bin/env python3
"""Extract a bounded streaming ZIP local member as data; never execute payloads."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import zlib

LOCAL_HEADER = struct.Struct("<IHHHHHIIIHH")
MAX_OUTPUT_BYTES = 512 * 1024 * 1024
CHUNK = 1024 * 1024


def parse_header(source, offset: int) -> dict:
    source.seek(offset)
    raw = source.read(LOCAL_HEADER.size)
    if len(raw) != LOCAL_HEADER.size:
        raise ValueError("truncated ZIP local header")
    signature, version, flags, method, mtime, mdate, crc, packed, unpacked, name_len, extra_len = LOCAL_HEADER.unpack(raw)
    if signature != 0x04034B50:
        raise ValueError("invalid ZIP local signature")
    name_raw = source.read(name_len)
    extra = source.read(extra_len)
    if len(name_raw) != name_len or len(extra) != extra_len:
        raise ValueError("truncated ZIP local name/extra")
    return {
        "offset": offset,
        "version": version,
        "flags": flags,
        "method": method,
        "crc32": crc,
        "packed_size": packed,
        "unpacked_size": unpacked,
        "name": name_raw.decode("utf-8", errors="replace"),
        "extra_bytes": len(extra),
        "data_offset": source.tell(),
    }


def extract_at(source_path: Path, offset: int, output_dir: Path, max_output: int = MAX_OUTPUT_BYTES) -> dict:
    output_dir.mkdir(parents=True, exist_ok=True)
    output = output_dir / "payload.bin"
    with source_path.open("rb") as source:
        header = parse_header(source, offset)
        if header["flags"] & 1:
            raise ValueError("ZIP local member is encrypted; password is required")
        if header["method"] not in {0, 8}:
            raise ValueError(f"unsupported ZIP compression method {header['method']}")
        source.seek(header["data_offset"])
        sha = hashlib.sha256()
        crc = 0
        total = 0
        consumed = 0
        decoder = zlib.decompressobj(-15) if header["method"] == 8 else None
        with output.open("xb") as target:
            while True:
                chunk = source.read(CHUNK)
                if not chunk:
                    break
                consumed += len(chunk)
                pending = chunk
                while pending:
                    if decoder is None:
                        produced = pending
                        pending = b""
                    else:
                        produced = decoder.decompress(pending, min(CHUNK, max_output + 1 - total))
                        pending = decoder.unconsumed_tail
                    if produced:
                        total += len(produced)
                        if total > max_output:
                            raise ValueError("payload exceeds 512 MiB output limit")
                        sha.update(produced)
                        crc = zlib.crc32(produced, crc)
                        target.write(produced)
                    if decoder is None or (decoder.eof and not pending):
                        break
                if decoder is not None and decoder.eof:
                    consumed -= len(decoder.unused_data)
                    break
                if decoder is None and header["packed_size"] and consumed >= header["packed_size"]:
                    break
        if decoder is not None and not decoder.eof:
            raise ValueError("Deflate stream ended before end-of-stream marker")
        output.chmod(0o444)
        result = dict(header)
        result.update(
            status="completed",
            output_path=str(output),
            actual_unpacked_size=total,
            actual_packed_size=consumed,
            sha256=sha.hexdigest(),
            actual_crc32=f"{crc & 0xFFFFFFFF:08x}",
            crc_matches=(header["crc32"] in {0, crc & 0xFFFFFFFF}),
            execution=False,
        )
        with output.open("rb") as handle:
            prefix = handle.read(32)
        result["magic_hex"] = prefix.hex()
        if prefix.startswith(b"\x89PNG\r\n\x1a\n") and len(prefix) >= 24:
            result["format"] = "png"
            result["png_width"], result["png_height"] = struct.unpack(">II", prefix[16:24])
        elif prefix.startswith(b"MZ"):
            result["format"] = "pe"
        else:
            result["format"] = "unknown"
        return result


def main() -> int:
    if len(sys.argv) != 4:
        raise SystemExit("Usage: extract_embedded_zip.py SOURCE OFFSET OUTPUT_DIR")
    source = Path(sys.argv[1]).resolve()
    offset = int(sys.argv[2], 0)
    output_dir = Path(sys.argv[3]).resolve()
    try:
        result = extract_at(source, offset, output_dir)
    except Exception as exc:
        result = {"status": "failed", "error": f"{type(exc).__name__}: {exc}", "execution": False}
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result.get("status") == "completed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

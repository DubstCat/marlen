from __future__ import annotations

import hashlib
import lzma
import stat
import struct
import tempfile
import unittest
from pathlib import Path
import zlib

from tools.extract_inno_setup import (
    BLOCK_HEADER,
    HEADER_STRINGS,
    OFFSET_TABLE,
    OFFSET_TABLE_ID,
    decode_source,
    extract_payloads,
)


def wide(value: str) -> bytes:
    raw = value.encode("utf-16le")
    return struct.pack("<i", len(raw)) + raw


def ansi(value: bytes = b"") -> bytes:
    return struct.pack("<i", len(value)) + value


def compressed_block(data: bytes) -> bytes:
    filters = [{"id": lzma.FILTER_LZMA1, "dict_size": 0x200000, "lc": 3, "lp": 0, "pb": 2}]
    compressed = lzma.compress(data, format=lzma.FORMAT_RAW, filters=filters)
    clean = bytes.fromhex("5d00002000") + compressed
    stored = bytearray()
    for offset in range(0, len(clean), 4096):
        chunk = clean[offset:offset + 4096]
        stored.extend(struct.pack("<I", zlib.crc32(chunk) & 0xFFFFFFFF))
        stored.extend(chunk)
    header = BLOCK_HEADER.pack(len(stored), 1)
    return struct.pack("<I", zlib.crc32(header) & 0xFFFFFFFF) + header + stored


def synthetic_inno(payload: bytes) -> bytes:
    counts = [0] * 16
    counts[7] = 1  # files
    counts[8] = 1  # file locations
    header = bytearray()
    for name in HEADER_STRINGS:
        header.extend(wide("fixture-app" if name == "AppName" else "{app}\\payload.bin" if name == "DefaultDirName" else ""))
    for _ in range(4):
        header.extend(ansi())
    header.extend(struct.pack("<16i", *counts))
    header.extend(b"\0" * 20)  # MinVersion / OnlyBelowVersion
    header.extend(b"\1")  # modern wizard
    header.extend(struct.pack("<ii", 120, 120))
    header.extend(b"\0")  # alpha format
    header.extend(struct.pack("<i", 0))
    header.extend(b"\0" * 16)
    header.extend(struct.pack("<i", 200000))
    header.extend(b"\0" * 24)
    header.extend(struct.pack("<q", 0))
    header.extend(struct.pack("<i", 1))
    header.extend(bytes((0, 0, 3, 0, 0, 0, 4)))  # compression method = lzma2
    header.extend(bytes((2, 2)))
    header.extend(struct.pack("<q", 0))
    header.extend(b"\0" * 6)
    names = ["", "{app}\\payload.bin"] + [""] * 8
    for value in names:
        header.extend(wide(value))
    header.extend(b"\0" * 20)
    header.extend(struct.pack("<iiqh", 0, 0, 0, -1))
    header.extend(b"\0" * 4)
    header.extend(b"\0")  # user file
    header.extend(struct.pack("<I", 0))  # wizard images
    header.extend(struct.pack("<I", 0))  # small wizard images

    raw_lzma2 = lzma.compress(payload, format=lzma.FORMAT_RAW, filters=[{"id": lzma.FILTER_LZMA2, "dict_size": 0x100000}])
    chunk = b"zlb\x1a" + bytes((16,)) + raw_lzma2
    location = bytearray(struct.pack("<iii", 0, 0, 0))
    location.extend(struct.pack("<qqq", 0, len(payload), len(raw_lzma2) + 1))
    location.extend(hashlib.sha256(payload).digest())
    location.extend(b"\0" * 8)
    location.extend(struct.pack("<II", 0, 0))
    location.extend(b"\x10")  # ChunkCompressed, no call filter, no encryption
    assert len(location) == 85

    offset0 = len(chunk)
    setup_id = b"Inno Setup Setup Data (6.4.3)".ljust(64, b"\0")
    metadata = setup_id + compressed_block(bytes(header)) + compressed_block(bytes(location))
    table_offset = offset0 + len(metadata)
    without_crc = OFFSET_TABLE_ID + struct.pack("<7I", 1, table_offset + OFFSET_TABLE.size, 0, 0, 0, offset0, 0)
    table = without_crc + struct.pack("<I", zlib.crc32(without_crc) & 0xFFFFFFFF)
    return chunk + metadata + table


class InnoSetupExtractorTests(unittest.TestCase):
    def test_synthetic_metadata_and_payload_round_trip(self):
        payload = b"MARLEN synthetic Inno payload\n" * 1000
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "setup.bin"
            source.write_bytes(synthetic_inno(payload))
            metadata, compiled_code, raw_metadata, images = decode_source(source)
            self.assertEqual(metadata["header"]["AppName"], "fixture-app")
            self.assertEqual(metadata["header"]["compression_method"], "lzma2")
            self.assertEqual(metadata["header"]["counts"]["files"], 1)
            self.assertEqual(metadata["files"][0]["DestName"], "{app}\\payload.bin")
            self.assertEqual(compiled_code, b"")
            self.assertGreater(len(raw_metadata), 0)
            self.assertEqual(images, {"wizard_images": [], "wizard_small_images": []})
            self.assertTrue(metadata["metadata_block"]["chunks_crc_match"])
            results = extract_payloads(source, metadata, root / "payloads")
            self.assertEqual(len(results), 1)
            result = results[0]
            self.assertEqual((root / "payloads" / "payload-000.bin").read_bytes(), payload)
            self.assertEqual(result["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertTrue(result["sha256_matches_metadata"])
            self.assertFalse(result["chunk_encrypted"])
            self.assertFalse(result["call_instruction_filter_inverted"])
            self.assertEqual(stat.S_IMODE((root / "payloads" / "payload-000.bin").stat().st_mode) & 0o222, 0)

    def test_offset_table_and_chunk_crc_are_checked(self):
        payload = b"fixture"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "setup.bin"
            source.write_bytes(synthetic_inno(payload))
            corrupted = bytearray(source.read_bytes())
            corrupted[0] ^= 1
            source.write_bytes(corrupted)
            with self.assertRaisesRegex(ValueError, "LZMA2|compressed chunk|Corrupt|invalid"):
                metadata, _, _, _ = decode_source(source)
                extract_payloads(source, metadata, root / "payloads")


if __name__ == "__main__":
    unittest.main()

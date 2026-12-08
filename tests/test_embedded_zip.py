from __future__ import annotations

import hashlib
import stat
import struct
import tempfile
import unittest
from pathlib import Path
import zlib

from tools.extract_embedded_zip import LOCAL_HEADER, extract_at


class EmbeddedZipTests(unittest.TestCase):
    def make_stream(self, payload: bytes, name: bytes = b"payload.bin") -> bytes:
        compressor = zlib.compressobj(level=6, wbits=-15)
        packed = compressor.compress(payload) + compressor.flush()
        header = LOCAL_HEADER.pack(
            0x04034B50, 20, 8, 8, 0, 0, zlib.crc32(payload) & 0xFFFFFFFF, 0, 0, len(name), 0
        )
        return b"MZ" + b"\0" * 126 + header + name + packed + b"PK\x07\x08" + b"\0" * 12

    def test_streaming_deflate_member_without_central_directory(self):
        payload = b"MARLEN synthetic payload\n" * 1000
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "setup.bin"
            source.write_bytes(self.make_stream(payload))
            result = extract_at(source, 128, root / "out")
            self.assertEqual(result["status"], "completed")
            self.assertEqual((root / "out" / "payload.bin").read_bytes(), payload)
            self.assertEqual(result["sha256"], hashlib.sha256(payload).hexdigest())
            self.assertTrue(result["crc_matches"])
            self.assertFalse(result["execution"])
            self.assertEqual(stat.S_IMODE((root / "out" / "payload.bin").stat().st_mode) & 0o222, 0)

    def test_png_dimensions_and_output_limit(self):
        payload = b"\x89PNG\r\n\x1a\n" + b"\0" * 8 + struct.pack(">II", 640, 480) + b"tail"
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "setup.bin"
            source.write_bytes(self.make_stream(payload, b"uninstall_end.png"))
            result = extract_at(source, 128, root / "out")
            self.assertEqual(result["format"], "png")
            self.assertEqual((result["png_width"], result["png_height"]), (640, 480))
            source.write_bytes(self.make_stream(b"x" * 10000))
            with self.assertRaisesRegex(ValueError, "output limit"):
                extract_at(source, 128, root / "limited", max_output=100)


if __name__ == "__main__":
    unittest.main()

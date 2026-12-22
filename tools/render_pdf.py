"""Render PDF pages to cached PNG images for MARLEN report preview."""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

import pymupdf as fitz


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("Usage: render_pdf.py INPUT.pdf OUTPUT_DIRECTORY")
    source = Path(sys.argv[1]).resolve()
    output_root = Path(sys.argv[2]).resolve()
    digest = hashlib.sha256(source.read_bytes()).hexdigest()[:16]
    output_dir = output_root / digest
    output_dir.mkdir(parents=True, exist_ok=True)
    document = fitz.open(source)
    pages: list[str] = []
    try:
        for index, page in enumerate(document):
            target = output_dir / f"page-{index + 1:03d}.png"
            if not target.is_file():
                page.get_pixmap(matrix=fitz.Matrix(1.5, 1.5), alpha=False).save(target)
            pages.append(str(target))
    finally:
        document.close()
    print(json.dumps({"pages": pages, "source_sha256": digest}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

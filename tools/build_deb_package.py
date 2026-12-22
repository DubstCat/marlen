"""Build a deterministic Debian package from electron-builder's linux-unpacked tree.

This is a small ar(1) writer, not an installer framework. It avoids FPM/Ruby and
uses only Python's standard library. No sample or workspace data is accepted.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import stat
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DEPENDS = "libgtk-3-0, libnotify4, libnss3, libxss1, libxtst6, xdg-utils, libatspi2.0-0, libuuid1, libsecret-1-0"


def _tar_info(path: Path, name: str, epoch: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    source = path.lstat()
    info.mode = stat.S_IMODE(source.st_mode)
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    info.mtime = epoch
    if stat.S_ISLNK(source.st_mode):
        info.type = tarfile.SYMTYPE
        info.linkname = os.readlink(path)
        info.size = 0
    elif stat.S_ISDIR(source.st_mode):
        info.type = tarfile.DIRTYPE
        info.size = 0
    elif stat.S_ISREG(source.st_mode):
        info.type = tarfile.REGTYPE
        info.size = source.st_size
    else:
        raise RuntimeError(f"Unsupported file type in Debian payload: {path}")
    return info


def _add_tree(archive: tarfile.TarFile, source: Path, prefix: str, epoch: int) -> None:
    for directory in ("opt", prefix):
        info = tarfile.TarInfo(directory)
        info.type = tarfile.DIRTYPE
        info.mode = 0o755
        info.mtime = epoch
        info.uid = info.gid = 0
        info.uname = info.gname = "root"
        archive.addfile(info)
    for path in sorted(source.rglob("*")):
        relative = path.relative_to(source).as_posix()
        name = f"{prefix}/{relative}"
        info = _tar_info(path, name, epoch)
        if info.isdir() or info.issym():
            archive.addfile(info)
        else:
            with path.open("rb") as handle:
                archive.addfile(info, handle)


def _write_tar_xz(path: Path, populate) -> None:
    with lzma.LZMAFile(path, "wb", format=lzma.FORMAT_XZ, preset=6) as compressed:
        with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.PAX_FORMAT) as archive:
            populate(archive)


def _ar_member(output, name: str, data: bytes, epoch: int) -> None:
    encoded = name.encode("ascii")
    if len(encoded) > 16 or b"\n" in encoded:
        raise ValueError("Debian ar member name is too long")
    header = b"".join([
        encoded.ljust(16),
        str(epoch).encode("ascii").ljust(12),
        b"0".ljust(6),
        b"0".ljust(6),
        b"100644".ljust(8),
        str(len(data)).encode("ascii").ljust(10),
        b"`\n",
    ])
    if len(header) != 60:
        raise AssertionError("Invalid ar header")
    output.write(header)
    output.write(data)
    if len(data) % 2:
        output.write(b"\n")


def read_ar(path: Path) -> dict[str, bytes]:
    """Small reader used by tests and package validation."""
    data = path.read_bytes()
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("Not an ar archive")
    offset = 8
    members: dict[str, bytes] = {}
    while offset < len(data):
        header = data[offset:offset + 60]
        if len(header) != 60 or header[58:60] != b"`\n":
            raise ValueError("Invalid ar member header")
        name = header[:16].decode("ascii").strip().rstrip("/")
        size = int(header[48:58].decode("ascii").strip())
        offset += 60
        members[name] = data[offset:offset + size]
        offset += size + size % 2
    return members


def build_deb(source: Path, output: Path, version: str, icon: Path, epoch: int = 0) -> Path:
    source = source.resolve()
    if not (source / "marlen").is_file() or not (source / "resources" / "runtime" / "bin" / "marlen").is_file():
        raise RuntimeError("linux-unpacked input is incomplete")
    runtime = source / "resources" / "runtime"
    if any((runtime / name).exists() for name in ("cases", "logs", "quarantine")) or list(runtime.rglob("*.local.json")):
        raise RuntimeError("Refusing workspace data or secrets in Debian payload")
    installed_size = sum(path.stat().st_size for path in source.rglob("*") if path.is_file())
    desktop = """[Desktop Entry]
Name=MARLEN
Comment=Isolated malware analysis workspace
Exec=/opt/MARLEN/marlen
Icon=marlen
Terminal=false
Type=Application
Categories=Utility;Security;
StartupNotify=true
""".encode("utf-8")
    control = f"""Package: marlen
Version: {version}
Section: utils
Priority: optional
Architecture: amd64
Depends: {DEPENDS}
Recommends: libappindicator3-1
Maintainer: MARLEN contributors
Homepage: https://github.com/DubstCat/marlen
Installed-Size: {(installed_size + 1023) // 1024}
Description: Isolated malware analysis workspace
 MARLEN desktop workspace for static analysis and controlled REMnux dynamic analysis.
""".encode("utf-8")
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="marlen-deb-", dir=output.parent) as temporary:
        work = Path(temporary)
        control_archive = work / "control.tar.xz"
        data_archive = work / "data.tar.xz"

        def populate_control(archive: tarfile.TarFile) -> None:
            info = tarfile.TarInfo("control")
            info.size = len(control)
            info.mode = 0o644
            info.mtime = epoch
            info.uid = info.gid = 0
            info.uname = info.gname = "root"
            archive.addfile(info, io.BytesIO(control))

        _write_tar_xz(control_archive, populate_control)

        def populate_data(archive: tarfile.TarFile) -> None:
            _add_tree(archive, source, "opt/MARLEN", epoch)
            for directory in ("usr", "usr/bin", "usr/share", "usr/share/applications", "usr/share/icons", "usr/share/icons/hicolor", "usr/share/icons/hicolor/scalable", "usr/share/icons/hicolor/scalable/apps"):
                info = tarfile.TarInfo(directory)
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                info.mtime = epoch
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                archive.addfile(info)
            launcher = tarfile.TarInfo("usr/bin/marlen")
            launcher.type = tarfile.SYMTYPE
            launcher.linkname = "/opt/MARLEN/marlen"
            launcher.mode = 0o777
            launcher.mtime = epoch
            launcher.uid = launcher.gid = 0
            launcher.uname = launcher.gname = "root"
            archive.addfile(launcher)
            for name, payload in (("usr/share/applications/marlen.desktop", desktop), ("usr/share/icons/hicolor/scalable/apps/marlen.svg", icon.read_bytes())):
                info = tarfile.TarInfo(name)
                info.size = len(payload)
                info.mode = 0o644
                info.mtime = epoch
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                archive.addfile(info, io.BytesIO(payload))

        _write_tar_xz(data_archive, populate_data)
        with output.open("wb") as deb:
            deb.write(b"!<arch>\n")
            _ar_member(deb, "debian-binary", b"2.0\n", epoch)
            _ar_member(deb, "control.tar.xz", control_archive.read_bytes(), epoch)
            _ar_member(deb, "data.tar.xz", data_archive.read_bytes(), epoch)
    members = read_ar(output)
    if set(members) != {"debian-binary", "control.tar.xz", "data.tar.xz"}:
        raise RuntimeError("Debian package validation failed")
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, default=ROOT / "desktop" / "dist" / "linux-unpacked")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--version", default=json.loads((ROOT / "desktop" / "package.json").read_text(encoding="utf-8"))["version"])
    parser.add_argument("--icon", type=Path, default=ROOT / "desktop" / "assets" / "marlen.svg")
    args = parser.parse_args()
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH", "0"))
    output = args.output or ROOT / "desktop" / "dist" / f"MARLEN-{args.version}-amd64.deb"
    result = build_deb(args.input, output, args.version, args.icon, epoch)
    print(f"{result}: {result.stat().st_size} bytes; sha256={hashlib.sha256(result.read_bytes()).hexdigest()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

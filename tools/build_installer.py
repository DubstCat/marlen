"""Build native MARLEN installers on the matching host OS.

Linux: AppImage + deb through electron-builder. Windows: per-user Inno Setup.
Use the release workflow to produce both from native runners; Wine is not used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "dist"


def run(command: list[str], *, timeout: int = 3600, cwd: Path = ROOT) -> None:
    subprocess.run(command, cwd=cwd, shell=False, check=True, timeout=timeout)


def application_version() -> str:
    desktop = json.loads((ROOT / "desktop" / "package.json").read_text(encoding="utf-8"))["version"]
    project_text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    project_match = re.search(r'^version = "([^"]+)"$', project_text, re.MULTILINE)
    if not project_match:
        raise RuntimeError("Project version was not found")
    project = project_match.group(1)
    package_source = (ROOT / "src" / "malware_harness" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'^__version__ = "([^"]+)"$', package_source, re.MULTILINE)
    if not match:
        raise RuntimeError("Python package version was not found")
    package = match.group(1)
    if len({desktop, project, package}) != 1:
        raise RuntimeError(f"Application versions diverged: desktop={desktop}, Python={project}, package={package}")
    return desktop


def ensure_npm(prefix: str, required: str) -> None:
    directory = ROOT / prefix
    if (directory / required).exists():
        return
    if not (directory / "package-lock.json").is_file():
        raise RuntimeError(f"Missing package lock: {prefix}")
    run(["npm", "ci", "--prefix", prefix, "--no-audit", "--no-fund"], timeout=1800)


def digest(path: Path) -> str:
    value = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            value.update(chunk)
    return value.hexdigest()


def write_release_metadata(target: str, version: str, artifacts: list[Path], provenance: Path | None) -> None:
    if not artifacts:
        raise RuntimeError(f"No {target} installer artifacts were produced")
    DIST.mkdir(parents=True, exist_ok=True)
    records = []
    checksum_lines = []
    for artifact in artifacts:
        value = digest(artifact)
        records.append({"name": artifact.name, "bytes": artifact.stat().st_size, "sha256": value})
        checksum_lines.append(f"{value}  {artifact.name}")
        artifact.with_name(artifact.name + ".sha256").write_text(f"{value}  {artifact.name}\n", encoding="utf-8")
    manifest = {
        "schema_version": 1,
        "target": target,
        "version": version,
        "artifacts": records,
        "runtime_provenance": str(provenance.relative_to(ROOT)) if provenance else None,
        "secrets_included": False,
    }
    manifest_path = DIST / f"installer-manifest-{target}.json"
    manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (DIST / f"SHA256SUMS-{target}-{version}.txt").write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
    for record in records:
        print(f"{target}: {record['name']} ({record['bytes'] / 1024 / 1024:.1f} MiB)")


def build_linux(version: str, skip_smoke: bool) -> None:
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Linux installers must be built on Linux; use the native release matrix for Windows")
    for executable in ("node", "npm", "go"):
        if not shutil.which(executable):
            raise RuntimeError(f"Required build tool is missing: {executable}")
    ensure_npm("sidecar", "node_modules/@opencode/client/dist/promise/index.js")
    ensure_npm("desktop", "node_modules/electron/dist/electron")
    output = ROOT / "desktop" / "dist"
    for pattern in ("*.AppImage", "*.deb"):
        for old in output.glob(pattern):
            if version in old.name:
                old.unlink()
    run(["npm", "run", "build:installers", "--prefix", "desktop"])
    if not skip_smoke:
        run([sys.executable, "tools/smoke_linux_runtime.py", "desktop/resources"], timeout=180)
    artifacts = sorted(
        [path for path in output.iterdir() if path.is_file() and version in path.name and path.suffix in {".AppImage", ".deb"}],
        key=lambda path: path.name,
    )
    write_release_metadata("linux", version, artifacts, ROOT / "desktop" / "resources" / "runtime-provenance.json")


def find_iscc() -> str:
    configured = os.environ.get("ISCC")
    candidates = [
        configured,
        shutil.which("ISCC"),
        r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        r"C:\Program Files\Inno Setup 6\ISCC.exe",
        str(Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Inno Setup 6" / "ISCC.exe"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    raise RuntimeError("Inno Setup 6 is required: choco install innosetup -y, or set ISCC")


def build_windows(version: str) -> None:
    if sys.platform != "win32":
        raise RuntimeError("The complete Windows installer must be built on Windows; use the native release matrix")
    ensure_npm("sidecar", "node_modules/@opencode/client/dist/promise/index.js")
    ensure_npm("plugins/marlen", "node_modules/@opencode/plugin/dist/promise/index.js")
    run([sys.executable, "tools/build_portable.py", "--target", "windows-amd64"], timeout=1800)
    staging = DIST / "marlen-windows-amd64"
    run([sys.executable, "tools/fetch_windows_dependencies.py", str(staging)], timeout=3600)
    artifact = DIST / f"MARLENSetup-{version}.exe"
    artifact.unlink(missing_ok=True)
    run([find_iscc(), "/Qp", f"/DAppVersion={version}", "installer/marlen.iss"], timeout=1800)
    write_release_metadata("windows", version, [artifact], staging / "runtime-provenance.json")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=["linux", "windows"])
    parser.add_argument("--skip-smoke", action="store_true", help="Skip the Linux staged-runtime smoke test")
    args = parser.parse_args()
    started = time.monotonic()
    version = application_version()
    if args.target == "linux":
        build_linux(version, args.skip_smoke)
    else:
        build_windows(version)
    print(f"Installer build completed in {time.monotonic() - started:.1f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

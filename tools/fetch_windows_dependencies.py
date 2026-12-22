"""Bundle verified Windows runtimes for the MARLEN installer.

Downloads happen only at build time. No target-machine bootstrapper is needed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import urllib.request
import zipfile

try:
    from build_portable import make_zip, write_checksums, write_launch_notes
except ImportError:
    import importlib.util
    spec = importlib.util.spec_from_file_location("build_portable", Path(__file__).with_name("build_portable.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    make_zip = module.make_zip
    write_checksums = module.write_checksums
    write_launch_notes = module.write_launch_notes

ROOT = Path(__file__).resolve().parents[1]
RUNTIMES = {
    "python": {
        "version": "3.13.9",
        "url": "https://www.python.org/ftp/python/3.13.9/python-3.13.9-embed-amd64.zip",
        "sha256": "91d828c2da3a029b41699e918674a0cb379c02cf20dab9c501306885f837402a",
        "archive": "python-3.13.9-embed-amd64.zip",
    },
    "node": {
        "version": "22.24.0",
        "url": "https://nodejs.org/dist/v22.24.0/node-v22.24.0-win-x64.zip",
        "sha256": "4263b6f719b291ceec663d4416100e745429f3981e76eb97d362409e635e3366",
        "archive": "node-v22.24.0-win-x64.zip",
    },
    "get-pip": {
        "version": "2026-12-10",
        "url": "https://bootstrap.pypa.io/get-pip.py",
        "sha256": "5e94c07a6edd97b0253953e677990add4f01a9ae5a56ee3ff00fbfa17156985f",
        "archive": "get-pip.py",
    },
}
OPENCODE_VERSION = "1.19.6"
PLUGIN_VERSION = "2.4.4"


def download(url: str, sha256: str, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.is_file() and hashlib.sha256(destination.read_bytes()).hexdigest() == sha256:
        return
    request = urllib.request.Request(url, headers={"User-Agent": "MARLEN-Installer/1.0"})
    with urllib.request.urlopen(request, timeout=120) as response, destination.open("wb") as output:
        shutil.copyfileobj(response, output)
    actual = hashlib.sha256(destination.read_bytes()).hexdigest()
    if actual != sha256:
        destination.unlink(missing_ok=True)
        raise RuntimeError(f"SHA-256 mismatch for {url}: expected {sha256}, got {actual}")


def run(command: list[str], cwd: Path, timeout: int = 900) -> None:
    completed = subprocess.run(command, cwd=cwd, shell=False, check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    if completed.returncode:
        raise RuntimeError(f"Command failed ({completed.returncode}): {' '.join(command)}\n{completed.stdout}\n{completed.stderr}")
    if completed.stdout.strip():
        print(completed.stdout.strip())


def prune_production_runtime(runtime: Path, staging: Path) -> None:
    """Remove installation/development payloads after all runtime installs finish."""
    python_dir = runtime / "python"
    site_packages = python_dir / "Lib" / "site-packages"
    for name in ("pip", "setuptools", "wheel"):
        shutil.rmtree(site_packages / name, ignore_errors=True)
        for metadata in site_packages.glob(f"{name}-*.dist-info"):
            shutil.rmtree(metadata, ignore_errors=True)
    (python_dir / "get-pip.py").unlink(missing_ok=True)
    for root in (python_dir, runtime / "node", runtime / "opencode", staging / "plugins" / "marlen" / "node_modules"):
        if not root.exists():
            continue
        for path in sorted(root.rglob("*"), key=lambda item: len(item.parts), reverse=True):
            if path.is_file() and (path.suffix in {".pyc", ".map", ".tsbuildinfo"} or path.name.endswith((".d.ts", ".d.mts", ".d.cts"))):
                path.unlink()
            elif path.is_dir() and path.name == "__pycache__":
                shutil.rmtree(path, ignore_errors=True)
    effect = runtime / "opencode" / "node_modules" / "effect"
    for name in ("src", "ai-docs"):
        shutil.rmtree(effect / name, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("staging", type=Path, help="Fresh marlen-windows-amd64 staging directory")
    args = parser.parse_args()
    staging = args.staging.resolve()
    if not (staging / "harness.py").is_file() or not (staging / "marlen.exe").is_file():
        raise SystemExit("Build the fresh portable bundle before fetching runtimes")
    cache = ROOT / "dist" / "_dependency-cache"
    for metadata in RUNTIMES.values():
        download(metadata["url"], metadata["sha256"], cache / metadata["archive"])

    runtime = staging / "runtime"
    if runtime.exists():
        shutil.rmtree(runtime)
    python_dir = runtime / "python"
    node_dir = runtime / "node"
    python_dir.mkdir(parents=True)
    node_dir.mkdir(parents=True)
    with zipfile.ZipFile(cache / RUNTIMES["python"]["archive"]) as archive:
        archive.extractall(python_dir)
    with zipfile.ZipFile(cache / RUNTIMES["node"]["archive"]) as archive:
        archive.extractall(node_dir)
    nested = list(node_dir.iterdir())
    if len(nested) == 1 and nested[0].is_dir():
        for child in nested[0].iterdir():
            shutil.move(str(child), str(node_dir / child.name))
        nested[0].rmdir()
    pth = python_dir / "python313._pth"
    pth.write_text(pth.read_text(encoding="utf-8").replace("#import site", "import site"), encoding="utf-8")
    shutil.copy2(cache / "get-pip.py", python_dir / "get-pip.py")

    run([str(python_dir / "python.exe"), str(python_dir / "get-pip.py"), "--no-warn-script-location"], staging)
    run([str(python_dir / "python.exe"), "-m", "pip", "install", "--no-warn-script-location", "setuptools>=68", "wheel"], staging)
    constraints = ROOT / "packaging" / "runtime-constraints.txt"
    run([
        str(python_dir / "python.exe"), "-m", "pip", "install", "--no-warn-script-location",
        "--no-compile", "--only-binary=:all:", "--constraint", str(constraints), ".[pe,remnux,report,docx]",
    ], staging)
    run([str(node_dir / "npm.cmd"), "install", "--prefix", str(runtime / "opencode"), f"opencode-ai@{OPENCODE_VERSION}", "--omit=dev", "--no-audit", "--no-fund"], staging)

    required = [
        python_dir / "python.exe",
        node_dir / "node.exe",
        runtime / "opencode" / "node_modules" / ".bin" / "opencode.cmd",
        staging / "plugins" / "marlen" / "node_modules" / "@opencode" / "plugin" / "package.json",
    ]
    for path in required:
        if not path.is_file():
            raise RuntimeError(f"Bundled runtime is incomplete: {path}")
    prune_production_runtime(runtime, staging)
    provenance = {
        "schema_version": 1,
        "python": RUNTIMES["python"],
        "node": RUNTIMES["node"],
        "get_pip": RUNTIMES["get-pip"],
        "opencode_ai": OPENCODE_VERSION,
        "opencode_plugin": PLUGIN_VERSION,
        "python_extras": ["pe", "remnux", "report", "docx"],
        "python_constraints_sha256": hashlib.sha256((ROOT / "packaging" / "runtime-constraints.txt").read_bytes()).hexdigest(),
        "build_time_downloads_only": True,
        "secrets_included": False,
    }
    (staging / "runtime-provenance.json").write_text(json.dumps(provenance, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    # The portable archive must describe the same runtime-enriched tree as the installer.
    write_launch_notes(staging, "windows-amd64", node_modules_included=True)
    write_checksums(staging)
    make_zip(staging, ROOT / "dist" / "marlen-windows-amd64.zip")
    print(f"Bundled runtimes ready: {staging}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

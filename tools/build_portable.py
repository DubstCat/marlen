"""Build a portable MARLEN application bundle without cases, samples or local secrets."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGETS = {"windows-amd64": ("windows", "amd64", "marlen.exe"), "linux-amd64": ("linux", "amd64", "marlen")}
RUNTIME_MANIFEST = ROOT / "packaging" / "runtime-manifest.json"


def load_runtime_manifest() -> dict:
    data = json.loads(RUNTIME_MANIFEST.read_text(encoding="utf-8"))
    if data.get("schema_version") != 1:
        raise RuntimeError("Unsupported runtime manifest schema")
    return data


def copy_application(staging: Path) -> None:
    manifest = load_runtime_manifest()
    for relative in [*manifest["files"], *manifest.get("portable_files", [])]:
        source = ROOT / relative
        if not source.is_file():
            raise FileNotFoundError(f"Required application resource is missing: {source}")
        destination_relative = "config/harness.example.json" if relative == "config/harness.json" else relative
        destination = staging / destination_relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
    for relative in manifest["trees"]:
        shutil.copytree(ROOT / relative, staging / relative, ignore=ignore_files, dirs_exist_ok=True)


def ignore_files(directory: str, names: list[str]) -> set[str]:
    ignored = {
        name for name in names
        if name == "__pycache__" or name == ".git" or name == "vendor"
        or name.endswith((".pyc", ".pyo", ".egg-info", ".map", ".tsbuildinfo", ".d.ts", ".d.mts", ".d.cts"))
    }
    # Production Node runtime does not need Effect TypeScript sources or AI docs.
    if Path(directory).name == "effect":
        ignored.update(name for name in names if name in {"src", "ai-docs", "AGENTS.md", "CLAUDE.md"})
    return ignored


def write_launch_notes(staging: Path, target: str, node_modules_included: bool) -> None:
    executable = TARGETS[target][2]
    node_note = "Platform-matching Node dependencies are included." if node_modules_included else "Run `npm ci --prefix sidecar` on the target OS before first launch."
    runtime_ready = (staging / "runtime" / "python" / "python.exe").is_file() and (staging / "runtime" / "node" / "node.exe").is_file()
    if runtime_ready:
        runtime_note = "Python, Python packages, Node.js, sidecar modules and OpenCode CLI are bundled. Launch with `powershell -ExecutionPolicy Bypass -File Launch-Marlen.ps1`."
    else:
        runtime_note = f"Prerequisites on the target computer: Python 3.10+, Node.js 22+, OpenCode 2.x CLI/service and the model provider configuration. Python reporting dependencies: `python -m pip install -e \".[report,docx]\"` (add `remnux` and `pe` when needed). {node_note}"
    text = f"""# MARLEN portable ({target})

{runtime_note}

Run from any current directory:
- Windows without bundled runtime: `{executable} --workspace "C:\\path\\workspace"`
- Linux: `chmod +x {executable} && ./{executable} --workspace /path/to/workspace`

`--app-root` is normally unnecessary: the executable directory is detected automatically. `--root` is a compatibility alias for `--workspace`.
The UI sidebar also switches workspaces. Active jobs must finish first. Existing workspaces and templates are never overwritten.
No cases, samples, logs, quarantine, access tokens or `remnux.local.json` are included in this archive.

AI-authored Python is available only through the `marlen_python` OpenCode tool. It requires a per-script approval and executes solely in prepared REMnux with network lockdown. Configure a workspace-specific `config/harness.json` and REMnux secrets separately; `harness.example.json` is only an example.
"""
    (staging / "PORTABLE.md").write_text(text, encoding="utf-8")


def write_checksums(staging: Path) -> None:
    lines = []
    for path in sorted(staging.rglob("*")):
        if path.is_file() and path.name != "SHA256SUMS.txt":
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            lines.append(f"{digest}  {path.relative_to(staging).as_posix()}")
    (staging / "SHA256SUMS.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def make_zip(staging: Path, archive: Path) -> None:
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as output:
        for path in sorted(staging.rglob("*")):
            if not path.is_file():
                continue
            relative = path.relative_to(staging)
            info = zipfile.ZipInfo(relative.as_posix())
            info.date_time = (2026, 1, 1, 0, 0, 0)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (0o755 if path.name == "marlen" else 0o600) << 16
            output.writestr(info, path.read_bytes())


def build(target: str, output: Path, no_node_modules: bool) -> Path:
    goos, goarch, executable = TARGETS[target]
    host = "windows" if sys.platform == "win32" else "linux" if sys.platform.startswith("linux") else sys.platform
    staging = output / f"marlen-{target}"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    copy_application(staging)
    env = {**os.environ, "GOOS": goos, "GOARCH": goarch, "CGO_ENABLED": "0"}
    subprocess.run(["go", "build", "-trimpath", "-ldflags", "-s -w", "-o", str(staging / executable), "./cmd/marlen"], cwd=ROOT, env=env, check=True, timeout=900)
    include_node = not no_node_modules and goos == host
    if include_node:
        modules = ROOT / "sidecar" / "node_modules"
        if not modules.is_dir():
            raise FileNotFoundError("sidecar/node_modules is missing; run npm ci --prefix sidecar")
        shutil.copytree(modules, staging / "sidecar" / "node_modules", ignore=ignore_files)
    plugin_modules = ROOT / "plugins" / "marlen" / "node_modules"
    if include_node and plugin_modules.is_dir():
        shutil.copytree(plugin_modules, staging / "plugins" / "marlen" / "node_modules", ignore=ignore_files)
    write_launch_notes(staging, target, include_node)
    write_checksums(staging)
    archive = output / f"marlen-{target}.zip"
    make_zip(staging, archive)
    return archive


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", action="append", choices=[*TARGETS, "all"], required=True)
    parser.add_argument("--output", type=Path, default=ROOT / "dist")
    parser.add_argument("--no-node-modules", action="store_true")
    args = parser.parse_args()
    requested = list(TARGETS) if "all" in args.target else args.target
    args.output.mkdir(parents=True, exist_ok=True)
    # Keep generated staging/node_modules outside the application's Go module traversal.
    (args.output / "go.mod").write_text("module marlen-portable-artifacts\n", encoding="utf-8")
    for target in dict.fromkeys(requested):
        archive = build(target, args.output, args.no_node_modules)
        print(f"{archive}: {archive.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

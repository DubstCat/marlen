"""Smoke-test a staged Linux desktop runtime without samples or REMnux access."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import select
import shutil
import subprocess
import tempfile
import time
import urllib.request


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(command, check=True, shell=False, text=True, timeout=120, **kwargs)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("runtime", type=Path, help="desktop/resources or packaged resources/runtime")
    args = parser.parse_args()
    runtime = args.runtime.resolve()
    backend = runtime / "bin" / "marlen"
    python = runtime / "python" / "bin" / "python"
    for required in (backend, python, runtime / "sidecar" / "index.mjs", runtime / "config" / "unpack-strategies.json"):
        if not required.is_file():
            raise SystemExit(f"Incomplete desktop runtime: {required}")
    for forbidden in ("cases", "logs", "quarantine"):
        if (runtime / forbidden).exists():
            raise SystemExit(f"Workspace data leaked into runtime: {forbidden}")
    if list(runtime.rglob("*.local.json")) or (runtime / "config" / "remnux_known_hosts").exists():
        raise SystemExit("Local secrets leaked into desktop runtime")
    if (runtime / "python" / "bin" / "ruff").exists() or (runtime / "sidecar" / "node_modules" / "effect" / "src").exists():
        raise SystemExit("Development content leaked into production runtime")

    environment = {
        **os.environ,
        "PYTHONHOME": str(runtime / "python"),
        "PYTHONDONTWRITEBYTECODE": "1",
        "LD_LIBRARY_PATH": str(runtime / "python" / "lib") + os.pathsep + os.environ.get("LD_LIBRARY_PATH", ""),
    }
    run([str(python), "-c", "import docx, paramiko, pymupdf, reportlab; print('Python runtime imports OK')"], env=environment, stdout=subprocess.PIPE)
    node = shutil.which("node")
    if not node:
        raise SystemExit("Node.js is required for the sidecar syntax smoke")
    run([node, "--check", str(runtime / "sidecar" / "index.mjs")], stdout=subprocess.PIPE)
    run(
        [node, "--input-type=module", "-e", "await import('@opencode/client'); await import('@opencode/client/service'); console.log('Sidecar imports OK')"],
        cwd=runtime / "sidecar",
        stdout=subprocess.PIPE,
    )

    with tempfile.TemporaryDirectory(prefix="marlen-linux-installer-smoke-") as temporary:
        work = Path(temporary)
        environment.update({
            "MARLEN_APP_ROOT": str(runtime),
            "MARLEN_WORKSPACE": str(work / "workspace"),
            "MARLEN_CONFIG_HOME": str(work / "config"),
            "MARLEN_PYTHON": str(python),
        })
        process = subprocess.Popen(
            [str(backend), "--host", "127.0.0.1", "--port", "0", "--no-browser"],
            cwd=runtime,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
        )
        try:
            match = None
            output = ""
            deadline = time.monotonic() + 45
            while time.monotonic() < deadline and match is None:
                if process.poll() is not None:
                    raise RuntimeError(f"Backend exited during startup with code {process.returncode}")
                ready, _, _ = select.select([process.stdout], [], [], max(0.0, deadline - time.monotonic()))
                if not ready:
                    break
                chunk = os.read(process.stdout.fileno(), 4096)
                if not chunk:
                    continue
                output = (output + chunk.decode("utf-8", errors="replace"))[-8192:]
                match = re.search(r"http://127\.0\.0\.1:(\d+)/\?token=([a-f0-9]+)", output)
            if match is None:
                raise RuntimeError("Backend did not print an authenticated loopback URL")
            base = f"http://127.0.0.1:{match.group(1)}"
            request = urllib.request.Request(base + "/api/overview", headers={"X-Malre-Token": match.group(2)})
            with urllib.request.urlopen(request, timeout=20) as response:
                overview = json.load(response)
            if not overview.get("workspace"):
                raise RuntimeError("Authenticated overview smoke failed")
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
    size = sum(path.stat().st_size for path in runtime.rglob("*") if path.is_file())
    print(f"Linux runtime smoke passed: Python, sidecar, authenticated loopback HTTP, no secrets; {size / 1024 / 1024:.1f} MiB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

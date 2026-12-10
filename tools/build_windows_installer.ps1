param(
    [switch]$SkipTests
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

if (-not $SkipTests) {
    python -m unittest discover -s tests -v
    go test ./...
    go vet ./...
    node --check internal/marlen/static/app.js
    node --test sidecar/permissions.test.mjs
}

if (-not (Test-Path "sidecar/node_modules") -and -not $SkipTests) {
    npm ci --prefix sidecar
}

python tools/build_portable.py --target windows-amd64
python tools/fetch_windows_dependencies.py "dist/marlen-windows-amd64"

$candidates = @(
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe",
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
)
$iscc = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) {
    throw "Inno Setup 6 is required. Install with: choco install innosetup -y"
}
& $iscc "/Qp" "installer/marlen.iss"
if ($LASTEXITCODE -ne 0) { throw "Inno Setup failed with exit code $LASTEXITCODE" }
Get-FileHash -Algorithm SHA256 "dist/MARLENSetup.exe"

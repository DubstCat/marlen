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
    npm test --prefix sidecar
}

# Keep the historical PowerShell entry point as a thin compatibility wrapper.
# The Python builder is the single implementation used locally and by release CI.
python tools/build_installer.py --target windows
if ($LASTEXITCODE -ne 0) { throw "Windows installer build failed with exit code $LASTEXITCODE" }
$version = (Get-Content "desktop/package.json" | ConvertFrom-Json).version
Get-FileHash -Algorithm SHA256 "dist/MARLENSetup-$version.exe"

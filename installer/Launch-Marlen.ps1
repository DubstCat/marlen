$ErrorActionPreference = "Stop"
$appRoot = $PSScriptRoot
$runtime = Join-Path $appRoot "runtime"
$configHome = Join-Path $env:LOCALAPPDATA "MARLEN\config"
$defaultWorkspace = Join-Path $env:USERPROFILE "Documents\MARLEN"

New-Item -ItemType Directory -Force $configHome, $defaultWorkspace | Out-Null
$env:MARLEN_CONFIG_HOME = $configHome
$env:MARLEN_APP_ROOT = $appRoot
$env:MARLEN_PYTHON = Join-Path $runtime "python\python.exe"
$env:MARLEN_NODE = Join-Path $runtime "node\node.exe"
$env:PYTHONDONTWRITEBYTECODE = "1"
$env:PYTHONUTF8 = "1"
if (-not $env:MARLEN_WORKSPACE) { $env:MARLEN_WORKSPACE = $defaultWorkspace }
$env:PATH = (Join-Path $runtime "opencode\node_modules\.bin") + ";" + (Join-Path $runtime "node") + ";" + $env:PATH

& (Join-Path $appRoot "marlen.exe") --app-root $appRoot @args
exit $LASTEXITCODE

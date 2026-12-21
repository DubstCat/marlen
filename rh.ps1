param(
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$Arguments
)

$ErrorActionPreference = "Stop"
$Python = Get-Command python -ErrorAction SilentlyContinue
if (-not $Python) {
    Write-Error "Python 3.10+ was not found in PATH."
    exit 1
}

& $Python.Source (Join-Path $PSScriptRoot "harness.py") @Arguments
exit $LASTEXITCODE

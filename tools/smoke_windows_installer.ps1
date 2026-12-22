param(
    [string]$Staging = "dist/marlen-windows-amd64",
    [switch]$UseLauncher,
    [switch]$ValidateStartMenuShortcut
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if ([System.IO.Path]::IsPathRooted($Staging)) {
    $stagingPath = (Resolve-Path $Staging).Path
} else {
    $stagingPath = (Resolve-Path (Join-Path $root $Staging)).Path
}
$work = Join-Path $env:TEMP ("marlen-install-smoke-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force $work | Out-Null
$stdout = Join-Path $work "server.out"
$stderr = Join-Path $work "server.err"
$server = $null
$success = $false
try {
    $env:MARLEN_CONFIG_HOME = Join-Path $work "config"
    $env:MARLEN_WORKSPACE = Join-Path $work "workspace"
    $env:MARLEN_APP_ROOT = $stagingPath
    $env:MARLEN_PYTHON = Join-Path $stagingPath "runtime\python\python.exe"
    $env:MARLEN_NODE = Join-Path $stagingPath "runtime\node\node.exe"
    $env:PYTHONDONTWRITEBYTECODE = "1"
    $env:PYTHONUTF8 = "1"
    $env:PATH = (Join-Path $stagingPath "runtime\opencode\node_modules\.bin") + ";" + (Join-Path $stagingPath "runtime\node") + ";" + $env:PATH

    $launcherPath = Join-Path $stagingPath "Launch-Marlen.ps1"
    $powerShellPath = (Get-Command "powershell.exe" -ErrorAction Stop).Source
    $commonArguments = @("--workspace", ('"{0}"' -f $env:MARLEN_WORKSPACE), "--port", "0", "--no-browser")

    & (Join-Path $stagingPath "runtime\python\python.exe") -c "import paramiko, reportlab, pymupdf, docx; print('python runtime OK')"
    if ($LASTEXITCODE -ne 0) { throw "Bundled Python import smoke failed" }
    & (Join-Path $stagingPath "runtime\node\node.exe") --version
    if ($LASTEXITCODE -ne 0) { throw "Bundled Node smoke failed" }
    & (Join-Path $stagingPath "runtime\opencode\node_modules\.bin\opencode.cmd") --version
    if ($LASTEXITCODE -ne 0) { throw "Bundled OpenCode smoke failed" }

    if ($ValidateStartMenuShortcut) {
        $programsPath = [Environment]::GetFolderPath("Programs")
        $shortcutPath = Join-Path $programsPath "MARLEN\MARLEN.lnk"
        if (-not (Test-Path $shortcutPath -PathType Leaf)) { throw "Start Menu shortcut not found: $shortcutPath" }
        $shell = New-Object -ComObject WScript.Shell
        $shortcut = $shell.CreateShortcut($shortcutPath)
        if (-not [string]::Equals($shortcut.TargetPath, $powerShellPath, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Unexpected Start Menu shortcut target: $($shortcut.TargetPath)"
        }
        $expectedArguments = '-NoLogo -NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $launcherPath
        if (-not [string]::Equals($shortcut.Arguments, $expectedArguments, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Unexpected Start Menu shortcut arguments: $($shortcut.Arguments)"
        }
    }

    if ($UseLauncher) {
        if (-not (Test-Path $launcherPath -PathType Leaf)) { throw "Installed launcher not found: $launcherPath" }
        $executable = $powerShellPath
        $launchArguments = @("-NoLogo", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", ('"{0}"' -f $launcherPath)) + $commonArguments
    } else {
        $executable = Join-Path $stagingPath "marlen.exe"
        $launchArguments = @("--app-root", ('"{0}"' -f $stagingPath)) + $commonArguments
    }

    $previousLocalAppData = $env:LOCALAPPDATA
    $previousUserProfile = $env:USERPROFILE
    try {
        if ($UseLauncher) {
            $env:LOCALAPPDATA = Join-Path $work "localappdata"
            $env:USERPROFILE = Join-Path $work "profile"
        }
        $server = Start-Process -FilePath $executable -ArgumentList $launchArguments -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    } finally {
        $env:LOCALAPPDATA = $previousLocalAppData
        $env:USERPROFILE = $previousUserProfile
    }
    $url = $null
    for ($attempt = 0; $attempt -lt 60 -and -not $url; $attempt++) {
        Start-Sleep -Milliseconds 500
        if (Test-Path $stdout) {
            $content = Get-Content $stdout -Raw
            if ($content -match 'http://127\.0\.0\.1:(\d+)/\?token=([a-f0-9]+)') { $url = $Matches[0] }
        }
        if ($server.HasExited) { throw "MARLEN exited during startup: $(Get-Content $stderr -Raw -ErrorAction SilentlyContinue)" }
    }
    if (-not $url) { throw "No authenticated MARLEN URL was printed" }
    $uri = [uri]$url
    $base = $url.Split('?')[0].TrimEnd("/")
    $headers = @{"X-Malre-Token" = $uri.Query.TrimStart("?").Split("=")[1]}
    $overview = Invoke-RestMethod -Uri ($base + "/api/overview") -Headers $headers -TimeoutSec 20
    Write-Output ($overview | ConvertTo-Json -Depth 4)
    if (-not $overview.workspace) { throw "Overview smoke failed" }
    $preferences = Invoke-RestMethod -Uri ($base + "/api/ui-preferences") -Headers $headers -TimeoutSec 20
    $body = @{theme = "dark"; setup_complete = $true; workspace = $env:MARLEN_WORKSPACE; remnux_password = ""} | ConvertTo-Json
    $saved = Invoke-RestMethod -Method Post -Uri ($base + "/api/ui-preferences") -Headers $headers -Body $body -ContentType "application/json" -TimeoutSec 20
    if (-not $saved.setup_complete -or $saved.theme -ne "dark") { throw "Theme setup smoke failed" }
    foreach ($name in @("remnux.local.json", "attribution.local.json", "virustotal.local.json")) {
        if (Test-Path (Join-Path $stagingPath "config/$name")) { throw "Secret file leaked into install tree: $name" }
    }
    $launchKind = if ($UseLauncher) { "PowerShell launcher" } else { "marlen.exe" }
    Write-Output "Installer smoke passed ($launchKind): Python, Node, OpenCode, HTTP, theme and secret exclusion"
    $success = $true
}
finally {
    if ($server -and -not $server.HasExited) {
        if ($UseLauncher) {
            & taskkill.exe /PID $server.Id /T /F 2>$null | Out-Null
        } else {
            Stop-Process -Id $server.Id -Force -ErrorAction SilentlyContinue
        }
    }
    if ($success -and (Test-Path $work)) { Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue }
    if (-not $success) { Write-Output "Smoke logs retained at $work" }
}

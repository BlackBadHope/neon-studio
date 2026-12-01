<#
.SYNOPSIS
    Neon Studio v0.2.0 — 1-Click Windows Installer ("Install & Enjoy")
    Usage: irm https://raw.githubusercontent.com/BlackBadHope/neon-studio/main/install.ps1 | iex
#>
param(
    [switch]$DryRun,
    [switch]$NoLaunch,
    [string]$Source = "",
    [string]$Ref = ""
)

$ErrorActionPreference = "Stop"

function Write-Step([string]$Message) {
    Write-Host "[Neon Studio] $Message" -ForegroundColor Cyan
}

function Find-Python310Plus {
    $candidates = @(
        @{ Exe = "python"; Prefix = @() },
        @{ Exe = "py"; Prefix = @("-3") },
        @{ Exe = "python3"; Prefix = @() }
    )
    foreach ($cand in $candidates) {
        $cmd = Get-Command $cand.Exe -ErrorAction SilentlyContinue
        if (-not $cmd) { continue }
        try {
            $prefixArgs = @($cand.Prefix)
            $prevEap = $ErrorActionPreference
            $ErrorActionPreference = "Continue"
            $verOut = & $cmd.Source @prefixArgs -c "import sys; print('OK' if sys.version_info >= (3, 10) else 'OLD')" 2>$null
            $rc = $LASTEXITCODE
            $ErrorActionPreference = $prevEap
            if ($rc -eq 0 -and ($verOut -join "").Trim() -eq "OK") {
                return @{ Path = $cmd.Source; Prefix = $cand.Prefix }
            }
        } catch {}
    }
    return $null
}

function Find-SystemChromium {
    $paths = @(
        (Join-Path $env:ProgramFiles "Google\Chrome\Application\chrome.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Google\Chrome\Application\chrome.exe"),
        (Join-Path $env:LOCALAPPDATA "Google\Chrome\Application\chrome.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Microsoft\Edge\Application\msedge.exe"),
        (Join-Path $env:ProgramFiles "Microsoft\Edge\Application\msedge.exe")
    )
    foreach ($p in $paths) {
        if ($p -and (Test-Path -LiteralPath $p)) {
            return $p
        }
    }
    return $null
}

function Test-LoopbackPort([int]$Port) {
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $iar = $client.BeginConnect("127.0.0.1", $Port, $null, $null)
        $ok = $iar.AsyncWaitHandle.WaitOne(300, $false)
        if ($ok -and $client.Connected) {
            $client.EndConnect($iar) | Out-Null
            $client.Close()
            return $true
        }
        $client.Close()
    } catch {}
    return $false
}

$isDry = $DryRun -or ($env:NEON_STUDIO_INSTALL_DRY_RUN -eq "1")
$skipLaunch = $NoLaunch -or ($env:NEON_STUDIO_NO_LAUNCH -eq "1")
$neonHome = if ($env:NEON_STUDIO_HOME) { $env:NEON_STUDIO_HOME } else { Join-Path $env:USERPROFILE ".neon-studio" }
$defaultWorkspace = Join-Path $env:USERPROFILE "NeonStudioWorkspace"
$venvDir = Join-Path $neonHome "venv"
$binDir = Join-Path $neonHome "bin"
$effRef = if ($Ref) {
    $Ref.Trim()
} elseif ($env:NEON_STUDIO_REF) {
    $env:NEON_STUDIO_REF.Trim()
} else {
    "main"
}
if ($effRef -notmatch '^[A-Za-z0-9._/\-]+$') {
    Write-Host "ERROR: Invalid -Ref value '$effRef'." -ForegroundColor Red
    return
}

$pkgSource = if ($Source) {
    $Source
} elseif ($env:NEON_STUDIO_SOURCE) {
    $env:NEON_STUDIO_SOURCE
} elseif (Get-Command git -ErrorAction SilentlyContinue) {
    "git+https://github.com/BlackBadHope/neon-studio.git@$effRef"
} else {
    "https://github.com/BlackBadHope/neon-studio/archive/$effRef.zip"
}

Write-Step "Checking Python >= 3.10..."
$py = Find-Python310Plus
if (-not $py) {
    Write-Host "ERROR: Python 3.10 or newer is required." -ForegroundColor Red
    Write-Host "Install Python in one command, then re-run this installer:" -ForegroundColor Yellow
    Write-Host "  winget install -e --id Python.Python.3.12" -ForegroundColor White
    return
}
Write-Step "Found Python: $($py.Path)"

$sysBrowser = Find-SystemChromium
if ($isDry) {
    Write-Step "Dry-run passed: home=$neonHome, ref=$effRef, source=$pkgSource, workspace=$defaultWorkspace, systemBrowser=$($sysBrowser -ne $null)"
    return
}

New-Item -ItemType Directory -Path $neonHome -Force | Out-Null
New-Item -ItemType Directory -Path $binDir -Force | Out-Null
New-Item -ItemType Directory -Path $defaultWorkspace -Force | Out-Null

$venvPy = Join-Path $venvDir "Scripts\python.exe"
$venvPyw = Join-Path $venvDir "Scripts\pythonw.exe"
$venvCli = Join-Path $venvDir "Scripts\neon-studio.exe"

if (-not (Test-Path -LiteralPath $venvPy)) {
    Write-Step "Creating isolated virtual environment at $venvDir..."
    $venvArgs = @($py.Prefix) + @("-m", "venv", $venvDir)
    & $py.Path @venvArgs
}

Write-Step "Installing Neon Studio ($pkgSource)..."
& $venvPy -m pip install --upgrade pip --quiet
& $venvPy -m pip install --upgrade $pkgSource

if ($sysBrowser) {
    Write-Step "Detected system Chromium browser ($sysBrowser) — zero extra browser download needed!"
} else {
    Write-Step "No system Chrome/Edge detected — installing Playwright Chromium..."
    & $venvPy -m playwright install chromium
}

# Create CLI wrapper in ~/.neon-studio/bin and ensure it is on User PATH
$cmdWrapper = Join-Path $binDir "neon-studio.cmd"
@"
@echo off
"$venvCli" %*
"@ | Set-Content -LiteralPath $cmdWrapper -Encoding ASCII

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if (-not $userPath) { $userPath = "" }
if (($userPath -split ";") -notcontains $binDir) {
    $newPath = if ($userPath) { "$userPath;$binDir" } else { $binDir }
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    $env:Path = "$env:Path;$binDir"
    Write-Step "Added $binDir to your User PATH ('neon-studio' command is now available everywhere)."
}

# Create silent background launcher script for Desktop shortcut (strictly scoped to %USERPROFILE%\NeonStudioWorkspace)
$launcherPs1 = Join-Path $neonHome "launch-neon-studio.ps1"
@"
`$ErrorActionPreference = 'SilentlyContinue'
`$port = 18955
`$url = "http://127.0.0.1:`$port/"
`$open = `$false
try {
    `$c = New-Object System.Net.Sockets.TcpClient
    `$ar = `$c.BeginConnect('127.0.0.1', `$port, `$null, `$null)
    if (`$ar.AsyncWaitHandle.WaitOne(300, `$false) -and `$c.Connected) { `$open = `$true }
    `$c.Close()
} catch {}
if (`$open) {
    Start-Process `$url | Out-Null
    return
}
`$pyw = "$venvPyw"
if (-not (Test-Path -LiteralPath `$pyw)) { `$pyw = "$venvPy" }
`$workDir = Join-Path ([Environment]::GetFolderPath('UserProfile')) 'NeonStudioWorkspace'
if (-not (Test-Path -LiteralPath `$workDir)) {
    New-Item -ItemType Directory -Path `$workDir -Force | Out-Null
}
`$safeWorkDir = if (`$workDir.EndsWith('\')) { "`$workDir\" } else { `$workDir }
Start-Process -FilePath `$pyw -ArgumentList "-m neon_studio --root `"`$safeWorkDir`" --port `$port" -WorkingDirectory `$workDir -WindowStyle Hidden | Out-Null
"@ | Set-Content -LiteralPath $launcherPs1 -Encoding UTF8

# Create Desktop shortcut "Neon Studio.lnk" (prefer pwsh.exe over legacy powershell.exe)
try {
    $desktopDir = [Environment]::GetFolderPath("Desktop")
    if ($desktopDir -and (Test-Path -LiteralPath $desktopDir)) {
        $lnkPath = Join-Path $desktopDir "Neon Studio.lnk"
        $wsh = New-Object -ComObject WScript.Shell
        $sc = $wsh.CreateShortcut($lnkPath)
        $psExe = (Get-Command pwsh.exe -ErrorAction SilentlyContinue).Source
        if (-not $psExe) { $psExe = (Get-Command powershell.exe -ErrorAction SilentlyContinue).Source }
        if (-not $psExe) { $psExe = "powershell.exe" }
        $sc.TargetPath = $psExe
        $sc.Arguments = "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$launcherPs1`""
        $sc.WorkingDirectory = $defaultWorkspace
        $sc.WindowStyle = 7
        $sc.Description = "Neon Studio — Local Fail-Closed AI Coding Studio"
        if ($sysBrowser) { $sc.IconLocation = "$sysBrowser,0" }
        $sc.Save()
        Write-Step "Created Desktop shortcut: $lnkPath (root=$defaultWorkspace)"
    }
} catch {
    Write-Step "Note: Skipped Desktop shortcut creation ($($_.Exception.Message))"
}

if (-not $skipLaunch) {
    $launchExe = if (Test-Path -LiteralPath $venvPyw) { $venvPyw } else { $venvPy }
    $curDir = (Get-Location).Path
    $homeNorm = ([Environment]::GetFolderPath('UserProfile')).TrimEnd('\')
    $sysNorm = (Join-Path $env:SystemRoot "System32").TrimEnd('\')
    $workRoot = if ($curDir.TrimEnd('\') -ieq $homeNorm -or $curDir.TrimEnd('\') -ieq $sysNorm) {
        $defaultWorkspace
    } else {
        $curDir
    }
    $safeWorkRoot = if ($workRoot.EndsWith('\')) { "$workRoot\" } else { $workRoot }
    if (Test-LoopbackPort 18955) {
        Write-Step "Starting Neon Studio for $workRoot (port 18955 busy — auto-selecting free port)..."
        Start-Process -FilePath $launchExe -ArgumentList "-m neon_studio --root `"$safeWorkRoot`"" -WorkingDirectory $workRoot -WindowStyle Hidden | Out-Null
    } else {
        Write-Step "Starting Neon Studio on http://127.0.0.1:18955 for $workRoot..."
        Start-Process -FilePath $launchExe -ArgumentList "-m neon_studio --root `"$safeWorkRoot`" --port 18955" -WorkingDirectory $workRoot -WindowStyle Hidden | Out-Null
    }
    Write-Host ""
    Write-Host "Neon Studio v0.2.0 is ready! Your browser will open automatically." -ForegroundColor Green
    Write-Host "  - Anytime in any project folder, run: neon-studio" -ForegroundColor Gray
    Write-Host "  - Or double-click 'Neon Studio' on your Desktop (workspace: $defaultWorkspace)!" -ForegroundColor Gray
} else {
    Write-Step "Installation complete! Run 'neon-studio' in any repository to start."
}

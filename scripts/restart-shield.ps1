param(
  [switch]$OpenDashboard,
  [switch]$UpdateService,
  [switch]$InstallShortcut,
  [switch]$RemoveShortcut,
  [string]$Repo = '',
  [string]$TaskName = 'CloakShield',
  [int]$TimeoutSeconds = 45
)

# Restarts the CredLoop Shield on the latest code and reports the truth about it.
#
# Stop order matters: the tray helper goes FIRST. When its controller disappears, the
# helper pops a red "your clipboard is NOT being protected" balloon - correct for a crash,
# a lie during a planned restart (the Shield is back in seconds). A closed helper cannot
# show it, so a restart never cries wolf. Real failures still speak up: the tray turns
# red, the balloon fires on a real controller loss, and this script reports a failed
# restart loudly instead of closing quietly.
#
# Every run also reports deploy drift: the repo commit vs the commit the SYSTEM service
# copy was stamped with (C:\ProgramData\CloakRuntime\deploy-stamp.json). -UpdateService is
# the one-click way to ship a staged build: ONE UAC prompt (announced BEFORE the prompt)
# installs the repo build into the SYSTEM copy, restarts CloakService, health-checks it
# and verifies the served bytes. A plain -OpenDashboard click NEVER elevates.
#
# Audit 2026-11-22: the elevated step never executes repo code. It runs the admin-locked
# STAGED payload (CloakRuntime\updater\install-app-code.ps1) and only after its SHA-256
# matches the admin-owned pin record (CloakRuntime\update-payload-pin.json). No staged
# payload or a hash mismatch refuses loudly in update-retry.log and never executes. Re-stage
# with scripts\install-app-code.ps1 from an ADMIN prompt (it copies itself into updater\).
#
# Audit 2026-11-28 (A2): the SAME rule now covers this script. Every script the elevated
# step runs is staged into CloakRuntime\updater (SYSTEM+Administrators, inheritance removed,
# no Users entry), so from the owner's prompt this file is only a LAUNCHER: it elevates and
# runs the fixed path updater\restart-shield.ps1. A rewritten launcher can then only choose
# a path - the code that runs there is locked and measured. The locked copy re-checks its own
# SHA-256 against the pin before it starts, then the payload's.
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File restart-shield.ps1
#   powershell -NoProfile -ExecutionPolicy Bypass -File restart-shield.ps1 -OpenDashboard
#   powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File restart-shield.ps1 -UpdateService
#   powershell -NoProfile -ExecutionPolicy Bypass -File restart-shield.ps1 -InstallShortcut
#
# -UpdateService pops exactly ONE thing - the UAC dialog. Launch it hidden
# (the -WindowStyle Hidden form above) so no console window ever shows on either side; read
# the verdict in CloakRuntime\update-retry.log.

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'cloak-paths.ps1')
$runtimeDir = Get-CloakRuntimeDir
# The repo this deploy ships from: the launcher passes it, because the locked copy lives in
# the updater dir and can no longer read its own location as "the repo".
$repoRoot = if ($Repo) { $Repo } else { Split-Path -Parent $PSScriptRoot }

$SHORTCUT_NAME = 'CredLoop.lnk'
$PREVIOUS_SHORTCUT_NAME = 'Cloak.lnk'
$LEGACY_SHORTCUT_NAME = 'Cloak Shield.lnk'
$DASHBOARD_URL = 'http://127.0.0.1:8787/'
$DEPLOY_STAMP = Join-Path $runtimeDir 'deploy-stamp.json'
$REPO_MARKER = Join-Path $runtimeDir 'RUNNING-FROM-REPO.txt'
# The ONLY code the elevated update step executes (audit 2026-11-22): staged by the previous
# elevated install-app-code.ps1 run, locked to SYSTEM+Administrators, hash-pinned next to it.
$UPDATE_PAYLOAD = Join-Path $runtimeDir 'updater\install-app-code.ps1'
$UPDATE_PIN = Join-Path $runtimeDir 'update-payload-pin.json'
# The elevated update itself, staged next to the payload by install-app-code.ps1: a lock of
# this script's own SHA-256, so the elevated code is never repo text (audit 2026-11-28 A2).
$RUNNER_COPY = Join-Path $runtimeDir 'updater\restart-shield.ps1'

function Test-RunnerCopy {
  return [string]::Equals($PSCommandPath, $RUNNER_COPY, [System.StringComparison]::OrdinalIgnoreCase)
}

function Get-DataDir {
  if ($env:CLOAK_DATA_DIR) { return $env:CLOAK_DATA_DIR }
  return (Join-Path $env:USERPROFILE '.cloak-mvp')
}

function Get-RuntimeExe {
  $pwsh = Get-Command pwsh.exe -ErrorAction SilentlyContinue
  if ($pwsh) { return $pwsh.Source }
  try { return (Get-Process -Id $PID).Path } catch { }
  return (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe')
}

function Get-RuntimeVersion([string]$exe) {
  try {
    $v = & $exe -NoProfile -Command '$PSVersionTable.PSVersion.ToString()' 2>$null
    if ($v) { return (($v | Select-Object -First 1).ToString()).Trim() }
  } catch { }
  return ''
}

function Get-ShieldHelperProcesses {
  Get-CimInstance Win32_Process -Filter "Name='powershell.exe' OR Name='pwsh.exe'" -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -like '*helper.ps1*' }
}

function Get-LiveControllerPid([string]$pidFile) {
  if (-not (Test-Path -LiteralPath $pidFile)) { return $null }
  try {
    $p = [int](Get-Content -LiteralPath $pidFile -Raw).Trim()
    if ($p -gt 0 -and (Get-Process -Id $p -ErrorAction SilentlyContinue)) { return $p }
  } catch { }
  return $null
}

function Wait-ProcessGone([int]$processId, [int]$seconds) {
  $deadline = (Get-Date).AddSeconds($seconds)
  while ((Get-Date) -lt $deadline) {
    if (-not (Get-Process -Id $processId -ErrorAction SilentlyContinue)) { return $true }
    Start-Sleep -Milliseconds 200
  }
  return $false
}

function Stop-Shield([string]$pidFile, $controllerPid) {
  $helpers = Get-ShieldHelperProcesses
  foreach ($h in $helpers) {
    Stop-Process -Id $h.ProcessId -Force -ErrorAction SilentlyContinue
  }
  if ($controllerPid) {
    if (-not (Wait-ProcessGone -processId $controllerPid -seconds 10)) {
      Stop-Process -Id $controllerPid -Force -ErrorAction SilentlyContinue
      Wait-ProcessGone -processId $controllerPid -seconds 5 | Out-Null
    }
  }
}

function Start-ShieldTask([string]$task) {
  # PS 5.1: merged native stderr (2>&1) surfaces as ErrorRecords and EAP=Stop aborts on the
  # first line (the class install-app-code.ps1 fixed). Relax for the capture; the exit
  # code still decides.
  $ErrorActionPreference = 'Continue'
  $out = & schtasks.exe /Run /TN $task 2>&1
  $ErrorActionPreference = 'Stop'
  if ($LASTEXITCODE -ne 0) {
    throw ("schtasks /Run failed: " + (($out | Out-String).Trim()))
  }
}

function Wait-ShieldUp([string]$pidFile, $oldPid, [int]$seconds) {
  $deadline = (Get-Date).AddSeconds($seconds)
  while ((Get-Date) -lt $deadline) {
    $controller = Get-LiveControllerPid $pidFile
    if ($controller -and $controller -ne $oldPid) {
      $helper = Get-ShieldHelperProcesses |
        Where-Object { $_.ParentProcessId -eq $controller } |
        Select-Object -First 1
      if ($helper) { return @{ ControllerPid = $controller; Helper = $helper } }
    }
    Start-Sleep -Milliseconds 250
  }
  return $null
}

function Test-ServiceUp([string]$url) {
  $client = $null
  try {
    $uri = [Uri]$url
    $client = New-Object System.Net.Sockets.TcpClient
    $async = $client.BeginConnect($uri.Host, $uri.Port, $null, $null)
    if (-not $async.AsyncWaitHandle.WaitOne(800, $false)) {
      # A connect completing just after the window must not read as "down": wait out a
      # short grace, then decide on the socket's real state (audit 2026-11-20).
      for ($i = 0; $i -lt 4 -and -not $client.Connected; $i++) { Start-Sleep -Milliseconds 100 }
    }
    return [bool]$client.Connected
  } catch { return $false }
  finally {
    # Dispose on EVERY path, exceptions included - a leaked socket handle hangs the port
    # poll loop and can delay the next probe.
    if ($client) { $client.Close() }
  }
}

# A failed update must tell the owner WHAT failed. The elevated window closes with its
# output and update-retry.log holds the reason, but "the reason is in <path>" is a message for
# whoever wrote the code, not for whoever clicked the button (owner, 2026-11-29). Read the last
# meaningful line and turn the known forms into a sentence.
function Get-UpdateVerdict([string]$logPath) {
  try {
    $lines = @(Get-Content -LiteralPath $logPath -ErrorAction Stop | Where-Object { $_ -and $_.Trim() })
    if ($lines.Count -eq 0) { return $null }
    $last = (($lines[-1] -replace '\s+', ' ').Trim())
  } catch { return $null }
  if ($last -match '^UPDATE-OK') { return 'ok' }
  $known = @{
    'no staged update payload' = 'the updater could not be staged on this machine - click CredLoop update again'
    'staged payload hash mismatch' = 'a staged file did not verify, so it was not run - click CredLoop update again'
    'does not match its pin' = 'a staged file did not verify, so it was not run - click CredLoop update again'
    'did not come back' = 'the service did not answer after the restart'
    'freshness check FAILED' = 'the installed files did not match the build'
    'copy verification FAILED' = 'the files could not be copied completely'
  }
  foreach ($k in $known.Keys) { if ($last -like "*$k*") { return $known[$k] } }
  if ($last.Length -gt 160) { $last = $last.Substring(0, 157) + '...' }
  return $last
}

function Show-Notice([string]$text, [string]$kind = 'info', [int]$milliseconds = 4000) {
  try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $icon = New-Object System.Windows.Forms.NotifyIcon
    if ($kind -eq 'error') { $icon.Icon = [System.Drawing.SystemIcons]::Error }
    else { $icon.Icon = [System.Drawing.SystemIcons]::Information }
    $icon.Visible = $true
    $icon.BalloonTipTitle = 'CredLoop Shield'
    $icon.BalloonTipText = $text
    $icon.ShowBalloonTip($milliseconds)
    Start-Sleep -Milliseconds ($milliseconds + 300)
    $icon.Dispose()
  } catch { }
}

function Get-ShortcutPath([string]$name = $SHORTCUT_NAME) {
  $desktop = [Environment]::GetFolderPath('Desktop')
  return (Join-Path $desktop $name)
}

function Test-CloakShortcut($shortcut) {
  return $shortcut.Arguments -match '-File\s+"[^"]*[\\/]restart-shield\.ps1"\s+-OpenDashboard\s*$'
}

function Remove-CloakShortcut($shell, [string]$link) {
  if ((Test-Path -LiteralPath $link -PathType Leaf) -and
      (Test-CloakShortcut ($shell.CreateShortcut($link)))) {
    Remove-Item -LiteralPath $link -Force
    return $link
  }
}

function Install-Shortcut {
  $script = $PSCommandPath
  $exe = Get-RuntimeExe
  $link = Get-ShortcutPath
  $shell = New-Object -ComObject WScript.Shell
  $shortcut = $shell.CreateShortcut($link)
  if ((Test-Path -LiteralPath $link) -and -not (Test-CloakShortcut $shortcut)) {
    throw 'A different desktop shortcut already uses the name CredLoop.'
  }
  $shortcut.TargetPath = $exe
  $shortcut.Arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$script`" -OpenDashboard"
  $shortcut.WorkingDirectory = (Split-Path -Parent $script)
  $shortcut.Description = 'Restart the CredLoop Shield and open the dashboard'
  $shortcut.WindowStyle = 1
  $brandIco = Join-Path (Split-Path -Parent (Split-Path -Parent $script)) 'assets\cloak-shield.ico'
  if (Test-Path -LiteralPath $brandIco) {
    $shortcut.IconLocation = "$brandIco,0"
  } else {
    # Fallback: the runtime exe's own icon until the brand asset exists.
    $shortcut.IconLocation = "$exe,0"
  }
  $shortcut.Save()
  $null = Remove-CloakShortcut $shell (Get-ShortcutPath $PREVIOUS_SHORTCUT_NAME)
  $null = Remove-CloakShortcut $shell (Get-ShortcutPath $LEGACY_SHORTCUT_NAME)
  return $link
}

function Remove-Shortcut {
  $shell = New-Object -ComObject WScript.Shell
  Remove-CloakShortcut $shell (Get-ShortcutPath)
  Remove-CloakShortcut $shell (Get-ShortcutPath $PREVIOUS_SHORTCUT_NAME)
  Remove-CloakShortcut $shell (Get-ShortcutPath $LEGACY_SHORTCUT_NAME)
}

# BOM-tolerant git file reader (same logic as install-app-code.ps1): git never writes a
# BOM but an editor that touched the file may - strip it before parsing.
function Read-GitRefText([string]$path) {
  $bytes = [System.IO.File]::ReadAllBytes($path)
  if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
    $bytes = $bytes[3..($bytes.Length - 1)]
  }
  return [System.Text.Encoding]::UTF8.GetString($bytes).Trim()
}

# Resolve the repo's HEAD commit without git on PATH: loose ref, packed-refs entry,
# detached HEAD, or a linked worktree (.git being a "gitdir: <path>" pointer). $null when
# unreadable - drift is then not claimed.
function Get-RepoCommit([string]$repo) {
  try {
    $gitDir = Join-Path $repo '.git'
    if (-not (Test-Path -LiteralPath $gitDir -PathType Container)) {
      $pointer = Read-GitRefText $gitDir
      $m = [regex]::Match($pointer, '^gitdir:\s*(.+)$')
      if (-not $m.Success) { return $null }
      $gitDir = $m.Groups[1].Value.Trim()
      if (-not [System.IO.Path]::IsPathRooted($gitDir)) { $gitDir = Join-Path $repo $gitDir }
    }
    $head = Read-GitRefText (Join-Path $gitDir 'HEAD')
    if ($head -match '^ref:\s*(.+)$') {
      $refName = $Matches[1].Trim()
      $refPath = Join-Path $gitDir ($refName -replace '/', '\')
      if (Test-Path -LiteralPath $refPath) { return (Read-GitRefText $refPath) }
      $packed = Join-Path $gitDir 'packed-refs'
      if (Test-Path -LiteralPath $packed) {
        foreach ($line in [System.IO.File]::ReadAllLines($packed)) {
          if ($line.Length -gt 41 -and $line[40] -eq ' ' -and $line.Substring(41).Trim() -eq $refName) {
            return $line.Substring(0, 40)
          }
        }
      }
      return $null
    }
    if ($head -match '^[0-9a-f]{40}$') { return $head }
    return $null
  } catch { return $null }
}

function Show-DeployDrift {
  if (Test-Path -LiteralPath $REPO_MARKER) {
    Write-Host 'WARNING: the SYSTEM service is running from the user-writable REPO (CloakRuntime\RUNNING-FROM-REPO.txt exists) - the isolation wall is DEGRADED. Repair with scripts\install-app-code.ps1 (admin), then delete the marker.' -ForegroundColor Yellow
    Show-Notice 'CredLoop is running from the repo - isolation degraded. Run the app-code installer.' -kind 'error'
  }
  if (-not (Test-Path -LiteralPath $DEPLOY_STAMP)) {
    Write-Host 'deploy stamp not found - run the installer once (scripts\install-app-code.ps1, admin) to stage a service build.'
    return
  }
  $deployedCommit = $null
  try { $deployedCommit = ((Get-Content -Raw -LiteralPath $DEPLOY_STAMP) | ConvertFrom-Json).commit } catch { }
  $repoCommit = Get-RepoCommit $repoRoot
  if ($repoCommit -and $deployedCommit -and $repoCommit -ne $deployedCommit) {
    # no "NEW BUILD STAGED" balloon. The tray's "CredLoop update" item
    # is the one place for update discovery + action; keep only the console line for scripts.
    Write-Host "Newer build staged (repo $repoCommit, deployed $deployedCommit). It ships through the tray's CredLoop update item."
  }
}

# ONE elevation for the whole chain (owner doctrine: one UAC per deploy, announced BEFORE
# the prompt): install repo build into the SYSTEM copy, restart CloakService, healthz,
# served-byte freshness. Never called from a plain -OpenDashboard click. The elevated step
# executes the locked runner (updater\restart-shield.ps1), which re-checks its own hash and
# then runs ONLY the staged payload after its own hash check against the same pin (audits
# 2026-11-22 and 2026-11-28 A2) - repo code from the user-writable scripts\ dir never reaches
# elevation, and this file only chooses the path it elevates.
# frozen one-UAC update pipeline.
function Invoke-ServiceUpdate {
  # The version is not bumped here: it used to be bumped at COMMIT time by the pre-commit hook,
  # now disabled. The deploy installs exactly what was committed; no
  # working-tree file is touched by an update.
  $appDir = Join-Path $runtimeDir 'app2'
  # Every step and every failure lands in a user-readable log: the elevated window closes
  # with its output, and a failure with no reason is a blind retry (2026-11-20 lesson -
  # an install that failed at the restart step cost a second prompt to diagnose).
  $updateLog = Join-Path $runtimeDir 'update-retry.log'

  if (Test-RunnerCopy) {
    # ---- the locked copy, already elevated: do the work, report, leave -----------------
    # Verify THIS file against the admin-owned pin. The launcher cannot: from the owner's
    # unelevated prompt the updater dir answers "Access is denied" to Test-Path and
    # Get-Content alike (measured 2026-11-28), so the pin is readable only here.
    $selfHash = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
    $selfPin = $null
    try { $selfPin = Get-Content -Raw -LiteralPath $UPDATE_PIN | ConvertFrom-Json } catch { }
    if (-not $selfPin -or $selfPin.runnerSha256 -ne $selfHash) {
      $why = "REFUSED: the locked update runner at $PSCommandPath does not match its recorded hash - it was not executed. Click CredLoop update again to re-stage it."
      $why | Set-Content -LiteralPath $updateLog
      Write-Host $why -ForegroundColor Red
      Show-Notice 'CredLoop update REFUSED - the locked update runner does not match its pin.' -kind 'error'
      exit 1
    }
    # Backtick-escape every $ below: this here-string expands in the PARENT, so an unescaped
    # $(Get-Date) freezes the parent's clock into the log instead of the elevated run's clock.
    $expectedCommit = Get-RepoCommit $repoRoot
    if ($expectedCommit -notmatch '^[0-9a-f]{40}$') { throw 'Cannot verify the repository HEAD before install.' }
    $inner = @"
`$ErrorActionPreference = 'Stop'
`$log = '$updateLog'
`$sw = [System.Diagnostics.Stopwatch]::StartNew()
# Mirrors Test-ServiceUp from the parent: the elevated step is a separate powershell.exe and
# cannot see that function, so it probes the service port itself.
function Test-UpdateServiceUp {
  `$client = `$null
  try {
    `$client = New-Object System.Net.Sockets.TcpClient
    `$async = `$client.BeginConnect('127.0.0.1', 8787, `$null, `$null)
    if (`$async.AsyncWaitHandle.WaitOne(200, `$false)) { return [bool]`$client.Connected }
  } catch { }
  finally { if (`$client) { `$client.Close() } }
  return `$false
}
# a restarted service that never turns healthy leaves the owner with no
# service. Keep the previous build before the install and put it back when the health check
# fails. The copy keeps its ACLs (/COPYALL); the deploy stamp travels with it, so the tray
# never reports a build that is not running.
`$appDirPath = '$appDir'
`$runtimeDirPath = Split-Path -Parent `$appDirPath
`$appBackup = Join-Path `$runtimeDirPath 'app2.rollback'
`$stampPath = Join-Path `$runtimeDirPath 'deploy-stamp.json'
`$stampBackup = Join-Path `$runtimeDirPath 'deploy-stamp.rollback.json'
`$robocopy = Join-Path `$env:SystemRoot 'System32\robocopy.exe'
`$installLanded = `$false

function Invoke-Robocopy([string]`$source, [string]`$target) {
  `$ErrorActionPreference = 'Continue'
  & `$robocopy `$source `$target /MIR /COPYALL /R:1 /W:1 /NFL /NDL /NJH /NJS | Out-Null
  `$code = `$LASTEXITCODE
  `$ErrorActionPreference = 'Stop'
  # robocopy: 0-7 are success (1 = files copied), 8+ is a real failure
  if (`$code -gt 7) { throw "robocopy exit `$code (`$source -> `$target)" }
}

function Save-PreviousBuild {
  try {
    if (-not (Test-Path -LiteralPath `$appDirPath)) { return `$false }
    if (Test-Path -LiteralPath `$appBackup) { Remove-Item -LiteralPath `$appBackup -Recurse -Force }
    Invoke-Robocopy `$appDirPath `$appBackup
    if (Test-Path -LiteralPath `$stampBackup) { Remove-Item -LiteralPath `$stampBackup -Force }
    if (Test-Path -LiteralPath `$stampPath) { Copy-Item -LiteralPath `$stampPath -Destination `$stampBackup -Force }
    return `$true
  } catch {
    "ROLLBACK-BACKUP FAILED: `$(`$_.Exception.Message)" | Add-Content -LiteralPath `$log
    throw
  }
}

function Restore-PreviousBuild {
  try {
    if (-not (Test-Path -LiteralPath `$appBackup)) { throw 'no saved previous build' }
    'ROLLBACK: restoring the previous build' | Add-Content -LiteralPath `$log
    & schtasks.exe /End /TN 'CloakService' 2>&1 | Out-Null
    `$restoreDeadline = (Get-Date).AddSeconds(10)
    while ((Get-Date) -lt `$restoreDeadline -and (Test-UpdateServiceUp)) { Start-Sleep -Milliseconds 200 }
    Invoke-Robocopy `$appBackup `$appDirPath
    if (Test-Path -LiteralPath `$stampBackup) { Copy-Item -LiteralPath `$stampBackup -Destination `$stampPath -Force }
    elseif (Test-Path -LiteralPath `$stampPath) { Remove-Item -LiteralPath `$stampPath -Force }
    & schtasks.exe /Run /TN 'CloakService' 2>&1 | Out-Null
    for (`$i = 0; `$i -lt 60; `$i++) {
      try { `$h = Invoke-RestMethod 'http://127.0.0.1:8787/healthz' -TimeoutSec 2; if (`$h.ok) { 'ROLLBACK-OK: the previous build is healthy again' | Add-Content -LiteralPath `$log; return `$true } } catch { }
      Start-Sleep -Milliseconds 500
    }
    'ROLLBACK FAILED: the previous build did not become healthy; its copy is kept at app2.rollback' | Add-Content -LiteralPath `$log
  } catch {
    "ROLLBACK FAILED: `$(`$_.Exception.Message)" | Add-Content -LiteralPath `$log
  }
  return `$false
}
try {
  # Keep the previous run's trail: a failed pill install used to leave nothing behind once the
  # next click ran. Rotate at 256 KB so the file cannot grow without bound.
  if ((Test-Path -LiteralPath `$log) -and (Get-Item -LiteralPath `$log).Length -gt 262144) { Move-Item -LiteralPath `$log -Destination (Join-Path (Split-Path -Parent `$log) 'update-retry.log.1') -Force }
  "=== CredLoop update `$((Get-Date).ToString('o')) ===" | Add-Content -LiteralPath `$log
  "STEP verify-payload after `$(`$sw.Elapsed.TotalSeconds.ToString('0.0'))s `$(Get-Date -Format o)" | Add-Content -LiteralPath `$log
  # Audit 2026-11-22: never execute repo code elevated. Only the admin-locked staged copy
  # runs, and only when its SHA-256 matches the admin-owned pin record written by the
  # previous elevated install. Missing or mismatched: refuse loudly, never execute - the
  # launcher stages it from the repo on the next click (bootstrap, 2026-11-29).
  `$staged = '$UPDATE_PAYLOAD'
  `$pinFile = '$UPDATE_PIN'
  if (-not (Test-Path -LiteralPath `$staged)) {
    throw "REFUSED: no staged update payload at `$staged - the update step never runs repo code. Click CredLoop update again: the launcher stages it first."
  }
  `$pin = `$null
  try { `$pin = Get-Content -Raw -LiteralPath `$pinFile | ConvertFrom-Json } catch { }
  `$stagedHash = (Get-FileHash -LiteralPath `$staged -Algorithm SHA256).Hash
  if (-not `$pin -or `$pin.sha256 -ne `$stagedHash) {
    throw "REFUSED: staged payload hash mismatch at `$staged - the payload no longer matches its recorded hash, so it was not executed. Click CredLoop update again to re-stage it."
  }
  `$repair = Join-Path (Split-Path -Parent `$staged) 'repair-shield-pairing.ps1'
  if (!`$pin.repairSha256 -or !(Test-Path -LiteralPath `$repair -PathType Leaf) -or
      (Get-FileHash -LiteralPath `$repair -Algorithm SHA256).Hash -ne `$pin.repairSha256) {
    throw 'REFUSED: missing or mismatched MCP repair helper.'
  }
  & `$repair -McpOnly
  Save-PreviousBuild | Out-Null
  if (-not (Test-Path -LiteralPath `$appDirPath)) { throw 'No previous app to update. Install CredLoop first.' }
  "STEP install after `$(`$sw.Elapsed.TotalSeconds.ToString('0.0'))s `$(Get-Date -Format o)" | Add-Content -LiteralPath `$log
  `$installLanded = `$true
  & `$staged -Repo '$repoRoot' -AppDir '$appDir' -Force *>&1 | ForEach-Object { `$_ | Out-String -Width 220 } | Add-Content -LiteralPath `$log
  `$deploy = Get-Content -LiteralPath `$stampPath -Raw | ConvertFrom-Json
  if (`$deploy.commit -ne '$expectedCommit') { throw 'Deployment stamp does not match the requested commit.' }
  # Pair the update-only channel in the locked app and the owner's DPAPI context.
  Add-Type -AssemblyName System.Security
  `$pair = New-Object byte[] 32
  `$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try { `$rng.GetBytes(`$pair) } finally { `$rng.Dispose() }
  `$wrapped = [System.Security.Cryptography.ProtectedData]::Protect(`$pair, `$null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
  [IO.File]::WriteAllBytes((Join-Path `$appDirPath 'update-pair.bin'), `$pair)
  `$deploy | Add-Member -NotePropertyName updatePair -NotePropertyValue ([Convert]::ToBase64String(`$wrapped)) -Force
  `$deploy | ConvertTo-Json | Set-Content -LiteralPath `$stampPath -Encoding utf8
  "STEP identity-mode after `$(`$sw.Elapsed.TotalSeconds.ToString('0.0'))s `$(Get-Date -Format o)" | Add-Content -LiteralPath `$log
  # identity wall ON. Written into the SYSTEM-only app root (NOT the
  # user-writable vault dir, NOT the repo) so a same-user agent cannot flip enforcement back.
  # The service reads this at boot; a repo file would silently flip dev/test runs to enforce.
  '{"mode":"enforce"}' | Set-Content -LiteralPath '$appDir\identity-mode.json' -Encoding ASCII
  "STEP restart after `$(`$sw.Elapsed.TotalSeconds.ToString('0.0'))s `$(Get-Date -Format o)" | Add-Content -LiteralPath `$log
  # schtasks, NOT Restart-ScheduledTask: the cmdlet failed to resolve inside the elevated
  # -NonInteractive window (CommandNotFoundException, 2026-11-20) and silently blocked every
  # deploy at exactly this step; schtasks is module-independent and proven on this machine.
  & schtasks.exe /End /TN 'CloakService' 2>&1 | Out-Null
  # /End is asynchronous: wait for 8787 to actually stop answering instead of napping a blind
  # 2 s. The 5 s cap keeps a stubborn listener from adding more delay than the old fixed wait.
  `$downDeadline = (Get-Date).AddSeconds(5)
  while ((Get-Date) -lt `$downDeadline -and (Test-UpdateServiceUp)) {
    Start-Sleep -Milliseconds 100
  }
  if (Test-UpdateServiceUp) {
    throw 'the previous service did not stop on 8787; refusing to verify the old process as the new build'
  }
  & schtasks.exe /Run /TN 'CloakService' 2>&1 | Out-Null
  if (`$LASTEXITCODE -ne 0) { throw "schtasks /Run CloakService exited $LASTEXITCODE" }
  "STEP healthz after `$(`$sw.Elapsed.TotalSeconds.ToString('0.0'))s `$(Get-Date -Format o)" | Add-Content -LiteralPath `$log
  `$up = `$false
  for (`$i = 0; `$i -lt 60; `$i++) {
    try {
      `$h = Invoke-RestMethod 'http://127.0.0.1:8787/healthz' -Headers @{ 'X-Cloak-Expected-Commit' = '$expectedCommit' } -TimeoutSec 2
      if (`$h.ok -and `$h.buildMatches) { `$up = `$true; break }
    } catch { }
    Start-Sleep -Milliseconds 500
  }
  if (-not `$up) { throw 'the service did not come back healthy on 8787 with the requested commit' }
  "STEP freshness after `$(`$sw.Elapsed.TotalSeconds.ToString('0.0'))s `$(Get-Date -Format o)" | Add-Content -LiteralPath `$log
  `$served = (Get-FileHash '$appDir\src\service\server.js' -Algorithm SHA256).Hash
  `$repoEntry = (Get-FileHash '$repoRoot\src\service\server.js' -Algorithm SHA256).Hash
  if (`$served -ne `$repoEntry) { throw 'served-byte freshness check FAILED: the app copy service source does not match the repo build' }
  Write-Host 'UPDATE-OK: SYSTEM copy refreshed, CloakService restarted, healthz ok, served bytes match the repo build.'
  "UPDATE-OK after `$(`$sw.Elapsed.TotalSeconds.ToString('0.0'))s `$(Get-Date -Format o)" | Add-Content -LiteralPath `$log
  try { Remove-Item -LiteralPath `$appBackup -Recurse -Force; Remove-Item -LiteralPath `$stampBackup -Force } catch { }
  exit 0
} catch {
  `$_.Exception.Message | Add-Content -LiteralPath `$log
  `$_ | Out-String -Width 220 | Add-Content -LiteralPath `$log
  if (`$installLanded) { Restore-PreviousBuild | Out-Null }
  Write-Host `"UPDATE FAILED - the reason is in `$log`"
  exit 1
}
"@
    try {
      # Already elevated: run the install step HERE, in this process. Spawning a second
      # powershell for it was a second console for one click (owner, 2026-11-29). The step
      # ends with its own `exit 0`/`exit 1`, so nothing after this line runs on the happy path.
      $step = [scriptblock]::Create($inner)
      & $step
      exit 0
    } catch {
      Write-Host "Service update cancelled (could not start the elevated step): $($_.Exception.Message)" -ForegroundColor Yellow
      exit 1
    }
    if ($proc.ExitCode -ne 0) {
      Write-Host "The service update FAILED (elevated exit code $($proc.ExitCode)) - the service keeps running the previous build. Check the elevated window output." -ForegroundColor Red
      Show-Notice "CredLoop update FAILED or REFUSED - the reason is in $updateLog." -kind 'error'
      exit 1
    }
    if (Test-ServiceUp $DASHBOARD_URL) { Write-Host 'Service updated and healthy.' }
    else { Write-Host 'The updater reported success but 8787 is not answering yet - give it a moment.' }
    exit 0
  }

  # ---- the launcher (this repo copy, owner's prompt): ONE UAC, then the locked copy -----
  Write-Host 'ONE UAC prompt is coming: it installs the current repo build into the SYSTEM app copy, restarts CloakService, and health-checks the result. Click Yes to allow it.'
  # The updater dir answers "Access is denied" to an unelevated probe, so this side cannot tell
  # whether the locked runner exists. It used to elevate `-File $RUNNER_COPY` regardless - and a
  # build whose staging predates the runner (every install made before 2026-11-28) had no runner
  # at all, so the click died with exit code -196608 before a single line reached the log
  # (found by the owner on the first update, 2026-11-29). The elevated step now stages what is
  # missing from the repo ONCE, then runs the locked copy exactly as before.
  $bootstrap = @'
# Windows PowerShell must load its own hashing module even when launched from pwsh.
$env:PSModulePath = "$PSHOME\Modules"
$ErrorActionPreference = 'Stop'
$exitCodePath = '__EXITFILE__'
$code = 1
try {
$repo = '__REPO__'
$upd = Join-Path '__RUNTIME__' 'updater'
$pinPath = '__PIN__'
$log = '__LOG__'
$runner = Join-Path $upd 'restart-shield.ps1'
# Re-stage whenever ANY staged script is not BYTE-IDENTICAL to the repo's. Comparing the
# staged file against its own pin only ever proved "nothing changed since the last stage", so
# the elevated step kept running an old installer after the repo moved on (owner, 2026-11-29:
# the change to this very file did not take effect until a manual re-stage). Comparing only
# the runner kept a changed INSTALLER from ever shipping (owner, 2026-12-09: the pill answered
# no-installer because the old payload was still in place). Staged, pinned and verified here.
$needStage = $true
try {
  $pin = Get-Content -Raw -LiteralPath $pinPath | ConvertFrom-Json
  $repoScripts = Join-Path $repo 'scripts'
  $same = $true
  foreach ($name in @('restart-shield.ps1', 'install-app-code.ps1', 'cloak-paths.ps1', 'repair-shield-pairing.ps1')) {
    $stagedFile = Join-Path $upd $name
    $repoFile = Join-Path $repoScripts $name
    if (-not (Test-Path -LiteralPath $stagedFile) -or -not (Test-Path -LiteralPath $repoFile)) {
      $same = $false
      break
    }
    if ((Get-FileHash -LiteralPath $stagedFile -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $repoFile -Algorithm SHA256).Hash) {
      $same = $false
      break
    }
  }
  if ($same -and $pin.runnerSha256 -and $pin.sha256 -and $pin.repairSha256) { $needStage = $false }
} catch { }
if ($needStage) {
  New-Item -ItemType Directory -Force -Path $upd | Out-Null
  foreach ($name in @('install-app-code.ps1', 'restart-shield.ps1', 'cloak-paths.ps1', 'repair-shield-pairing.ps1')) {
    Copy-Item -LiteralPath (Join-Path $repo (Join-Path 'scripts' $name)) -Destination (Join-Path $upd $name) -Force
  }
  $payload = Join-Path $upd 'install-app-code.ps1'
  $pathsFile = Join-Path $upd 'cloak-paths.ps1'
  $repairFile = Join-Path $upd 'repair-shield-pairing.ps1'
  @{ repairSha256 = (Get-FileHash -LiteralPath $repairFile -Algorithm SHA256).Hash
     payload = $payload; sha256 = (Get-FileHash -LiteralPath $payload -Algorithm SHA256).Hash
     runner = $runner; runnerSha256 = (Get-FileHash -LiteralPath $runner -Algorithm SHA256).Hash
     paths = $pathsFile; pathsSha256 = (Get-FileHash -LiteralPath $pathsFile -Algorithm SHA256).Hash
     recordedAt = (Get-Date).ToUniversalTime().ToString('o') } |
    ConvertTo-Json | Set-Content -LiteralPath $pinPath -Encoding utf8
  'staged the update runner and payload from the repo (the previous install predates the staging format)' |
    Add-Content -LiteralPath $log
}
# The runner ends in exit 0/exit 1 on many paths. Called in this process it would end the
# bootstrap too, before the exit file the launcher waits on is written, so the click would
# hang ten minutes and then report a successful install as failed. A child process keeps
# its exit code without taking this one down.
  & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File $runner -UpdateService -Repo $repo
  if ($LASTEXITCODE -ne $null) { $code = $LASTEXITCODE }
} catch {
  $code = 1
  "UPDATE FAILED: $($_.Exception.Message)" | Add-Content -LiteralPath $log -ErrorAction SilentlyContinue
} finally {
  Set-Content -LiteralPath $exitCodePath -Value $code -Encoding ASCII
}
'@
  # the ONE-UAC bootstrap pops ONLY the UAC dialog. ShellExecute "runas"
  # from a wscript launcher is the only spelling that does NOT inherit this process's console
  # (PowerShell -Verb RunAs with -WindowStyle Hidden still flashes the console - measured).
  # The bootstrap writes the elevated child's exit code to a temp file the launcher waits on.
  $exitFile = Join-Path $env:TEMP ('cloak-update-exit-' + [guid]::NewGuid().ToString('N') + '.txt')
  $bootstrap = $bootstrap.Replace('__REPO__', $repoRoot).Replace('__RUNTIME__', $runtimeDir).
    Replace('__PIN__', $UPDATE_PIN).Replace('__LOG__', $updateLog).
    Replace('__EXITFILE__', ($exitFile -replace "'", "''"))
  $encodedBootstrap = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($bootstrap))
  $vbsFile = Join-Path $env:TEMP ('cloak-update-elevate-' + [guid]::NewGuid().ToString('N') + '.vbs')
  try {
    Set-Content -LiteralPath $vbsFile -Encoding ASCII -Value (@"
Option Explicit
On Error Resume Next
Dim shell, fso, exitPath, code, waited
Set shell = CreateObject("Shell.Application")
Set fso = CreateObject("Scripting.FileSystemObject")
exitPath = "$($exitFile -replace '"', '""')"
If fso.FileExists(exitPath) Then fso.DeleteFile exitPath, True
code = 1
' The Shield prompts once to install a staged update.
shell.ShellExecute "powershell.exe", "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand $($encodedBootstrap)", "", "runas", 0
If Err.Number <> 0 Then
  If (Err.Number And 65535) = 1223 Then code = 1223
  Err.Clear
Else
  waited = 0
  Do While (Not fso.FileExists(exitPath)) And waited < 600000
    WScript.Sleep 200
    waited = waited + 200
  Loop
  If fso.FileExists(exitPath) Then
    code = fso.OpenTextFile(exitPath, 1).ReadLine
    fso.DeleteFile exitPath, True
  End If
End If
If Not IsNumeric(code) Then code = 1
WScript.Quit CInt(code)
"@)
    # wscript is a GUI-subsystem app: a bare call returns at once and leaves $LASTEXITCODE
    # empty, so a successful update read as failure. Wait on the process and take its code.
    $wscript = Join-Path $env:SystemRoot 'System32\wscript.exe'
    $proc = Start-Process -FilePath $wscript -ArgumentList @('//nologo', $vbsFile) -Wait -PassThru -WindowStyle Hidden
  } catch {
    Write-Host "Service update cancelled (the UAC prompt was declined or could not start): $($_.Exception.Message)" -ForegroundColor Yellow
    return $false
  } finally {
    Remove-Item -LiteralPath $vbsFile -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $exitFile -Force -ErrorAction SilentlyContinue
  }
  if ($proc.ExitCode -eq 1223) {
    Write-Host 'Service update cancelled by the user.'
    return $false
  }
  if ($proc.ExitCode -ne 0) {
    $verdict = Get-UpdateVerdict $updateLog
    $said = if ($verdict -and $verdict -ne 'ok') { "CredLoop update did not install: $verdict." } else { 'CredLoop could not confirm the update. Check whether the permission prompt was cancelled.' }
    Write-Host $said -ForegroundColor Red
    Show-Notice $said -kind 'error' -milliseconds 6000
    return $false
  }
  # a same-user process can forge the TEMP exit file, so exit 0 is not the verdict by itself:
  # the deployed stamp must have moved to the build this update installed.
  $deployed = $null
  try { $deployed = ((Get-Content -Raw -LiteralPath $DEPLOY_STAMP) | ConvertFrom-Json).commit } catch { }
  $repoCommit = Get-RepoCommit $repoRoot
  $verified = $false
  if ($repoCommit -match '^[0-9a-f]{40}$' -and $deployed -eq $repoCommit) {
    try {
      $health = Invoke-RestMethod 'http://127.0.0.1:8787/healthz' -Headers @{ 'X-Cloak-Expected-Commit' = $repoCommit } -TimeoutSec 2
      $verified = $health.ok -and $health.buildMatches
    } catch { }
  }
  if (-not $verified) {
    $said = 'CredLoop could not verify that the running service and deployed build match the repository. Check the update log before retrying.'
    Write-Host $said -ForegroundColor Red
    Show-Notice $said -kind 'error' -milliseconds 6000
    return $false
  }
  Write-Host 'Service updated and healthy.'
  # The button updates the WHOLE app. The elevated step restarted CloakService but not the
  # tray Shield, which was still running the code it loaded at boot. Restart it here in the
  # owner's session using the same helpers the normal toggle uses, so a single click brings
  # both the service and the tray onto the new build. No second UAC: the task already exists.
  # the Shield now restarts ITSELF after a successful update
  # (Shield._runServiceUpdate -> onUpdateInstalled -> a detached, windowless copy of the same
  # command line). This block used to do it, but it stopped the Shield and then asked the task
  # to start it again while the killed process still held the single-instance lock - so about
  # half the time nothing came back and the owner was left with no tray at all. One owner for
  # the restart: the process that knows it just handed over.
  try {
    $shieldDir = Get-DataDir
    $shieldPidFile = Join-Path $shieldDir 'shield.pid'
    $oldController = Get-LiveControllerPid $shieldPidFile
    if ($oldController) { Write-Host 'Shield is running; it hands over to the new build itself.' }
    else { Write-Host 'Shield was not running; the install leaves it stopped, as the owner left it.' }
  } catch {
    Write-Host 'Service updated. The Shield hands over to the new build itself.' -ForegroundColor Yellow
  }
  return $true
}

if ($InstallShortcut) {
  $path = Install-Shortcut
  Write-Host "Desktop shortcut ready: $path"
  exit 0
}

if ($RemoveShortcut) {
  $removed = Remove-Shortcut
  if ($removed) { Write-Host "Removed: $removed" } else { Write-Host 'No shortcut to remove.' }
  exit 0
}

Show-DeployDrift

if ($UpdateService) {
  if (Invoke-ServiceUpdate) {
    if ($OpenDashboard) { Start-Process $DASHBOARD_URL }
    exit 0
  }
  exit 1
}

$dataDir = Get-DataDir
$pidFile = Join-Path $dataDir 'shield.pid'
$logFile = Join-Path $dataDir 'shield.log'

$errorMessage = $null
$up = $null
try {
  $oldPid = Get-LiveControllerPid $pidFile
  if ($oldPid) { Write-Host "Stopping the running Shield (pid $oldPid)..." }
  Stop-Shield -pidFile $pidFile -controllerPid $oldPid

  Write-Host "Starting the Shield..."
  Start-ShieldTask -task $TaskName

  $up = Wait-ShieldUp -pidFile $pidFile -oldPid $oldPid -seconds $TimeoutSeconds
  if (-not $up) { throw "the Shield did not come back within $TimeoutSeconds seconds" }
}
catch {
  $errorMessage = $_.Exception.Message
}
finally {
  # Safety net: never leave the clipboard unprotected because this script died mid-way.
  # If no Shield is alive, start it again (a second controller cannot slip in - the
  # single-instance lock in shield.pid stops it).
  if (-not (Get-LiveControllerPid $pidFile)) {
    try { Start-ShieldTask -task $TaskName } catch { }
  }
}

if ($errorMessage) {
  Write-Host "CredLoop Shield did NOT come back: $errorMessage" -ForegroundColor Red
  Write-Host "Check the log: $logFile"
  Show-Notice "CredLoop Shield did NOT come back. See the log: shield.log" -kind 'error'
  # Keep the window open so the failure stays readable - only when there IS a console.
  if ([Environment]::UserInteractive) { Read-Host 'Press Enter to close' }
  exit 1
}

# One click covers the whole app: if the composer service is down, start it
# through its SYSTEM boot task. The owner's account has the run-right on that
# task (register-service-task.ps1), so this needs NO elevation and NO UAC.
$serviceNote = ''
if (-not (Test-ServiceUp $DASHBOARD_URL)) {
  $serviceTask = 'CloakService'
  $taskFound = $null -ne (Get-ScheduledTask -TaskName $serviceTask -ErrorAction SilentlyContinue)
  if ($taskFound) {
    Write-Host 'Service is down - starting it through CloakService...'
    try {
      $ErrorActionPreference = 'Continue'
      $out = & schtasks.exe /Run /TN $serviceTask 2>&1
      $ErrorActionPreference = 'Stop'
      if ($LASTEXITCODE -ne 0) { throw (($out | Out-String).Trim()) }
      for ($i = 0; $i -lt 40 -and -not (Test-ServiceUp $DASHBOARD_URL); $i++) {
        Start-Sleep -Milliseconds 250
      }
      if (Test-ServiceUp $DASHBOARD_URL) { $serviceNote = 'Service restarted.' }
      else { $serviceNote = 'Service start was requested but has not answered yet.' }
    } catch {
      $serviceNote = "Could not start the service task: $($_.Exception.Message)"
      Write-Host $serviceNote
    }
  } else {
    $serviceNote = 'Service is down and the CloakService task is missing - run scripts/register-service-task.ps1 once (admin).'
    Write-Host $serviceNote
  }
}

$exe = $up.Helper.ExecutablePath
if (-not $exe) { $exe = $up.Helper.Name }
$version = Get-RuntimeVersion $exe
$label = if ($up.Helper.Name -ieq 'pwsh.exe') { "pwsh $version" } else { "Windows PowerShell $version" }

$dashboardNote = ''
if ($OpenDashboard) {
  if (Test-ServiceUp $DASHBOARD_URL) {
    Start-Process $DASHBOARD_URL
    $dashboardNote = ' Dashboard opened.'
  } else {
    $dashboardNote = ' The service is not running, so the dashboard was not opened.'
  }
}

$summary = "CredLoop Shield restarted (pid $($up.ControllerPid)) on $label."
if ($serviceNote) { $summary += " $serviceNote" }
$summary += $dashboardNote
Write-Host $summary
$balloon = "CredLoop Shield restarted - protecting your clipboard ($label)."
if ($serviceNote) { $balloon += " $serviceNote" }
Show-Notice $balloon
exit 0

# Cloak - one-time repair for the missing SYSTEM service task.
# Run ELEVATED (one UAC prompt). Safe to re-run.
#
# What it does:
#   1. Re-registers CloakService with the exact definition setup-isolation.ps1 uses
#      (SYSTEM, at startup, Limited run level, fixed command - no tokens in the task).
#   2. Grants the current user the same "may run this task" right CloakShield already
#      grants them, so the desktop icon can start the service with NO elevation.
#   3. Stops the stale (pre-icon-work) service on port 8787 and leaves it stopped,
#      so the next icon click can be verified to bring it back by itself.
#
# It does NOT touch the vault, tokens, app code, scheduled Shield task, or the
# composer files. Nothing secret is written to this script or the task XML.
#Requires -RunAsAdministrator
param(
  [string]$Repo = (Split-Path -Parent $PSScriptRoot),
  [string]$TaskName = 'CloakService',
  [int]$Port = 8787,
  [switch]$RefreshApp,
  # Deliberate, explicit, LOUD: re-point the SYSTEM task at user/agent-writable repo code
  # (weakens the isolation wall) and leave a persistent marker restart-shield.ps1 surfaces.
  # Default is refusal: an install failure never silently downgrades the wall.
  [switch]$AllowRepoFallback
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'cloak-paths.ps1')

$node = Join-Path (Split-Path -Parent (Get-CloakVaultDir)) 'node.exe'
$vaultDir = Get-CloakVaultDir
$runtimeDir = Get-CloakRuntimeDir
$appDir = Join-Path $runtimeDir 'app2'
$runtimeJs = Join-Path $appDir 'bin\cloak.js'
$repoMarkerPath = Join-Path $runtimeDir 'RUNNING-FROM-REPO.txt'
if (-not (Test-Path -LiteralPath $node)) { throw "missing neutral node runtime: $node" }
if (-not (Test-Path -LiteralPath $vaultDir)) { throw "missing vault dir: $vaultDir" }

# The SYSTEM task must never execute user/agent-writable code. On an install failure the
# DEFAULT is fail-closed: keep the existing task registration untouched and exit non-zero
# naming the repair. Only an explicit -AllowRepoFallback re-points at the repo, and that
# writes a persistent marker so the degraded state stays visible (audit 2026-11-20).
$workDir = $appDir
if ($RefreshApp -or -not (Test-Path -LiteralPath $runtimeJs)) {
  try {
    & (Join-Path $PSScriptRoot 'install-app-code.ps1') -Repo $Repo -AppDir $appDir -Force | Out-Null
    if (-not (Test-Path -LiteralPath $runtimeJs)) { throw "app copy missing: $runtimeJs" }
    Write-Host "[+] Installed SYSTEM-only app copy at $appDir"
  } catch {
    if (-not $AllowRepoFallback) {
      throw ("SYSTEM-only app copy install FAILED ($($_.Exception.Message)) and the repo fallback is REFUSED " +
        "(isolation wall stays closed). The existing task registration is unchanged. Repair: fix the " +
        "install error above and re-run this script (or scripts/install-app-code.ps1 directly). If you " +
        "truly want the service on repo code, re-run with -AllowRepoFallback - it writes " +
        "$repoMarkerPath so the degraded state stays visible.")
    }
    $runtimeJs = Join-Path $Repo 'bin\cloak.js'
    $workDir = $Repo
    Write-Host "WARNING: SYSTEM-only copy failed ($($_.Exception.Message)); running the SYSTEM task from REPO code at your explicit request - the isolation wall is DEGRADED." -ForegroundColor Yellow
    New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null
    @{ reason = 'register-service-task -AllowRepoFallback'; repo = $Repo; writtenAt = (Get-Date).ToUniversalTime().ToString('o') } |
      ConvertTo-Json | Set-Content -LiteralPath $repoMarkerPath -Encoding utf8
    Write-Host "WARNING: marker written: $repoMarkerPath (restart-shield.ps1 surfaces it on every run; delete it after repair)." -ForegroundColor Yellow
  }
}
if (-not (Test-Path -LiteralPath $runtimeJs)) { throw "missing service entry point: $runtimeJs" }

$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

# Owner run-right, copied from CloakShield (used by the main path AND the rollback below):
# FR (read) is enough to /Run - proven 2026-11-18 against the Limited task. The earlier
# "Access is denied" came from RunLevel Highest, not from this grant (step 1 fixes it).
# Explicit ACEs only: the ID (inherited) flag from a task read-back is rejected by Set.
function Set-TaskOwnerRunRight([string]$task, [string]$ownerSid) {
  $sddl = 'D:(A;;0x1f019f;;;BA)(A;;0x1f019f;;;SY)(A;;0x1200a9;;;' + $ownerSid + ')'
  $sched = New-Object -ComObject Schedule.Service
  $sched.Connect()
  $t = $sched.GetFolder('\').GetTask($task)
  $lastSdError = $null
  # On an already-registered task the Task Scheduler COM setter accepts flags 0
  # (TASK_CREATE/UPDATE values are for registration, and fail here with E_INVALIDARG).
  foreach ($flag in @(0, 16)) {
    try {
      $t.SetSecurityDescriptor($sddl, $flag)
      $lastSdError = $null
      Write-Host "[=] SetSecurityDescriptor with flag $flag"
      break
    } catch {
      $lastSdError = $_.Exception.Message
    }
  }
  if ($lastSdError) { throw "could not set the task security descriptor: $lastSdError" }
  $readBack = $t.GetSecurityDescriptor(4)
  if ($readBack -notlike ('*' + $ownerSid + '*')) { throw "the run-right did not stick: $readBack" }
  Write-Host "[+] Run-right for $ownerSid (no UAC for the desktop icon)"
}

# --- 1. Re-register the task exactly as setup-isolation.ps1 defines it ---------------
$arguments = '"' + $runtimeJs + '" --port ' + $Port + ' --data-dir "' + $vaultDir + '" --vault-mode isolated'
$action = New-ScheduledTaskAction -Execute $node -Argument $arguments -WorkingDirectory $workDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
$old = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
$oldXml = $null
if ($old) {
  # Export BEFORE unregistering: a Register failure must never leave ZERO tasks behind
  # (audit 2026-11-20) - the exported XML restores the previous registration.
  $oldXml = Export-ScheduledTask -TaskName $TaskName
  Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
  Write-Host '[=] Removed the previous task registration'
}
# RunLevel Limited (2026-11-18, verified): Task Scheduler answers a NON-elevated caller's
# /Run on a Highest task with "Access is denied"; with Limited it succeeds. SYSTEM's token
# is never UAC-filtered, so Limited costs the service no privilege - vault ACLs unchanged.
try {
  Register-ScheduledTask -TaskName $TaskName -User 'NT AUTHORITY\SYSTEM' -RunLevel Limited -Action $action -Trigger $trigger -Settings $settings -ErrorAction Stop | Out-Null
  Write-Host "[+] Registered $TaskName (SYSTEM, at startup, fixed command)"
} catch {
  $registerError = $_.Exception.Message
  if ($oldXml) {
    try {
      Register-ScheduledTask -TaskName $TaskName -Xml $oldXml -ErrorAction Stop | Out-Null
      try { Set-TaskOwnerRunRight -task $TaskName -ownerSid $sid } catch { Write-Host "[!] rollback run-right re-grant failed: $($_.Exception.Message)" }
      Write-Host "[!] Register FAILED ($registerError) - the PREVIOUS task registration was restored from its exported XML. Fix the cause and re-run this script." -ForegroundColor Yellow
    } catch {
      Write-Host "[!] Register FAILED ($registerError) AND the rollback re-register failed: $($_.Exception.Message) - NO task is registered. Run this script again to recreate it." -ForegroundColor Red
    }
  } else {
    Write-Host "[!] Register FAILED ($registerError) and there was no previous registration - nothing was left behind. Fix the cause and re-run this script." -ForegroundColor Red
  }
  exit 1
}

# --- 2. Grant the owner the non-admin run-right, copied from CloakShield -------------
Set-TaskOwnerRunRight -task $TaskName -ownerSid $sid

# --- 3. Stop the stale service so the icon can prove it brings it back --------------
$conn = Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue | Select-Object -First 1
if ($conn) {
  $stale = Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue
  Stop-Process -Id $conn.OwningProcess -Force -ErrorAction Stop
  Write-Host "[=] Stopped the stale service (pid $($conn.OwningProcess))"
}
Write-Host '[+] Repair done. Click the Cloak Shield desktop icon (or run restart-shield.ps1) to bring the service back without elevation.'

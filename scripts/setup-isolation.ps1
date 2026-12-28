# Cloak - Stage 2 Option A activation: vault isolation (run ELEVATED, once).
#
# The Cloak service runs as NT AUTHORITY\SYSTEM (no password, no logon rights needed - this
# removes the task-launch failure class from earlier attempts). The vault dir is ACL'd to
# SYSTEM + Administrators ONLY: your account - and every AI agent running as you - cannot
# read it. User-session components (Shield, scan, composer) use the metadata-scoped client
# token over loopback; reveal protection is the decoy layer or the tray confirm (no passphrase).
#
# Recovery: preserve the original Vault until every connection is verified.

#Requires -RunAsAdministrator
param(
  [string]$Repo = (Split-Path -Parent $PSScriptRoot),
  [int]$Port = 8787,
  [switch]$WhatIfOnly,
  # Deliberate, explicit, LOUD: point the SYSTEM task at user/agent-writable repo code
  # (weakens the isolation wall) and leave a persistent marker restart-shield.ps1 surfaces.
  # Default is refusal: an install failure never silently downgrades the wall.
  [switch]$AllowRepoFallback
)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'cloak-paths.ps1')
$taskName = 'CloakService'
$runtimeDir = Get-CloakRuntimeDir
$vaultDir = Get-CloakVaultDir
$appDir = Join-Path $runtimeDir 'app2'
$userDir = Join-Path $env:USERPROFILE '.cloak-mvp'

# Needed for the DPAPI component-token wraps below (not loaded by default in PS 5.1)
Add-Type -AssemblyName System.Security

function New-Hex([int]$bytes) {
  $b = New-Object byte[] $bytes
  $rng = [System.Security.Cryptography.RNGCryptoServiceProvider]::Create()
  $rng.GetBytes($b)
  ($b | ForEach-Object { $_.ToString('x2') }) -join ''
}

Write-Host '=== CredLoop vault isolation setup ==='
Write-Host "Repo: $Repo"

# 0. Pre-flight
if (-not (Get-Command node -ErrorAction SilentlyContinue)) { throw 'node.exe not on PATH' }
$nodeSource = (Get-Command node).Source
Write-Host "Repo: $Repo"

# a dry run exits before ANY side effect. this check used to sit
# after steps 0b-3, which had already stopped the service, unregistered the task, killed
# processes, rewritten the vault ACLs and tokens, and installed the app copy.
if ($WhatIfOnly) {
  Write-Host '[WhatIf] would: stop and unregister the current CloakService task'
  Write-Host '[WhatIf] would: refresh the neutral node runtime and install the SYSTEM-only app copy'
  Write-Host '[WhatIf] would: create the vault dir, set its ACL, write component tokens, mode.json, ownerProfile.json and migrate.key'
  Write-Host '[WhatIf] would: register the SYSTEM service task, grant the owner run-right, register the Shield task, start the service and migrate the vault'
  exit 0
}

# Check the original profile before changing any task or token.
$sourceRegistry = (Test-Path (Join-Path $userDir 'registry.enc')) -or (Test-Path (Join-Path $userDir 'registry.json'))
if ($sourceRegistry) {
  & node (Join-Path $Repo 'scripts\migrate-push.js') --from $userDir --check-only
  if ($LASTEXITCODE -ne 0) { throw 'Cannot migrate all active credentials and routes. Original setup retained.' }
}
# 0b. Stop only the registered service task.
$task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
if ($task) {
  Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
  Write-Host '[=] Removed previous task registration'
}
# 0c. Neutral node runtime: copied AFTER the service is stopped (a running node.exe
#     cannot be overwritten - the previous run's error). If it is somehow still busy,
#     keep the existing copy: it already works.
#     Single source of truth (audit 2026-11-20): C:\ProgramData\Cloak\node.exe - the same
#     path register-service-task.ps1 registers. A CloakRuntime\node.exe twin would drift.
$runtimeNode = Join-Path (Split-Path -Parent (Get-CloakVaultDir)) 'node.exe'
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $runtimeNode) | Out-Null
try {
  Copy-Item $nodeSource $runtimeNode -Force -ErrorAction Stop
  $node = $runtimeNode
  Write-Host "[+] Neutral node runtime: $node (refreshed)"
} catch {
  if (Test-Path $runtimeNode) {
    $node = $runtimeNode
    Write-Host "[=] node.exe busy - keeping the existing runtime copy: $node"
  } else {
    throw
  }
}

# 0d. SYSTEM-only app copy. Fail-closed (audit 2026-11-20): an install failure (including
#     an empty-DACL verify) must NOT re-point the SYSTEM task at the user/agent-writable
#     repo - only an explicit -AllowRepoFallback does that, loudly, with a persistent
#     marker (C:\ProgramData\CloakRuntime\RUNNING-FROM-REPO.txt) that restart-shield.ps1
#     surfaces on every run.
$serviceJs = Join-Path $appDir 'bin\cloak.js'
$serviceWorkDir = $appDir
$repoMarkerPath = Join-Path $runtimeDir 'RUNNING-FROM-REPO.txt'
try {
  & (Join-Path $PSScriptRoot 'install-app-code.ps1') -Repo $Repo -AppDir $appDir -Force | Out-Null
  if (-not (Test-Path -LiteralPath $serviceJs)) { throw 'copy missing cloak.js' }
  Write-Host "[+] SYSTEM-only app copy: $appDir"
} catch {
  if (-not $AllowRepoFallback) {
    throw ("SYSTEM-only app copy install FAILED ($($_.Exception.Message)) and the repo fallback is REFUSED " +
      "(isolation wall stays closed; the previous task registration was already removed in step 0b). " +
      "Repair: fix the install error above and re-run setup-isolation.ps1. If you truly want the service " +
      "on repo code, re-run with -AllowRepoFallback - it writes $repoMarkerPath so the degraded state stays visible.")
  }
  $serviceJs = Join-Path $Repo 'bin\cloak.js'
  $serviceWorkDir = $Repo
  Write-Host "WARNING: SYSTEM-only copy failed ($($_.Exception.Message)); pointing the SYSTEM task at REPO code at your explicit request - the isolation wall is DEGRADED." -ForegroundColor Yellow
  New-Item -ItemType Directory -Force -Path $runtimeDir | Out-Null
  @{ reason = 'setup-isolation -AllowRepoFallback'; repo = $Repo; writtenAt = (Get-Date).ToUniversalTime().ToString('o') } |
    ConvertTo-Json | Set-Content -LiteralPath $repoMarkerPath -Encoding utf8
  Write-Host "WARNING: marker written: $repoMarkerPath (restart-shield.ps1 surfaces it on every run; delete it after repair)." -ForegroundColor Yellow
}

# 1. Vault dir: SYSTEM + Administrators ONLY. Your account (and every agent as you) is denied.
New-Item -ItemType Directory -Force -Path $vaultDir | Out-Null
icacls $vaultDir /inheritance:r | Out-Null
icacls $vaultDir /grant:r 'SYSTEM:(OI)(CI)F' | Out-Null
# Well-known SID form: localized Windows builds can refuse the 'Administrators' name.
icacls $vaultDir /grant:r '*S-1-5-32-544:(OI)(CI)F' | Out-Null
Write-Host "[+] Vault dir ready: $vaultDir (ACL: SYSTEM + Administrators only)"

# 2. Component tokens for user-session components (Security architecture 2.0, approved
#    2026-11-13): the SHIELD and MCP each get their OWN token — two copies each. A plain hex
#    file INSIDE the SYSTEM-only vault dir (the SYSTEM service reads it; your account is
#    denied) and a DPAPI-wrapped json in YOUR user dir (the Shield/MCP processes read it;
#    an agent as you can unwrap it, but each token's scope is tiny). The PAGE token needs no
#    file at all: the service mints it fresh every boot in memory and hands it to the
#    dashboard over loopback (weak by design — CAP is deleted). The old shared client token
#    is retired: its DPAPI file is removed.
$shieldToken = New-Hex 32
$mcpToken = New-Hex 32
New-Item -ItemType Directory -Force -Path $userDir | Out-Null
$gatesDir = Join-Path $vaultDir 'gates'
New-Item -ItemType Directory -Force -Path $gatesDir | Out-Null
foreach ($path in @($gatesDir, (Join-Path $gatesDir 'shield.token'), (Join-Path $gatesDir 'mcp.token'))) {
  $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
  if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Unexpected link in the component token paths.'
  }
}
Set-Content -LiteralPath (Join-Path $gatesDir 'shield.token') -Value $shieldToken -NoNewline
Set-Content -LiteralPath (Join-Path $gatesDir 'mcp.token') -Value $mcpToken -NoNewline
$toWrapS = [System.Text.Encoding]::UTF8.GetBytes($shieldToken)
$wrappedS = [System.Security.Cryptography.ProtectedData]::Protect($toWrapS, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
@{ format = 'dpapi-v1'; payload = [Convert]::ToBase64String($wrappedS) } |
  ConvertTo-Json | Set-Content -Path (Join-Path $userDir 'shield-token.json') -NoNewline
$toWrapM = [System.Text.Encoding]::UTF8.GetBytes($mcpToken)
$wrappedM = [System.Security.Cryptography.ProtectedData]::Protect($toWrapM, $null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
@{ format = 'dpapi-v1'; payload = [Convert]::ToBase64String($wrappedM) } |
  ConvertTo-Json | Set-Content -Path (Join-Path $userDir 'mcp-token.json') -NoNewline
Remove-Item (Join-Path $userDir 'client-token.json') -Force -ErrorAction SilentlyContinue
@{ mode = 'isolated'; serviceUrl = "http://127.0.0.1:$Port"; vaultDir = $vaultDir; isolatedAt = (Get-Date).ToString('o') } |
  ConvertTo-Json | Set-Content -Path (Join-Path $userDir 'mode.json') -NoNewline
# S3 (audit 2026-11-06): record the OWNER profile inside the SYSTEM-only vault dir. The
# SYSTEM service cannot derive the interactive user itself; with this record the app scan
# targets ONLY the owner profile instead of sweeping every C:\Users profile.
@{ ownerProfile = $env:USERPROFILE; userDir = $userDir; writtenBy = 'setup-isolation'; writtenAt = (Get-Date).ToString('o') } |
  ConvertTo-Json | Set-Content -Path (Join-Path $vaultDir 'ownerProfile.json') -NoNewline
Write-Host "[+] Shield + MCP component tokens written (vault-side SYSTEM files + DPAPI user files)"
Write-Host "[+] Old shared client token retired (client-token.json removed - CAP is deleted)"
Write-Host "[+] Owner profile recorded: $env:USERPROFILE (scans are owner-scoped)"

# 3. One-time migration key: written INTO the SYSTEM-only vault dir (your account can never
#    read it there), so the migration endpoint can be called exactly once from this setup.
$migrateKey = New-Hex 32
Set-Content -Path (Join-Path $vaultDir 'migrate.key') -Value $migrateKey -NoNewline

# 4. Register the service task as SYSTEM - no password, starts reliably.
#    S4 (audit 2026-11-06) CLOSED by the scope split (Security architecture 2.0, 2026-11-13):
#    NO token is baked into the task arguments anymore. The service reads the component
#    tokens from SYSTEM-only files inside the vault dir (shield.token / mcp.token — step 2)
#    and mints the per-boot page token in memory. Nothing secret travels in the task XML.
$action = New-ScheduledTaskAction -Execute $node -Argument "`"$serviceJs`" --port $Port --data-dir `"$vaultDir`" --vault-mode isolated" -WorkingDirectory $serviceWorkDir
$trigger = New-ScheduledTaskTrigger -AtStartup
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
# RunLevel Limited (2026-11-18, verified): a NON-elevated caller's /Run on a Highest task
# is refused with "Access is denied"; with Limited it succeeds. SYSTEM's token is never
# UAC-filtered, so Limited costs the service no privilege - the icon starts it without UAC.
# That includes SeTcbPrivilege, SeIncreaseQuotaPrivilege and SeAssignPrimaryTokenPrivilege,
# which the SYSTEM Confirm card launcher needs to reach the interactive session. Keep this
# Limited: raising it reintroduces the UAC prompt on the one-click launch.
Register-ScheduledTask -TaskName $taskName -User 'NT AUTHORITY\SYSTEM' -RunLevel Limited -Action $action -Trigger $trigger -Settings $settings | Out-Null
Write-Host "[+] Registered scheduled task $taskName (at boot, as SYSTEM, limited run level)"

# Owner run-right (2026-11-18): the desktop icon starts this task from a NON-elevated
# session. The read grant (CloakShield's FR) is enough to /Run once the task is Limited -
# the earlier "Access is denied" came from RunLevel Highest, not from this grant.
# Same grant as register-service-task.ps1.
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$sddl = 'D:(A;;0x1f019f;;;BA)(A;;0x1f019f;;;SY)(A;;0x1200a9;;;' + $sid + ')'
$sched = New-Object -ComObject Schedule.Service
$sched.Connect()
$svcTask = $sched.GetFolder('\').GetTask($taskName)
$lastSdError = $null
foreach ($flag in @(0, 16)) {
  try {
    $svcTask.SetSecurityDescriptor($sddl, $flag)
    $lastSdError = $null
    break
  } catch { $lastSdError = $_.Exception.Message }
}
if ($lastSdError) { throw "could not set the task security descriptor: $lastSdError" }
Write-Host "[+] Owner run-right set on $taskName (desktop icon starts it without UAC)"

# 4b. Per-user Shield task: the dashboard Shield toggle is the
#     Shield's MASTER switch. ON runs THIS task, which spawns the Shield in the owner's
#     interactive session (tray icon appears, NO console window); OFF gracefully quits it
#     via the arm/disarm command channel (taskkill only as backup). The ONLOGON trigger
#     also preserves the "Shield at login" behavior. /IT + /RL LIMITED = interactive
#     token, limited run level. Best-effort and non-fatal: the service will write a fresh
#     launcher and re-create the task lazily when the toggle finds it missing.
#     The launcher is a WSCRIPT VBS whose Run(…, 0, False) starts the node Shield DETACHED
#     and WINDOWLESS: a plain task→node chain creates visible consoles (live defect
#     2026-11-08).
$shieldVbsPath = Join-Path $userDir 'shield-launch.vbs'
New-Item -ItemType Directory -Force -Path $userDir | Out-Null
# VBS string literal: every value-side " is written doubled ("" = one quote in the value).
$shieldVbsContent = 'CreateObject("WScript.Shell").Run """' + $node + '"" ""' + (Join-Path $Repo 'bin\cloak.js') + '"" shield", 0, False'
Set-Content -Path $shieldVbsPath -Value $shieldVbsContent -Encoding Unicode
Write-Host "[+] Wrote windowless launcher: $shieldVbsPath"
# Registration through the ScheduledTasks cmdlets, NOT `schtasks /TR` (audit 2026-11-28
# F06-5, measured): schtasks re-splits the /TR text at the first space before storing it, so
# a profile path like C:\Users\John Smith\.cloak-mvp\shield-launch.vbs was registered as
# Command=C:\Users\John + Arguments=Smith\..., and C:\Users\John.exe would shadow it.
# PowerShell hands a spaced path to a native command as ONE argument and strips a wrapping
# quote pair before schtasks sees it, so no /TR spelling reaches schtasks quoted; an escaped
# pair is re-split. The cmdlets keep the executable and the quoted argument apart, which is
# the same shape src/service/shieldTask.js registers (wscript.exe + //nologo "<vbs>"):
# Command has no spaces, the script path is a quoted argument.
$shieldWscript = Join-Path $env:SystemRoot 'System32\wscript.exe'
$shieldAction = New-ScheduledTaskAction -Execute $shieldWscript -Argument ('//nologo "' + $shieldVbsPath + '"')
# $sid is the owner SID resolved above for the service task's run-right; a SID needs no name
# mapping (the same reason shieldTask.js carries one in <UserId>). /IT + /RL LIMITED.
$shieldTrigger = New-ScheduledTaskTrigger -AtLogOn -User $sid
$shieldPrincipal = New-ScheduledTaskPrincipal -UserId $sid -LogonType Interactive -RunLevel Limited
# The service's task XML sets these too: a detached tray process must outlive the 72 h
# default and must start on battery.
$shieldSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
try {
  Register-ScheduledTask -TaskName 'CloakShield' -Action $shieldAction -Trigger $shieldTrigger -Principal $shieldPrincipal -Settings $shieldSettings -Force -ErrorAction Stop | Out-Null
  Write-Host '[+] Registered scheduled task CloakShield (at logon, interactive token, limited)'
} catch {
  Write-Host '[!] CloakShield task registration failed (non-fatal) - the Shield toggle will re-create it:'
  Write-Host "    $($_.Exception.Message)"
}

# 5. Start and wait for health
Start-ScheduledTask -TaskName $taskName
$healthy = $false
for ($i = 0; $i -lt 30; $i++) {
  Start-Sleep -Milliseconds 500
  try { $h = Invoke-RestMethod "http://127.0.0.1:$Port/healthz" -TimeoutSec 2; if ($h.ok) { $healthy = $true; break } } catch {}
}
if (-not $healthy) {
  Write-Host '[!] Service did not become healthy. Diagnostics:'
  $t = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
  if ($t) {
    $n = Get-ScheduledTaskInfo -TaskName $taskName
    Write-Host ("    task state: " + $t.State + "   last result: 0x" + ('{0:X}' -f $n.LastTaskResult))
  }
  $log = Join-Path $vaultDir 'audit\service.log'
  if (Test-Path -LiteralPath $log -PathType Leaf) {
    Write-Host '    Service log available in the vault audit directory.'
  } else {
    Write-Host '    No service log found. Startup may have failed before logging began.'
  }
  throw 'Service did not become healthy - see diagnostics above'
}
Write-Host "[+] Isolated service healthy on http://127.0.0.1:$Port"

# 6. Migrate existing credentials (plaintext crosses loopback ONCE, inside this elevated session).
#    The key rides STDIN into migrate-push.js, never the command line (WMI-readable by
#    same-user processes - audit 2026-11-20).
$migrated = 0
$existing = 0
$migrationFailed = $false
$migrationVerified = $false
$bak = $null
function Get-ActiveCredentialCount {
  $view = Invoke-RestMethod "http://127.0.0.1:$Port/admin/credentials" -Headers @{ authorization = "Bearer $shieldToken" } -TimeoutSec 5 -MaximumRedirection 0
  if ($null -eq $view.credentials) { throw 'Could not verify destination inventory.' }
  return @($view.credentials | Where-Object { $_.status -eq 'active' -and -not $_.decoy }).Count
}
$existing = Get-ActiveCredentialCount
if ($existing -gt 0 -and $sourceRegistry) {
  $migrationFailed = $true
  Write-Warning 'Both Vaults exist. Review them separately before proceeding.'
} elseif ($existing -gt 0) {
  Write-Host "[=] Isolated vault already holds $existing credential(s) - skipping migration."
} elseif ((Test-Path (Join-Path $userDir 'registry.enc')) -or (Test-Path (Join-Path $userDir 'registry.json'))) {
  Write-Host '[*] Migrating existing vault (old registry is encrypted under YOUR DPAPI - this session can read it)...'
  # PS 5.1: merged native stderr (2>&1) with EAP=Stop aborts on the first line - a
  # MIGRATE_FAIL on stderr would kill the setup before the key-revoke decision below.
  $ErrorActionPreference = 'Continue'
  $out = $migrateKey | & node (Join-Path $Repo 'scripts\migrate-push.js') --from $userDir --url "http://127.0.0.1:$Port" --key-stdin 2>&1
  $ErrorActionPreference = 'Stop'
  if ($LASTEXITCODE -eq 0 -and "$out" -match 'MIGRATE_RESULT 200 \{"migrated":(\d+)\}') {
    $migrated = [int]$Matches[1]
    $migrationVerified = (Get-ActiveCredentialCount) -eq $migrated
    $migrationFailed = -not $migrationVerified
  }
  else {
    $migrationFailed = $true
    Write-Warning 'Migration failed. Preserve the source Vault.'
  }
} else {
  Write-Host '[=] No existing encrypted vault found - starting fresh.'
}
# S4: revoke the one-shot migrate key - the service reads it from this file, so removal
# closes the /migrate endpoint permanently (file absent on every later boot -> 410).
# ONLY on success (audit 2026-11-20): a failed migration used to strand the credentials
# forever, because the key was deleted regardless of the result.
$migrateKeyFile = Join-Path $vaultDir 'migrate.key'
if ($migrationFailed) {
  throw 'Migration incomplete. Keep the source Vault and verify the destination before retrying.'
} elseif (Test-Path $migrateKeyFile) {
  Remove-Item $migrateKeyFile -Force
  Write-Host '[+] One-shot migrate key revoked (migrate.key deleted from the vault)'
}

# 7. (removed 2026-11-13, the reveal passphrase factor is dead - reveal
#    protection is the decoy layer or the Shield tray's keyboard-verified dialog)

# 8. Preserve previous recovery copies and keep the source in place on failure.
if ($migrationVerified) {
  $bak = "$userDir.pre-isolation"
  if (Test-Path -LiteralPath $bak) { $bak += '.' + [guid]::NewGuid().ToString('N') }
  Rename-Item -LiteralPath $userDir -NewName (Split-Path -Leaf $bak)
  New-Item -ItemType Directory -Force -Path $userDir | Out-Null
  Copy-Item (Join-Path $bak 'shield-token.json') $userDir -Force -ErrorAction SilentlyContinue
  Copy-Item (Join-Path $bak 'mcp-token.json') $userDir -Force -ErrorAction SilentlyContinue
  Copy-Item (Join-Path $bak 'mode.json') $userDir -Force -ErrorAction SilentlyContinue
  # The windowless Shield launcher lives in the swept dir and the CloakShield task points
  # AT it - restore it or the Shield dies at the next logon (audit 2026-11-20).
  Copy-Item (Join-Path $bak 'shield-launch.vbs') $userDir -Force -ErrorAction SilentlyContinue
  if (-not (Test-Path -LiteralPath $shieldVbsPath)) {
    Set-Content -Path $shieldVbsPath -Value $shieldVbsContent -Encoding Unicode
  }
  if (-not (Test-Path -LiteralPath $shieldVbsPath)) { throw "shield launcher missing after the vault retirement: $shieldVbsPath" }
  Write-Host "[+] Shield launcher restored: $shieldVbsPath"
  Write-Host "[!] Old vault moved to $bak. Keep it private until every connection and recovery path is verified."
}

Write-Host ''
Write-Host '=== Isolation is ON ==='
Write-Host ' - The vault is readable only by SYSTEM (your agents cannot see it at all).'
Write-Host ' - Shield/scan/composer use the metadata-scoped client token over loopback.'
Write-Host ' - Reveal protection: decoy layer (default) or the Shield tray confirm - no passphrase.'
Write-Host " - Migrated credentials: $migrated. Old vault backup: $bak"
Write-Host ' NEXT: node bin\cloak.js doctor   (expect: boundary holds, no FAIL)'

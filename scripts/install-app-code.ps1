# The single implementation of the SYSTEM-only app code install.
# Used by setup-isolation.ps1, register-service-task.ps1, restart-shield.ps1 (-UpdateService),
# and bin/cloak.js (SYSTEM boot).
# Copy FIRST, lock ACLs LAST - removing inheritance before granting SYSTEM/Admins locks
# everyone out of the folder (a bug that took the service down once).
# Audit 2026-11-22: a successful run also stages THIS script into the admin-locked
# CloakRuntime\updater dir and pins its SHA-256 in an admin-owned record, so the next
# restart-shield.ps1 -UpdateService elevates ONLY the staged copy - never repo code
# (scripts\ is user-writable; a same-user rewrite must not reach the elevated step).
# Audit 2026-11-28 (A2): every script the elevated step RUNS is staged there the same way -
# restart-shield.ps1 itself (the update runner, a pure launcher in the repo) and the
# cloak-paths.ps1 resolver it dot-sources - so no elevated execution reads the repo.
# frozen one-UAC update pipeline.
param(
  [Parameter(Mandatory = $true)][string]$Repo,
  [Parameter(Mandatory = $true)][string]$AppDir,
  [switch]$Force
)
$ErrorActionPreference = 'Stop'
$entry = Join-Path $AppDir 'bin\cloak.js'
if ((Test-Path -LiteralPath $entry) -and -not $Force) {
  Write-Host "[=] app copy already installed: $AppDir"
  return
}

# PS 5.1 quirk: a REDIRECTED native stderr line (2>$null) surfaces as an ErrorRecord, and
# $ErrorActionPreference='Stop' turns it into a terminating error - the repair pass died on
# exactly the locked files it exists to fix (audit 2026-11-20). Every native call goes
# through this wrapper: EAP relaxed for the call, the REAL exit code decides loudly.
# -BestEffort leaves the decision to a later authority check (empty-DACL verify, tree check).
function Invoke-Native([string]$FilePath, [string[]]$ArgList, [string]$What, [switch]$BestEffort) {
  $ErrorActionPreference = 'Continue'
  & $FilePath @ArgList 2>$null | Out-Null
  $ErrorActionPreference = 'Stop'
  if (-not $BestEffort -and $LASTEXITCODE -ne 0) { throw "$What failed (exit $LASTEXITCODE)" }
}

# BOM-tolerant git file reader: git never writes a BOM, but an editor that touched the file
# may - strip any BOM before parsing so the commit never gains a stray prefix.
function Read-GitRefText([string]$path) {
  $bytes = [System.IO.File]::ReadAllBytes($path)
  if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
    $bytes = $bytes[3..($bytes.Length - 1)]
  }
  return [System.Text.Encoding]::UTF8.GetString($bytes).Trim()
}

# Resolve the repo's HEAD commit without git on PATH: loose ref, packed-refs entry, detached
# HEAD, or a linked worktree (.git being a "gitdir: <path>" pointer). $null when unreadable.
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

New-Item -ItemType Directory -Force -Path $AppDir | Out-Null
# Take back a half-locked folder from a previous failed install before copying. Best-effort:
# the copy below fails loudly if the ACLs could not be recovered.
Invoke-Native takeown @('/F', $AppDir, '/R', '/D', 'Y') "takeown on $AppDir" -BestEffort
Invoke-Native icacls @($AppDir, '/grant', '*S-1-5-32-544:(OI)(CI)F', '/T') "grant Administrators on $AppDir"

# Remove a tree file-by-file: one locked or ACL-blocked file must not abort the whole
# install mid-copy (hit live 2026-11-18: the running service held bin\cloak-run.js open,
# the abort left a HALF-UPDATED app copy and the service could not boot). Take ownership,
# grant Administrators by SID, delete each item with one retry; a file that survives all
# that is logged AND the caller throws - a surviving tree must never reach the copy step
# (Copy-Item would abort MID-copy instead).
function Remove-TreeResilient([string]$path) {
  if (-not (Test-Path -LiteralPath $path)) { return }
  # Broken ACLs make Get-ChildItem return entries whose FullName is null (hit live
  # 2026-11-18) - so reset the ACL tree first, then delete with cmd's rd as the
  # backstop; PowerShell's pipeline is only for the per-item retry.
  Invoke-Native takeown @('/F', $path, '/R', '/D', 'Y') "takeown on $path" -BestEffort
  Invoke-Native icacls @($path, '/reset', '/T', '/C') "acl reset on $path" -BestEffort
  Invoke-Native icacls @($path, '/grant', '*S-1-5-32-544:(OI)(CI)F', '/T', '/C') "acl grant on $path" -BestEffort
  Get-ChildItem -LiteralPath $path -Recurse -Force -ErrorAction SilentlyContinue | ForEach-Object {
    if ($_.FullName) {
      try {
        Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction Stop
      } catch {
        Start-Sleep -Milliseconds 800
        try {
          Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction Stop
        } catch { Write-Host "[!] could not remove $($_.FullName): $($_.Exception.Message)" }
      }
    }
  }
  try {
    Remove-Item -LiteralPath $path -Recurse -Force -ErrorAction Stop
  } catch {
    Invoke-Native cmd @('/c', 'rd', '/s', '/q', $path) "rd backstop on $path" -BestEffort
  }
  if (Test-Path -LiteralPath $path) {
    throw "could not remove $path - a locked file survived; aborting BEFORE the copy so the app copy never ends up half-updated"
  }
}

foreach ($name in @('bin', 'src', 'scripts', 'test-doubles')) {
  $target = Join-Path $AppDir $name
  Remove-TreeResilient $target
  Copy-Item -LiteralPath (Join-Path $Repo $name) -Destination $target -Recurse -Force
}
Copy-Item -LiteralPath (Join-Path $Repo 'package.json') -Destination (Join-Path $AppDir 'package.json') -Force

# Content verification BEFORE any stamp or ACL work: a half-landed copy must fail the
# install, not look like success. Compare per-file SHA-256 hashes, not count+bytes — a
# same-length malicious edit in the owner-writable repo must not be promoted to SYSTEM.
function Get-TreeHashes([string]$dir) {
  $map = @{}
  foreach ($f in @(Get-ChildItem -LiteralPath $dir -Recurse -Force -File)) {
    $rel = $f.FullName.Substring($dir.Length).TrimStart('\', '/')
    $map[$rel] = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
  }
  return $map
}
foreach ($name in @('bin', 'src', 'scripts', 'test-doubles')) {
  $srcHashes = Get-TreeHashes (Join-Path $Repo $name)
  $dstHashes = Get-TreeHashes (Join-Path $AppDir $name)
  if ($srcHashes.Count -ne $dstHashes.Count) {
    throw "copy verification FAILED for $name`: repo $($srcHashes.Count) files vs installed $($dstHashes.Count) files - the install is incomplete"
  }
  foreach ($rel in $srcHashes.Keys) {
    if (-not $dstHashes.ContainsKey($rel) -or $dstHashes[$rel] -ne $srcHashes[$rel]) {
      throw "copy verification FAILED for $name\$rel - hash mismatch; the install is incomplete or tampered"
    }
  }
}

# Build stamp (security-v2, the version drift notice informs the
# user, never auto-updates): the service compares ITS stamp against the repository's live
# state and the dashboard tells the owner when they differ. Commit may be null (git absent)
# — the drift check then reads the version only.
$stamp = @{ version = $null; commit = $null; installedAt = (Get-Date).ToUniversalTime().ToString('o') }
try { $stamp.version = (Get-Content -Raw (Join-Path $Repo 'package.json') | ConvertFrom-Json).version } catch { $stamp.version = $null }
$stamp.commit = Get-RepoCommit $Repo
$stamp | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $AppDir 'build-stamp.json') -Encoding utf8
# Deploy-repo marker (drift-probe contract, 2026-11-20): names the repo this copy came from.
@{ repo = $Repo } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $AppDir '.deploy-repo') -Encoding utf8
if (-not (Test-Path -LiteralPath $entry)) { throw "app copy missing: $entry" }
# Grant EXPLICIT rights BEFORE removing inheritance - the reverse order locks us out.
Invoke-Native icacls @($AppDir, '/grant', 'SYSTEM:(OI)(CI)F', '/T') "grant SYSTEM on $AppDir"
Invoke-Native icacls @($AppDir, '/grant', '*S-1-5-32-544:(OI)(CI)F', '/T') "grant Administrators on $AppDir"
Invoke-Native icacls @($AppDir, '/inheritance:r', '/T') "remove inheritance on $AppDir"
# Files must carry EXPLICIT ACEs of their own: the (OI)(CI) /T walk reported success but
# left FILES with EMPTY DACLs (hit live 2026-11-19: 49 of 50 files, folders fine), and
# SYSTEM booted into EPERM on bin\cloak.js. Grant each file directly, then fail loudly
# if any file is still blank - a half-locked install must never look like success.
Get-ChildItem -LiteralPath $AppDir -Recurse -Force -File | ForEach-Object {
  Invoke-Native icacls @($_.FullName, '/grant', 'SYSTEM:F', '*S-1-5-32-544:F') "grant file ACL on $($_.FullName)" -BestEffort
}
$blank = 0
Get-ChildItem -LiteralPath $AppDir -Recurse -Force -File | ForEach-Object {
  $acl = Get-Acl -LiteralPath $_.FullName
  if ($acl.Access.Count -eq 0) { $blank++; Write-Host "[!] empty DACL: $($_.FullName)" }
}
if ($blank -gt 0) { throw "install left $blank files with empty DACLs - SYSTEM could not read the app copy" }

# Deploy stamp (drift-probe contract, 2026-11-20): written LAST - only after the copy is
# verified and locked, so a half-install never stamps. Lives OUTSIDE the SYSTEM-only app
# dir with an explicit Users-read grant: the desktop restart script (user context) reads it
# to surface build drift on every click.
$deployStampPath = Join-Path (Split-Path -Parent $AppDir) 'deploy-stamp.json'
@{ commit = $stamp.commit; version = $stamp.version; installedAt = $stamp.installedAt } |
  ConvertTo-Json | Set-Content -LiteralPath $deployStampPath -Encoding utf8
Invoke-Native icacls @($deployStampPath, '/grant', '*S-1-5-32-545:R') "grant Users read on the deploy stamp" -BestEffort

# Stage the update payload for the NEXT update click (audit 2026-11-22). Only a run of the
# REPO copy (elevated setup, first SYSTEM boot, register-service-task) re-stages: a run of
# the staged copy must never refresh itself from repo content - that would launder a
# user-writable file back into the trusted dir. The staged installer installs the CURRENT
# repo tree as hash-verified data either way, so being one commit behind its own code is
# harmless; when this script legitimately changes, re-run it from an admin prompt to restage.
$updaterDir = Join-Path (Split-Path -Parent $AppDir) 'updater'
$stagedSelf = Join-Path $updaterDir 'install-app-code.ps1'
# The update runner and the path resolver it dot-sources (audit 2026-11-28 A2): staged beside
# the payload so the elevated step executes locked files only. Same pin record, four hashes.
$stagedRunner = Join-Path $updaterDir 'restart-shield.ps1'
$stagedRepair = Join-Path $updaterDir 'repair-shield-pairing.ps1'
$stagedPaths = Join-Path $updaterDir 'cloak-paths.ps1'
$pinPath = Join-Path (Split-Path -Parent $AppDir) 'update-payload-pin.json'
if ([string]::Equals($PSCommandPath, $stagedSelf, [System.StringComparison]::OrdinalIgnoreCase)) {
  Write-Host "[=] running from the staged copy - the payload stays pinned: $stagedSelf"
} else {
  New-Item -ItemType Directory -Force -Path $updaterDir | Out-Null
  # A user-owned updater dir or payload left by a prior compromise must not survive: take
  # ownership back and re-lock the ACLs (same recovery pattern as the app copy above).
  Invoke-Native takeown @('/F', $updaterDir, '/R', '/D', 'Y') "takeown on $updaterDir" -BestEffort
  Invoke-Native icacls @($updaterDir, '/reset', '/T', '/C') "acl reset on $updaterDir" -BestEffort
  Invoke-Native icacls @($updaterDir, '/inheritance:r') "remove inheritance on $updaterDir"
  Invoke-Native icacls @($updaterDir, '/grant', 'SYSTEM:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F') "lock updater dir to SYSTEM+Administrators"
  # Remove before copy so the staged file inherits the fresh, locked dir ACL instead of
  # keeping any DACL an earlier file carried; same for the pin record.
  Remove-Item -LiteralPath $stagedSelf -Force -ErrorAction SilentlyContinue
  Copy-Item -LiteralPath $PSCommandPath -Destination $stagedSelf -Force
  Remove-Item -LiteralPath $stagedRunner -Force -ErrorAction SilentlyContinue
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'restart-shield.ps1') -Destination $stagedRunner -Force
  Remove-Item -LiteralPath $stagedPaths -Force -ErrorAction SilentlyContinue
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'cloak-paths.ps1') -Destination $stagedPaths -Force
  if (Test-Path -LiteralPath $stagedRepair) { Remove-Item -LiteralPath $stagedRepair -Force -ErrorAction Stop }
  Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'repair-shield-pairing.ps1') -Destination $stagedRepair -ErrorAction Stop
  Remove-Item -LiteralPath $pinPath -Force -ErrorAction SilentlyContinue
  @{ repairSha256 = (Get-FileHash -LiteralPath $stagedRepair -Algorithm SHA256).Hash
     payload = $stagedSelf; sha256 = (Get-FileHash -LiteralPath $stagedSelf -Algorithm SHA256).Hash
     runner = $stagedRunner; runnerSha256 = (Get-FileHash -LiteralPath $stagedRunner -Algorithm SHA256).Hash
     paths = $stagedPaths; pathsSha256 = (Get-FileHash -LiteralPath $stagedPaths -Algorithm SHA256).Hash
     recordedAt = (Get-Date).ToUniversalTime().ToString('o') } |
    ConvertTo-Json | Set-Content -LiteralPath $pinPath -Encoding utf8
  Invoke-Native icacls @($pinPath, '/inheritance:r') "remove inheritance on the payload pin"
  Invoke-Native icacls @($pinPath, '/grant', 'SYSTEM:F', '*S-1-5-32-544:F') "lock the payload pin to SYSTEM+Administrators"
  Write-Host "[+] update payload staged: $stagedSelf (runner: $stagedRunner; pin: $pinPath)"
}
Write-Host "[+] installed SYSTEM-only app copy: $AppDir (deploy stamp: $deployStampPath)"

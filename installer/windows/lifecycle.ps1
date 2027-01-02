param([Parameter(Mandatory = $true)][ValidateSet('Install', 'Remove')][string]$Action)
$ErrorActionPreference = 'Stop'
# Inno can inherit PowerShell 7 modules incompatible with Windows PowerShell.
$env:PSModulePath = "$PSHOME\Modules"
$payload = Split-Path -Parent $PSScriptRoot
$runtime = 'C:\ProgramData\CloakRuntime'
$vault = 'C:\ProgramData\Cloak\vault'
$modeFile = Join-Path $env:USERPROFILE '.cloak-mvp\mode.json'
$marker = 'HKLM:\Software\Cloak\Installer'
$url = 'http://127.0.0.1:8787'
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value

$deploymentFiles = @('app2', 'updater', 'deploy-stamp.json', 'update-payload-pin.json')
$runtimeNode = Join-Path (Split-Path -Parent $vault) 'node.exe'
$launcher = Join-Path (Split-Path -Parent $modeFile) 'shield-launch.vbs'

function Test-ShieldRunning {
  return [bool](Get-CimInstance Win32_Process -Filter "Name='node.exe'" | Where-Object {
    $_.ExecutablePath -eq $runtimeNode -and $_.CommandLine -match 'cloak\.js"?\s+shield(\s|$)'
  })
}

function Start-CloakShield {
  Start-ScheduledTask -TaskName 'CloakShield' -TaskPath '\'
  for ($i = 0; $i -lt 30; $i++) {
    if (Test-ShieldRunning) { return }
    Start-Sleep -Milliseconds 500
  }
  throw 'Shield did not start.'
}

function Read-Mode {
  if (Test-Path -LiteralPath $modeFile) {
    return Get-Content -LiteralPath $modeFile -Raw | ConvertFrom-Json
  }
}

function Wait-Health([bool]$Expected) {
  for ($i = 0; $i -lt 30; $i++) {
    $up = $false
    try {
      $up = (Invoke-RestMethod "$url/healthz" -TimeoutSec 1 -MaximumRedirection 0).ok -eq $true
    } catch {}
    $listener = @(Get-NetTCPConnection -LocalPort 8787 -State Listen -ErrorAction SilentlyContinue)
    if (!$Expected -and !$listener.Count) { return }
    if ($Expected -and $up -and $listener.Count -eq 1 -and $listener[0].LocalAddress -eq '127.0.0.1') {
      $owner = Get-CimInstance Win32_Process -Filter "ProcessId=$($listener[0].OwningProcess)"
      if ($owner.ExecutablePath -eq $runtimeNode -and $owner.CommandLine.Contains("$runtime\app2\bin\cloak.js")) { return }
      throw 'Unexpected dashboard process.'
    }
    Start-Sleep -Milliseconds 500
  }
  throw 'CredLoop service did not reach the expected state.'
}

function Assert-Owner {
  $installed = Get-ItemProperty -LiteralPath $marker -ErrorAction SilentlyContinue
  $mode = Read-Mode
  if (!$installed -or $installed.OwnerSid -ne $sid -or
      $mode.mode -ne 'isolated' -or $mode.serviceUrl -ne $url -or $mode.vaultDir -ne $vault) {
    throw 'Run maintenance from the original CredLoop Windows account.'
  }
}

function Invoke-DesktopShortcut([ValidateSet('-InstallShortcut', '-RemoveShortcut')][string]$Mode) {
  $script = Join-Path $payload 'scripts\restart-shield.ps1'
  & (Join-Path $PSHOME 'powershell.exe') -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $script $Mode
  if ($LASTEXITCODE -ne 0) { throw "CredLoop desktop shortcut action failed ($Mode)." }
}

function Install-DesktopShortcut {
  try { Invoke-DesktopShortcut '-InstallShortcut' }
  catch { Write-Warning $_.Exception.Message }
}

function Stop-CloakTasks {
  if (Test-ShieldRunning) {
    $sessionToken = (Invoke-RestMethod "$url/session/page-token" -TimeoutSec 5 -MaximumRedirection 0).pageToken
    $null = Invoke-RestMethod "$url/admin/shield/toggle" -MaximumRedirection 0 -Method Post -TimeoutSec 30 -Headers @{ Authorization = "Bearer $sessionToken" } -ContentType 'application/json' -Body '{"on":false}'
    for ($n = 0; $n -lt 30 -and (Test-ShieldRunning); $n++) { Start-Sleep -Milliseconds 300 }
    if (Test-ShieldRunning) { throw 'Shield is still running.' }
  }
  foreach ($task in @('CloakShield', 'CloakService')) {
    $entry = Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction SilentlyContinue
    if ($entry -and $entry.State -eq 'Running') { $entry | Stop-ScheduledTask }
  }
  Wait-Health $false
}

function Assert-Deployment {
  if ((Get-FileHash -LiteralPath $node).Hash -ne (Get-FileHash -LiteralPath $runtimeNode).Hash) {
    throw 'The service runtime differs from the installer.'
  }
  foreach ($file in 'bin\cloak.js','package.json') {
    $source = Join-Path $payload $file
    $installed = Join-Path "$runtime\app2" $file
    if ((Get-FileHash -LiteralPath $source).Hash -ne (Get-FileHash -LiteralPath $installed).Hash) {
      throw 'The service entry or version differs from the installer.'
    }
  }
}

function Repair-MissingMcpPair {
  $dir = Split-Path -Parent $modeFile
  foreach ($name in 'gates\mcp-token.json','mcp-token.json') {
    if (Test-Path -LiteralPath (Join-Path $dir $name) -PathType Leaf) { return }
  }
  & (Join-Path $payload 'scripts\repair-shield-pairing.ps1') -McpOnly
}

function Update-Cloak {
  Assert-Owner
  Wait-Health $true
  Repair-MissingMcpPair
  $restartShield = Test-ShieldRunning
  $entries = $deploymentFiles
  $rollback = Join-Path $runtime ('rollback-' + [guid]::NewGuid().ToString('N'))
  New-Item -ItemType Directory -Path $rollback | Out-Null
  Copy-Item -LiteralPath $launcher -Destination (Join-Path $rollback 'launcher.vbs')
  Copy-Item -LiteralPath $runtimeNode -Destination (Join-Path $rollback 'node.exe')
  $moved = @()
  $deployStarted = $false
  try {
    Stop-CloakTasks
    foreach ($name in $entries) {
      $old = Join-Path $runtime $name
      if (Test-Path -LiteralPath $old) {
        Move-Item -LiteralPath $old -Destination (Join-Path $rollback $name)
        $moved += $name
      }
    }
    $deployStarted = $true
    Copy-Item -LiteralPath $node -Destination $runtimeNode -Force
    $vbs = 'CreateObject("WScript.Shell").Run """' + $runtimeNode + '"" ""' + (Join-Path $payload 'bin\cloak.js') + '"" shield", 0, False'
    Set-Content -LiteralPath $launcher -Value $vbs -Encoding Unicode
    & (Join-Path $payload 'scripts\install-app-code.ps1') -Repo $payload -AppDir (Join-Path $runtime 'app2') -Force
    Assert-Deployment
    Start-ScheduledTask -TaskName 'CloakService' -TaskPath '\'
    Wait-Health $true
    if ($restartShield) { Start-CloakShield }
    Set-ItemProperty -LiteralPath $marker -Name Active -Value $payload
    Install-DesktopShortcut
  } catch {
    if ($deployStarted) {
      Stop-CloakTasks
      Copy-Item -LiteralPath (Join-Path $rollback 'node.exe') -Destination $runtimeNode -Force
      Copy-Item -LiteralPath (Join-Path $rollback 'launcher.vbs') -Destination $launcher -Force
    }
    foreach ($name in $entries) {
      $path = Join-Path $runtime $name
      if ($deployStarted -and (Test-Path -LiteralPath $path)) {
        Move-Item -LiteralPath $path -Destination (Join-Path $rollback ('failed-' + $name))
      }
      if ($moved -contains $name) {
        Move-Item -LiteralPath (Join-Path $rollback $name) -Destination $path
      }
    }
    Start-ScheduledTask -TaskName 'CloakService' -TaskPath '\'
    Wait-Health $true
    if ($restartShield) { Start-CloakShield }
    throw
  }
}

function Assert-NoRuntimeLinks($item) {
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw "Unexpected link in installed runtime: $($item.Name)"
  }
  if ($item.PSIsContainer) {
    foreach ($child in Get-ChildItem -LiteralPath $item.FullName -Force) {
      Assert-NoRuntimeLinks $child
    }
  }
}

function Remove-InstalledRuntime {
  $paths = @($launcher, $runtimeNode)
  if (Test-Path -LiteralPath $runtime) {
    $paths += @($deploymentFiles | ForEach-Object { Join-Path $runtime $_ })
    $paths += @(Get-ChildItem -LiteralPath $runtime -Force -Directory |
      Where-Object Name -Match '^rollback-[0-9a-f]{32}$' | ForEach-Object FullName)
  }
  foreach ($path in $paths) {
    if (Test-Path -LiteralPath $path) {
      $item = Get-Item -LiteralPath $path -Force
      if ($item.PSIsContainer -and $path -in @($launcher, $runtimeNode)) {
        throw "Unexpected directory at installed file: $($item.Name)"
      }
      Assert-NoRuntimeLinks $item
      Remove-Item -LiteralPath $item.FullName -Force -Recurse
    }
  }
  if ((Test-Path -LiteralPath $runtime) -and !(Get-ChildItem -LiteralPath $runtime -Force)) {
    Remove-Item -LiteralPath $runtime
  }
}

function Clear-Installation([switch]$RemoveRuntime) {
  Stop-CloakTasks
  if ($RemoveRuntime) { Invoke-DesktopShortcut '-RemoveShortcut' }
  foreach ($task in @('CloakShield', 'CloakService')) {
    if (Get-ScheduledTask -TaskName $task -TaskPath '\' -ErrorAction SilentlyContinue) {
      Unregister-ScheduledTask -TaskName $task -TaskPath '\' -Confirm:$false
    }
  }
  if ($RemoveRuntime) { Remove-InstalledRuntime }
  foreach ($file in @($modeFile, $marker)) {
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
  }
}

function Register-Install {
  New-Item -Path $marker -Force | Out-Null
  Set-ItemProperty -LiteralPath 'HKLM:\Software\Cloak' -Name VaultOwner -Value $sid
  Set-ItemProperty -LiteralPath $marker -Name Active -Value $payload
  Set-ItemProperty -LiteralPath $marker -Name OwnerSid -Value $sid
}

function Initialize-Isolation {
  $env:Path = (Split-Path -Parent $node) + ';' + $env:Path
  & (Join-Path $payload 'scripts\setup-isolation.ps1') -Repo $payload -Port 8787
}

function Install-Cloak {
  try {
    Register-Install
    Initialize-Isolation
    Repair-MissingMcpPair
    Assert-Deployment
    Wait-Health $true
    Start-CloakShield
    Install-DesktopShortcut
  } catch {
    Clear-Installation
    throw
  }
}

try {
  foreach ($name in @('CLOAK_RUNTIME_DIR', 'CLOAK_VAULT_DIR', 'CLOAK_DATA_DIR')) {
    [Environment]::SetEnvironmentVariable($name, $null, 'Process')
  }
  foreach ($dir in @($runtime, (Split-Path -Parent $vault), $vault, (Split-Path -Parent $modeFile), $launcher, $runtimeNode)) {
    if ((Test-Path -LiteralPath $dir) -and ((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      throw 'Unexpected link in installation paths.'
    }
  }
  $session = (Get-Process -Id $PID).SessionId
  $shells = @(Get-CimInstance Win32_Process -Filter "Name='explorer.exe' AND SessionId=$session")
  $interactiveOwners = @($shells | ForEach-Object { (Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid).Sid })
  if ($interactiveOwners -notcontains $sid) {
    throw 'Start CredLoop Setup from the desktop of the Windows account that will use CredLoop.'
  }
  if ($Action -eq 'Install') {
    $node = & (Join-Path $PSScriptRoot 'check-node.ps1')
    if (Test-Path -LiteralPath $marker) {
      if ((Get-ItemProperty -LiteralPath $marker).RestoreCompleted -eq 1) {
        throw 'Finish removing the previous CredLoop installation before installing again.'
      }
      Update-Cloak
    }
    else {
      if ((Read-Mode) -or (Get-ScheduledTask -TaskName 'CloakService','CloakShield' -ErrorAction SilentlyContinue) -or
          (Get-NetTCPConnection -LocalPort 8787 -State Listen -ErrorAction SilentlyContinue)) {
        throw 'Existing CredLoop setup or port conflict. Review it before installing.'
      }
      if (Test-Path -LiteralPath $vault) {
        $ownerFile = Join-Path $vault 'ownerProfile.json'
        if (((Test-Path -LiteralPath $ownerFile) -and (Get-Content -LiteralPath $ownerFile -Raw | ConvertFrom-Json).ownerProfile -ne $env:USERPROFILE) -or
            (Get-ItemProperty -LiteralPath 'HKLM:\Software\Cloak' -ErrorAction SilentlyContinue).VaultOwner -ne $sid) {
          throw 'Existing Vault ownership could not be verified.'
        }
      }
      $profileDir = Split-Path -Parent $modeFile
      foreach ($legacy in 'registry.json','registry.enc','client-token.json') {
        if (Test-Path -LiteralPath (Join-Path $profileDir $legacy)) { throw 'Review the existing standalone setup first.' }
      }
      Install-Cloak
    }
  } else {
    $installed = Get-ItemProperty -LiteralPath $marker
    if ($installed.OwnerSid -ne $sid) { throw 'Run removal from the original CredLoop Windows account.' }
    if ($installed.RestoreCompleted -ne 1) {
      Assert-Owner
      Wait-Health $true
      $remove = @'
const {prepareRemoval} = require('./bin/cloak-setup');
prepareRemoval('http://127.0.0.1:8787', {confirm: async () => true})
  .then(ok => { process.exitCode = ok ? 0 : 1; });
'@
      Push-Location -LiteralPath $payload
      try { & $runtimeNode -e $remove } finally { Pop-Location }
      if ($LASTEXITCODE -ne 0) { throw 'Some consumer connections could not be restored.' }
      Set-ItemProperty -LiteralPath $marker -Name RestoreCompleted -Value 1
    }
    Clear-Installation -RemoveRuntime
  }
  exit 0
} catch {
  Write-Host $_.Exception.Message
  exit 1
}

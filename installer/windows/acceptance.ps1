#Requires -RunAsAdministrator
param(
  [Parameter(Mandatory=$true)][string]$First,
  [Parameter(Mandatory=$true)][string]$Next,
  [Parameter(Mandatory=$true)][switch]$DisposableGuest
)
$ErrorActionPreference = 'Stop'
$machine = Get-CimInstance Win32_ComputerSystem
if (!$DisposableGuest -or $machine.Model -notmatch 'Virtual Machine|VMware|VirtualBox|QEMU|KVM' -or
    !$([Environment]::Is64BitProcess)) { throw 'Use a new disposable Windows x64 VM only.' }
$marker = 'HKLM:\Software\Cloak\Installer'
$homeA = Join-Path $env:LOCALAPPDATA 'hermes'
$homeB = Join-Path $env:USERPROFILE '.zcode'
foreach ($dir in @($marker,$homeA,$homeB,"$env:USERPROFILE\.cloak-mvp",'C:\ProgramData\Cloak','C:\ProgramData\CloakRuntime',"$env:ProgramFiles\Cloak")) {
  if (Test-Path -LiteralPath $dir) { throw 'Guest is not clean.' }
}
if (!(Test-Path -LiteralPath "$env:ProgramFiles\nodejs\node.exe")) { throw 'Install Node.js 22+ for x64 in Program Files before this acceptance run.' }
if ((Get-NetTCPConnection -State Listen -LocalPort 8787 -ErrorAction SilentlyContinue) -or
    (Get-ScheduledTask -TaskName CloakService,CloakShield -ErrorAction SilentlyContinue)) { throw 'Unexpected existing software.' }
foreach ($path in @($First,$Next)) {
  if ((Get-FileHash -LiteralPath $path).Hash -ne ((Get-Content -LiteralPath "$path.sha256" -Raw) -split '\s+')[0]) { throw 'Invalid checksum.' }
}
function Install-Preview($path) {
  $manifest = Join-Path (Get-Item -LiteralPath $path).DirectoryName 'payload.sha256'
  $process = Start-Process -FilePath $path -ArgumentList '/VERYSILENT','/NORESTART','/SUPPRESSMSGBOXES' -Wait -PassThru -WindowStyle Hidden
  if ($process.ExitCode -ne 0) { throw "Setup failed $($process.ExitCode)" }
  $active = (Get-ItemProperty -LiteralPath $marker).Active
  if ((Split-Path -Leaf $active) -ne (Get-FileHash -LiteralPath $manifest).Hash) { throw 'Wrong payload.' }
  foreach ($row in Get-Content -LiteralPath $manifest) {
    $digest,$name = $row -split '  ',2
    if ((Get-FileHash -LiteralPath (Join-Path $active $name)).Hash -ne $digest) { throw 'Installed file differs.' }
  }
  if ((Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8787/' -MaximumRedirection 0).StatusCode -ne 200) { throw 'Dashboard failed.' }
  return $active
}
$old = Install-Preview $First
Write-Output 'PASS initial install and local dashboard'
New-Item -ItemType Directory -Path $homeA,"$homeB\v2" | Out-Null
$envFile = Join-Path $homeA '.env'
$yaml = Join-Path $homeA 'config.yaml'
$custom = Join-Path $homeB 'v2\provider_config.json'
$key = 'sk-or-v1-' + ('8' * 64)
Set-Content -LiteralPath $envFile -Value "OPENROUTER_API_KEY=$key" -Encoding ascii
Set-Content -LiteralPath $yaml -Value "providers:\n  openrouter:\n    key_env: OPENROUTER_API_KEY".Replace('\n',[Environment]::NewLine) -Encoding ascii
Set-Content -LiteralPath "$homeA\models_dev_cache.json" -Value '{"openrouter":{"id":"openrouter","api":"https://openrouter.ai/api/v1","models":{}}}' -Encoding ascii
Set-Content -LiteralPath $custom -Value '{"providers":{}}' -Encoding ascii
function Invoke-Fixture($app,$step) {
  Push-Location -LiteralPath $app
  try {
    & "C:\ProgramData\Cloak\node.exe" "$PSScriptRoot\fixture.cjs" $step --disposable-guest
    if ($LASTEXITCODE) { throw 'Guest binding check failed.' }
  } finally { Pop-Location }
}
Invoke-Fixture $old seed
$before = (Get-FileHash -LiteralPath $envFile,$yaml,$custom).Hash
$new = Install-Preview $Next
if ($new -eq $old) { throw 'Use two distinct payloads.' }
if (Compare-Object $before (Get-FileHash -LiteralPath $envFile,$yaml,$custom).Hash -SyncWindow 0) { throw 'Update changed consumer files.' }
Invoke-Fixture $new verify
Write-Output 'PASS upgrade retained two references'
$vaultOwner = 'C:\ProgramData\Cloak\vault\ownerProfile.json'
$ownerHash = (Get-FileHash -LiteralPath $vaultOwner).Hash
$recovery = Join-Path $homeA 'cloak-recovery.bak'
Set-Content -LiteralPath $recovery -Value 'synthetic recovery copy' -Encoding ascii
$recoveryHash = (Get-FileHash -LiteralPath $recovery).Hash
$uninstall = @(Get-ChildItem "$env:ProgramFiles\Cloak\unins*.exe")
if ($uninstall.Count -ne 1) { throw 'Expected one uninstaller.' }
Write-Output 'Confirm the interactive restoration prompt for the guest fixtures.'
$p = Start-Process -FilePath $uninstall[0].FullName -Wait -PassThru
if ($p.ExitCode -ne 0 -or (Test-Path $marker) -or !(Test-Path 'C:\ProgramData\Cloak\vault') -or
    (Get-ScheduledTask -TaskName CloakService,CloakShield -ErrorAction SilentlyContinue) -or
    (Get-NetTCPConnection -State Listen -LocalPort 8787 -ErrorAction SilentlyContinue)) { throw 'Removal incomplete.' }
if ((Get-Content $envFile) -ne "OPENROUTER_API_KEY=$key" -or (Get-Content $yaml -Raw) -match '127\.0\.0\.1|CLOAK_REF_') { throw 'Hermes restoration failed.' }
$providers = (Get-Content $custom -Raw | ConvertFrom-Json).providers.PSObject.Properties
$slots = @($providers | ForEach-Object Value)
if ($slots.Count -ne 1 -or $slots[0].options.apiKey -ne $key -or $slots[0].options.baseURL -ne 'https://openrouter.ai/api/v1') { throw 'ZCode restoration failed.' }
$originalYaml = "providers:\n  openrouter:\n    key_env: OPENROUTER_API_KEY".Replace('\n',[Environment]::NewLine)
if ((Get-Content -LiteralPath $yaml -Raw).TrimEnd() -cne $originalYaml -or
    (Get-Content -LiteralPath "$homeA\models_dev_cache.json" -Raw | ConvertFrom-Json).openrouter.api -cne 'https://openrouter.ai/api/v1') {
  throw 'Hermes original endpoint configuration differs.'
}
foreach ($path in @('C:\ProgramData\CloakRuntime', 'C:\ProgramData\Cloak\node.exe',
    "$env:USERPROFILE\.cloak-mvp\shield-launch.vbs", "$env:ProgramFiles\Cloak")) {
  if (Test-Path -LiteralPath $path) { throw "Installed runtime survived: $path" }
}
if ((Get-FileHash -LiteralPath $vaultOwner).Hash -ne $ownerHash -or
    (Get-FileHash -LiteralPath $recovery).Hash -ne $recoveryHash) { throw 'Recovery data changed.' }
Write-Output 'PASS removal, two restored slots, clean runtime and retained recovery data'

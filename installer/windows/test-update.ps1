$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot 'lifecycle.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($source,[ref]$null,[ref]$null)
$fn = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Update-Cloak'}, $true)
. ([scriptblock]::Create($fn.Extent.Text))
function Assert-Owner {}
function Repair-MissingMcpPair { $state.checked = $true }
function Assert-Deployment {}
function Stop-CloakTasks { $state.running = $false }
function Start-ScheduledTask { param($TaskName,$TaskPath) $state.running = $true }
function Wait-Health {
  if ($fault -eq 'health' -and (Get-Content $runtimeNode) -eq 'new') { throw 'health' }
}
function Test-ShieldRunning { return $fault -ne 'off' }
function Start-CloakShield { if ($fault -eq 'shield' -and (Get-Content $runtimeNode) -eq 'new') { throw 'shield' }; $state.shield = $true }
function Set-ItemProperty { param($LiteralPath,$Name,$Value) $state.active = $Value }
function Install-DesktopShortcut { $state.shortcut = $payload }
$deploymentFiles = @('app2', 'updater', 'deploy-stamp.json', 'update-payload-pin.json')
foreach ($fault in 'none','deploy','health','shield','off') {
  $state = @{running=$true;shield=$false;active='old'}
  $root = Join-Path ([IO.Path]::GetTempPath()) ('cloak-rollback-' + [guid]::NewGuid())
  $runtime = Join-Path $root 'runtime'
  $runtimeNode = Join-Path $root 'node.exe'
  $node = Join-Path $root 'next.exe'
  $launcher = Join-Path $root 'launcher.vbs'
  $payload = Join-Path $root 'payload'
  $marker = 'fixture'
  New-Item -Type Directory -Path "$payload\scripts","$runtime\app2" -Force | Out-Null
  Set-Content $node new
  foreach ($file in $runtimeNode,$launcher,"$runtime\app2\version","$runtime\update-payload-pin.json","$root\vault") { Set-Content $file old }
  @"
param(`$Repo,`$AppDir,[switch]`$Force)
New-Item -Type Directory -Path `$AppDir | Out-Null
Set-Content "`$AppDir\version" new
if (`$fault -eq 'deploy') { throw 'deploy' }
"@ | Set-Content "$payload\scripts\install-app-code.ps1"
  $failure = ''
  try { Update-Cloak } catch { $failure = $_.Exception.Message }
  if (!$state.checked) { throw 'Update skipped MCP check' }
  $expected = if ($fault -in 'none','off') {'new'} else {'old'}
  if (($fault -in 'none','off' -and $failure) -or ($fault -notin 'none','off' -and $failure -ne $fault)) { throw "Unexpected failure $failure" }
  if (($expected -eq 'new' -and $state.shortcut -ne $payload) -or
      ($expected -eq 'old' -and $state.shortcut)) { throw "Wrong shortcut target after $fault" }
  if (!$state.running -or ($state.shield -ne ($fault -ne 'off')) -or (Get-Content $runtimeNode) -ne $expected -or (Get-Content "$runtime\app2\version") -ne $expected -or (Get-Content "$root\vault") -ne 'old') { throw "Inconsistent runtime after $fault" }
  if ($fault -notin 'none','off' -and ((Get-Content $launcher) -ne 'old' -or (Get-Content "$runtime\update-payload-pin.json") -ne 'old')) { throw 'Rollback incomplete' }
  Write-Output "PASS $fault"
}


$install = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Install-Cloak'}, $true)
if (!$install) { throw 'Fresh install recovery missing' }
. ([scriptblock]::Create($install.Extent.Text))
function New-ItemProperty { throw 'Unexpected registry write' }
function Register-Install { $state.registered = $true }
function Clear-Installation { $state.registered = $false; $state.running = $false }
function Initialize-Isolation { $state.running = $true; if ($fault -eq 'setup') { throw 'setup' } }
function Wait-Health { if ($fault -eq 'health') { throw 'health' } }
function Start-CloakShield { if ($fault -eq 'shield') { throw 'shield' } }
foreach ($fault in 'none','setup','health','shield') {
  $state = @{running=$false;registered=$false}
  $failure = ''
  try { Install-Cloak; if (!$state.checked) { throw 'Install skipped MCP check' } } catch { $failure = $_.Exception.Message }
  if (($fault -eq 'none' -and $failure) -or ($fault -ne 'none' -and $failure -ne $fault)) { throw "Unexpected failure $failure" }
  if ($state.running -ne ($fault -eq 'none') -or $state.registered -ne $state.running) { throw "Partial setup after $fault" }
  if (($fault -eq 'none' -and $state.shortcut -ne $payload) -or
      ($fault -ne 'none' -and $state.shortcut)) { throw "Wrong shortcut target after install $fault" }
  Write-Output "PASS install $fault"
}

$verify = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-Deployment'}, $true)
if (!$verify) { throw 'Deployment verification missing' }
. ([scriptblock]::Create($verify.Extent.Text))
foreach ($dir in $payload,"$runtime\app2") {
  New-Item -Type Directory -Path "$dir\bin" -Force | Out-Null
  Set-Content "$dir\bin\cloak.js" 'entry'
  Set-Content "$dir\package.json" '{}'
}
Assert-Deployment
foreach ($target in $runtimeNode,"$runtime\app2\bin\cloak.js","$runtime\app2\package.json") {
  $original = [IO.File]::ReadAllBytes($target)
  Set-Content $target 'wrong'
  $refused = $false
  try { Assert-Deployment } catch { $refused = $true }
  if (!$refused) { throw 'Mismatched deployment accepted' }
  [IO.File]::WriteAllBytes($target,$original)
}
Write-Output 'PASS deployment checks'


$cleanup = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Remove-InstalledRuntime'}, $true)
if (!$cleanup) { throw 'Runtime cleanup missing' }
$noLinks = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Assert-NoRuntimeLinks'}, $true)
. ([scriptblock]::Create($noLinks.Extent.Text))
. ([scriptblock]::Create($cleanup.Extent.Text))
$runtime = Join-Path $root 'cleanup-runtime'
$launcher = Join-Path $root 'shield-launch.vbs'
$runtimeNode = Join-Path $root 'node.exe'
$rollback = Join-Path $runtime 'rollback-0123456789abcdef0123456789abcdef'

New-Item -ItemType Directory -Path "$runtime\app2","$runtime\updater",$rollback | Out-Null
$keep = @("$root\vault","$root\recovery.bak","$runtime\rollback-not-an-installer-directory")
foreach ($path in ($keep + @($launcher,$runtimeNode,"$runtime\deploy-stamp.json","$runtime\update-payload-pin.json","$rollback\node.exe"))) {
  Set-Content -LiteralPath $path -Value 'fixture'
}
Remove-InstalledRuntime
Remove-InstalledRuntime
foreach ($path in @($launcher,$runtimeNode,"$runtime\app2","$runtime\updater","$runtime\deploy-stamp.json","$runtime\update-payload-pin.json",$rollback)) {
  if (Test-Path -LiteralPath $path) { throw 'Runtime file survived' }
}
foreach ($path in $keep) {
  if ((Get-Content -LiteralPath $path) -ne 'fixture') { throw 'Recovery or unrecognized file changed' }
}
Write-Output 'PASS uninstall runtime cleanup and retention'

$clear = $ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Clear-Installation'}, $true)
. ([scriptblock]::Create($clear.Extent.Text))
function Get-ScheduledTask {}
function Invoke-DesktopShortcut($Mode) { $state.shortcutMode = $Mode }
$modeFile = Join-Path $root 'mode.json'
$marker = Join-Path $root 'install-marker'
Clear-Installation
if ($state.shortcutMode) { throw 'Failed-install cleanup touched the shortcut' }
Clear-Installation -RemoveRuntime
if ($state.shortcutMode -ne '-RemoveShortcut') { throw 'Uninstall did not remove the shortcut' }
Write-Output 'PASS uninstall shortcut cleanup'

# Exercise the actual repair and DPAPI wrapping on synthetic data only.
Add-Type -AssemblyName System.Security
$repair = Join-Path $PSScriptRoot '..\..\scripts\repair-shield-pairing.ps1'
$tree = [Management.Automation.Language.Parser]::ParseFile($repair,[ref]$null,[ref]$null)
foreach ($name in 'Restore-McpPair','Write-NewPairFile') {
  $body = $tree.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name}, $true)
  . ([scriptblock]::Create($body.Extent.Text))
}
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('credloop-pair-' + [guid]::NewGuid())
$fakeVault = Join-Path $fixture 'vault'
$profileDir = Join-Path $fixture 'user'
New-Item -ItemType Directory -Path "$fakeVault\gates","$profileDir\gates" | Out-Null
$target = Join-Path $profileDir 'mcp-token.json'
Set-Content "$fakeVault\mcp.token" ('a' * 64)
foreach ($digit in 'a','b') {
  if ($digit -eq 'b') { Set-Content "$fakeVault\gates\mcp.token" ('b' * 64) }
  Restore-McpPair $fakeVault $profileDir
  $pair = Get-Content -Raw $target | ConvertFrom-Json
  $bytes = [Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($pair.payload),$null,'CurrentUser')
  if ($pair.format -ne 'dpapi-v1' -or [Text.Encoding]::UTF8.GetString($bytes) -cne ($digit * 64)) { throw 'Wrong MCP pairing' }
  Restore-McpPair $fakeVault $profileDir
  if ((Get-Content -Raw $target | ConvertFrom-Json).payload -cne $pair.payload) { throw 'Existing pairing overwritten' }
  Remove-Item -LiteralPath $target
}
Set-Content "$fakeVault\gates\mcp.token" 'invalid'
try { Restore-McpPair $fakeVault $profileDir; throw 'Accepted invalid token' } catch { if ($_.Exception.Message -ne 'Invalid MCP pairing data.') { throw } }
Set-Content "$profileDir\gates\mcp-token.json" 'existing'
Restore-McpPair $fakeVault $profileDir
if (Test-Path $target) { throw 'Unexpected duplicate pairing' }
Write-Output 'PASS MCP repair, modern and legacy paths, DPAPI, invalid input and non-overwrite'

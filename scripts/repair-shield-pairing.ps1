#Requires -RunAsAdministrator
# Restore missing Shield pairing only. Run as the original desktop owner.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$action = (Get-ScheduledTask -TaskName 'CloakService' -TaskPath '\').Actions
if ($action.Count -ne 1 -or $action.Arguments -notmatch '--port (\d+) --data-dir "([^"]+)" --vault-mode isolated(?:\s|$)') {
  throw 'Expected the installed isolated CloakService task.'
}
$port = [int]$Matches[1]
$vault = $Matches[2]
$userDir = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.cloak-mvp'
$owner = Get-Content -Raw -LiteralPath (Join-Path $vault 'ownerProfile.json') | ConvertFrom-Json
if ($owner.userDir -ne $userDir -or $port -lt 1 -or $port -gt 65535) {
  throw 'Verify the original Cloak owner and service port before pairing.'
}
if (Test-Path -LiteralPath (Join-Path $userDir 'shield.pid')) {
  throw 'Quit Shield from the tray before repairing its pairing.'
}
if (Test-Path -LiteralPath (Join-Path $userDir 'gates')) {
  throw 'Existing gates directory. Check the current pairing first.'
}
$marker = Join-Path $userDir 'mode.json'
$target = Join-Path $userDir 'shield-token.json'
if ((Test-Path -LiteralPath $marker) -or (Test-Path -LiteralPath $target)) {
  throw 'Pairing files already present. No changes made.'
}
$source = Join-Path $vault 'gates\shield.token'
if (!(Test-Path -LiteralPath $source)) { $source = Join-Path $vault 'shield.token' }
$token = [IO.File]::ReadAllText($source).Trim()
if ($token -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid Shield pairing data.' }
$wrapped = [Security.Cryptography.ProtectedData]::Protect([Text.Encoding]::UTF8.GetBytes($token), $null, 'CurrentUser')
$pair = @{ format='dpapi-v1'; payload=[Convert]::ToBase64String($wrapped) }
$mode = @{ mode='isolated'; serviceUrl="http://127.0.0.1:$port"; vaultDir=$vault; isolatedAt=(Get-Date).ToString('o') }
function Write-NewPairFile($file, $data) {
  $bytes = [Text.Encoding]::UTF8.GetBytes(($data | ConvertTo-Json -Compress))
  $stream = [IO.File]::Open($file, 'CreateNew', 'Write', 'None')
  try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
}
Write-NewPairFile $target $pair
try { Write-NewPairFile $marker $mode } catch { Remove-Item -LiteralPath $target; throw }
Write-Host 'Shield pairing restored. Start Shield and copy a key again. Local keys were not moved.'

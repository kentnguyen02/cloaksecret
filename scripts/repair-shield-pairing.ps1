#Requires -RunAsAdministrator
# Restore missing component files as the original desktop owner.
param([switch]$McpOnly)
function Write-NewPairFile($file, $data) {
  $bytes = [Text.Encoding]::UTF8.GetBytes(($data | ConvertTo-Json -Compress))
  $stream = [IO.File]::Open($file, 'CreateNew', 'Write', 'None')
  try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
}

function Restore-McpPair($vault, $userDir) {
  foreach ($name in 'gates\mcp-token.json','mcp-token.json') {
    $existing = Join-Path $userDir $name
    if (Test-Path -LiteralPath $existing -PathType Leaf) { return }
  }
  $source = Join-Path $vault 'gates\mcp.token'
  if (!(Test-Path -LiteralPath $source)) { $source = Join-Path $vault 'mcp.token' }
  $value = [IO.File]::ReadAllText($source).Trim()
  if ($value -cnotmatch '^[a-f0-9]{64}$') { throw 'Invalid MCP pairing data.' }
  $bytes = [Text.Encoding]::UTF8.GetBytes($value)
  $cipher = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, 'CurrentUser')
  $plain = [Security.Cryptography.ProtectedData]::Unprotect($cipher, $null, 'CurrentUser')
  if ([Text.Encoding]::UTF8.GetString($plain) -cne $value) { throw 'MCP wrapping failed.' }
  Write-NewPairFile (Join-Path $userDir 'mcp-token.json') @{format='dpapi-v1'; payload=[Convert]::ToBase64String($cipher)}
}

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$action = @((Get-ScheduledTask -TaskName 'CloakService' -TaskPath '\').Actions)
if ($action.Count -ne 1 -or $action[0].Arguments -notmatch '--port (\d+) --data-dir "([^"]+)" --vault-mode isolated(?:\s|$)') {
  throw 'Expected the installed isolated CloakService task.'
}
$port = [int]$Matches[1]
$vault = $Matches[2]
$userDir = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.cloak-mvp'
if ($vault -ne 'C:\ProgramData\Cloak\vault') { throw 'Unexpected isolated vault path.' }
foreach ($dir in $vault, $userDir, (Join-Path $vault 'gates'), (Join-Path $userDir 'gates')) {
  if ((Test-Path -LiteralPath $dir) -and ((Get-Item -LiteralPath $dir -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Unexpected link in pairing paths.'
  }
}
$owner = Get-Content -Raw -LiteralPath (Join-Path $vault 'ownerProfile.json') | ConvertFrom-Json
if ($owner.userDir -ne $userDir -or $port -lt 1 -or $port -gt 65535) {
  throw 'Verify the original CredLoop owner and service port before pairing.'
}
if ($McpOnly) {
  $current = Get-Content -Raw -LiteralPath (Join-Path $userDir 'mode.json') | ConvertFrom-Json
  if ($current.mode -ne 'isolated' -or $current.vaultDir -ne $vault -or $current.serviceUrl -ne "http://127.0.0.1:$port") {
    throw 'Isolated pairing does not match the installed task.'
  }
  Restore-McpPair $vault $userDir
  return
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
$mode = @{ mcpPaired=$true; mode='isolated'; serviceUrl="http://127.0.0.1:$port"; vaultDir=$vault; isolatedAt=(Get-Date).ToString('o') }
Restore-McpPair $vault $userDir
Write-NewPairFile $target $pair
try { Write-NewPairFile $marker $mode } catch { Remove-Item -LiteralPath $target; throw }
Write-Host 'Shield pairing restored. Start Shield and copy a key again. Local keys were not moved.'

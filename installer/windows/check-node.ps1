$ErrorActionPreference = 'Stop'
$root = [Environment]::GetFolderPath('ProgramFiles')
$dir = Join-Path $root 'nodejs'
$node = Join-Path $dir 'node.exe'
foreach ($path in @($root, $dir, $node)) {
  $item = Get-Item -LiteralPath $path -Force
  if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw 'Install Node.js in the standard Program Files location.'
  }
}
if (!(Test-Path -LiteralPath $node -PathType Leaf)) { throw 'Node.js 22 or later is required.' }
$version = & $node --version
$versionExit = $LASTEXITCODE
$parsedVersion = [regex]::Match([string]$version, '^v([0-9]+)\.[0-9]+\.[0-9]+$')
if ($versionExit -ne 0 -or !$parsedVersion.Success -or [int]$parsedVersion.Groups[1].Value -lt 22) {
  throw 'Node.js 22 or later is required.'
}
$arch = & $node -p process.arch
if ($LASTEXITCODE -ne 0 -or $arch -ne 'x64') { throw 'Windows x64 Node.js is required.' }
$node

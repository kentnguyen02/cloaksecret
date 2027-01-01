param([string]$Compiler = (Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Inno Setup 6\ISCC.exe'))
$ErrorActionPreference = 'Stop'
if (!(Test-Path $Compiler)) { throw 'Inno Setup 6 required.' }
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$ico = [IO.File]::ReadAllBytes((Join-Path $root 'assets/cloak-shield.ico'))
$png = [IO.File]::ReadAllBytes((Join-Path $root 'src/composer/credloop.png'))
$matched = $false
for ($i = 0; $i -lt [BitConverter]::ToUInt16($ico, 4); $i++) {
  $entry = 6 + 16 * $i
  $length = [BitConverter]::ToInt32($ico, $entry + 8)
  $offset = [BitConverter]::ToInt32($ico, $entry + 12)
  if ($length -eq $png.Length -and [Convert]::ToBase64String($ico, $offset, $length) -ceq [Convert]::ToBase64String($png)) {
    $matched = $true
  }
}
if (!$matched) { throw 'Regenerate the shortcut icon from the CredLoop favicon.' }
& "$PSScriptRoot/build.ps1" -Compiler $Compiler -Output dist/windows-preview
$exe = 'dist/windows-preview/CredLoop-Setup-x64.exe'
if ((Get-FileHash $exe).Hash -ne ((Get-Content "$exe.sha256") -split '  ')[0]) { throw 'Checksum mismatch' }
$version = (Get-Content package.json -Raw | ConvertFrom-Json).version
if ((Get-Item $exe).VersionInfo.ProductVersion.Trim() -ne $version) { throw 'Installer version mismatch' }

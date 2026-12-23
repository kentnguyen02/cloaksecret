param([string]$Compiler = (Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Inno Setup 6\ISCC.exe'))
$ErrorActionPreference = 'Stop'
if (!(Test-Path $Compiler)) { throw 'Inno Setup 6 required.' }
& "$PSScriptRoot/build.ps1" -Compiler $Compiler -Output dist/windows-preview
$exe = 'dist/windows-preview/Cloak-Setup-x64.exe'
if ((Get-FileHash $exe).Hash -ne ((Get-Content "$exe.sha256") -split '  ')[0]) { throw 'Checksum mismatch' }
$version = (Get-Content package.json -Raw | ConvertFrom-Json).version
if ((Get-Item $exe).VersionInfo.ProductVersion.Trim() -ne $version) { throw 'Installer version mismatch' }

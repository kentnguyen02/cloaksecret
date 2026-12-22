param(
  [Parameter(Mandatory = $true)][string]$Compiler,
  [Parameter(Mandatory = $true)][string]$Output
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$version = (Get-Content -LiteralPath (Join-Path $repo 'package.json') -Raw | ConvertFrom-Json).version
$compilerPath = (Resolve-Path -LiteralPath $Compiler).Path
$outDir = (New-Item -ItemType Directory -Path $Output -Force).FullName
$work = Join-Path ([IO.Path]::GetTempPath()) ('cloak-build-' + [guid]::NewGuid().ToString('N'))
$payload = New-Item -ItemType Directory -Path (Join-Path $work 'payload') -Force
$files = @(& git -C $repo ls-files -- bin src skills/cloak-agent skills/cloak-setup test-doubles assets/cloak-shield.ico package.json LICENSE SECURITY.md PRIVACY.md SUPPORT.md scripts/cloak-paths.ps1 scripts/install-app-code.ps1 scripts/migrate-push.js scripts/restart-shield.ps1 scripts/setup-isolation.ps1 scripts/register-service-task.ps1 scripts/repair-shield-pairing.ps1)
if ($LASTEXITCODE -ne 0 -or !$files.Count) { throw 'Could not enumerate the source payload.' }
foreach ($file in $files) {
  if ($file -notmatch '\.(js|mjs|cjs|css|html|svg|ico|png|json|md|ps1|cs|vbs|cmd|woff2|txt)$|^LICENSE$' -or
      $file -match '(?i)(^|/)(\.|private|secrets?\.|registry\.(json|enc)|.*\.bak\.)' -or
      ((Get-Item -LiteralPath (Join-Path $repo $file)).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw "Unexpected payload entry $file"
  }
  $to = Join-Path $payload.FullName $file
  New-Item -ItemType Directory -Path (Split-Path -Parent $to) -Force | Out-Null
  Copy-Item -LiteralPath (Join-Path $repo $file) -Destination $to
}
New-Item -ItemType Directory -Path (Join-Path $payload.FullName 'installer') | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'lifecycle.ps1'),(Join-Path $PSScriptRoot 'check-node.ps1') -Destination (Join-Path $payload.FullName 'installer')
$manifest = Get-ChildItem -LiteralPath $payload.FullName -Recurse -File | Sort-Object FullName | ForEach-Object {
  (Get-FileHash -LiteralPath $_.FullName).Hash + '  ' + $_.FullName.Substring($payload.FullName.Length + 1)
}
$list = Join-Path $outDir 'payload.sha256'
Set-Content -LiteralPath $list -Value $manifest -Encoding utf8
$id = (Get-FileHash -LiteralPath $list).Hash
& $compilerPath "/DBuildId=$id" "/DPayload=$($payload.FullName)" "/DVersion=$version" "/O$outDir" (Join-Path $PSScriptRoot 'cloak.iss')
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup failed to build the installer.' }
$exe = Join-Path $outDir 'Cloak-Setup-x64.exe'
$hash = (Get-FileHash -LiteralPath $exe).Hash.ToLowerInvariant()
Set-Content -LiteralPath ($exe + '.sha256') -Encoding ascii -Value "$hash  Cloak-Setup-x64.exe"

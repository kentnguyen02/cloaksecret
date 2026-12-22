# Tray-runtime probe (spawned once per Shield boot by psRuntime.js): can THIS PowerShell
# compile helper.ps1's embedded C# AND build the confirm card's XAML on both themes?
# Exit 0 = yes, use this runtime for the tray. Non-zero = no, the resolver drops to the
# 5.1 floor (powershell.exe), which Windows itself guarantees. The probe compiles the
# REAL helper source so its verdict can never drift from what the tray will actually do.
# Runs only on pwsh (the resolver never probes 5.1 — it is the fallback, not a candidate).
param([Parameter(Mandatory = $true)][string]$HelperPath)
$ErrorActionPreference = 'Stop'

$src = Get-Content -Raw -LiteralPath $HelperPath
$start = $src.IndexOf('$cs = @''')
if ($start -lt 0) { throw "no C# here-string found in $HelperPath" }
$startIdx = $src.IndexOf("@'", $start) + 2
$endMatch = [regex]::Match($src.Substring($startIdx), "(?m)^'@\s*\r?$")
if (-not $endMatch.Success) { throw 'here-string terminator not found' }
$cs = $src.Substring($startIdx, $endMatch.Index)

# Compile, two-step (mirrors helper.ps1's own branch exactly):
#   step 1: no references — pwsh on .NET 8/9 references every assembly loaded in the session
#           (helper.ps1 loads WinForms + Drawing + WPF before compiling; this probe must
#           load them itself).
#   step 2: explicit list — pwsh on .NET 10 replaced the defaults with a fixed baseline
#           that omits WinForms/WPF entirely; core assemblies go by simple name, the WPF
#           stack and the WinForms facade chain resolve ONLY by file path (probed
#           2026-11-16 — simple names and full names both fail CS0234 there). The C# avoids
#           the `lock` keyword for exactly this reason: .NET 10's explicit-list compile
#           cannot bind the compiler-required Monitor members (CS0656).
try {
  Add-Type -AssemblyName System.Windows.Forms, System.Drawing, PresentationFramework, PresentationCore, WindowsBase, System.Xaml -ErrorAction Stop
  $t = Add-Type -TypeDefinition $cs -PassThru -ErrorAction Stop
} catch {
  $rtDir = Split-Path ([object].Assembly.Location)
  $t = Add-Type -ReferencedAssemblies @('System.Private.CoreLib','System.Runtime','System.Collections','System.Linq','netstandard','System.Console','System.Text.Encoding.Extensions','System.Threading.Thread','System.ComponentModel.Primitives','System.ComponentModel.TypeConverter','System.Drawing.Primitives','System.Drawing.Common','System.Windows.Forms','System.Windows.Forms.Primitives','System.Drawing','System.Threading','System.Diagnostics.Process',"$rtDir\PresentationFramework.dll","$rtDir\PresentationCore.dll","$rtDir\WindowsBase.dll","$rtDir\System.Xaml.dll","$rtDir\System.Private.Windows.GdiPlus.dll","$rtDir\System.Private.Windows.Core.dll") -TypeDefinition $cs -PassThru
}

$hostType = $t | Where-Object { $_ -is [type] -and $_.Name -eq 'CloakShieldHost' }
if (-not $hostType) { throw 'CloakShieldHost missing from the compiled assembly' }

# Behavior smoke test (no window pops): build the confirm card's XAML via reflection and
# parse it on BOTH themes with this runtime's XamlReader — WPF included in the verdict.
$m = $hostType.GetMethod('BuildConfirmXaml', [System.Reflection.BindingFlags]'Static,NonPublic,Public')
if (-not $m) { throw 'BuildConfirmXaml missing from CloakShieldHost' }
foreach ($dark in $true, $false) {
  $x = $m.Invoke($null, @($dark))
  if ($x -match '@') { throw "unreplaced token left in the $(if ($dark) { 'dark' }) XAML" }
  [void][System.Windows.Markup.XamlReader]::Parse($x)
}
exit 0

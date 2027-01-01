# make-icons.ps1 - cut the brand .ico from the dashboard favicon (zero deps, .NET only).
#
# Input : src/composer/credloop.png
# Output: assets/cloak-shield.ico           (16, 24, 32, 48, 64, 128, 256)
#
# Small sizes are stored as classic 32bpp DIBs (bottom-up BGRA + AND mask), the
# two large ones as embedded PNGs - the most compatible mix for Windows Explorer.
# Runs on Windows PowerShell 5.1 and PowerShell 7+.

param()
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent $PSScriptRoot
$masterPath = Join-Path $root 'src\composer\credloop.png'
$outPath = Join-Path $root 'assets\cloak-shield.ico'
$sizes = @(16, 24, 32, 48, 64, 128, 256)

if (-not (Test-Path -LiteralPath $masterPath)) { throw "master not found: $masterPath" }
$master = New-Object System.Drawing.Bitmap($masterPath)

function New-Resized([System.Drawing.Bitmap]$src, [int]$size) {
  $bmp = New-Object System.Drawing.Bitmap $size, $size
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
  $g.DrawImage($src, 0, 0, $size, $size)
  $g.Dispose()
  return $bmp
}

function New-PngBlob([System.Drawing.Bitmap]$bmp) {
  $ms = New-Object System.IO.MemoryStream
  $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
  return ,$ms.ToArray()
}

function New-DibBlob([System.Drawing.Bitmap]$bmp) {
  # 32bpp BI_RGB DIB: BITMAPINFOHEADER + bottom-up BGRA rows + empty AND mask
  # (the AND mask is all zeros - alpha carries the transparency).
  $size = $bmp.Width
  $rect = New-Object System.Drawing.Rectangle 0, 0, $size, $size
  $data = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
  try {
    $stride = $data.Stride
    $all = New-Object byte[] ($stride * $size)
    [System.Runtime.InteropServices.Marshal]::Copy($data.Scan0, $all, 0, $all.Length)
    $maskStride = [int]([Math]::Ceiling($size / 32.0) * 4)
    $xorLen = $size * 4 * $size
    $maskLen = $maskStride * $size
    $dib = New-Object byte[] (40 + $xorLen + $maskLen)
    [BitConverter]::GetBytes([int]40).CopyTo($dib, 0)            # biSize
    [BitConverter]::GetBytes([int]$size).CopyTo($dib, 4)         # biWidth
    [BitConverter]::GetBytes([int]($size * 2)).CopyTo($dib, 8)   # biHeight (XOR + mask)
    [BitConverter]::GetBytes([uint16]1).CopyTo($dib, 12)         # biPlanes
    [BitConverter]::GetBytes([uint16]32).CopyTo($dib, 14)        # biBitCount
    [BitConverter]::GetBytes([int]$xorLen).CopyTo($dib, 20)      # biSizeImage
    for ($y = 0; $y -lt $size; $y++) {
      $srcRow = $y * $stride
      $dstRow = ($size - 1 - $y) * $size * 4
      [Array]::Copy($all, $srcRow, $dib, 40 + $dstRow, $size * 4)
    }
    return ,$dib
  } finally {
    $bmp.UnlockBits($data)
  }
}

$entries = @()
foreach ($s in $sizes) {
  $bmp = New-Resized $master $s
  if ($s -eq $master.Width -and $s -eq $master.Height) { $blob = [IO.File]::ReadAllBytes($masterPath) }
  elseif ($s -ge 128) { $blob = New-PngBlob $bmp } else { $blob = New-DibBlob $bmp }
  $bmp.Dispose()
  $entries += ,@($s, $blob)
}

$ms = New-Object System.IO.MemoryStream
$bw = New-Object System.IO.BinaryWriter($ms)
$bw.Write([uint16]0)                  # reserved
$bw.Write([uint16]1)                  # type: icon
$bw.Write([uint16]$entries.Count)     # image count
$offset = 6 + 16 * $entries.Count
foreach ($e in $entries) {
  $size = [int]$e[0]
  $dim = $size
  if ($size -ge 256) { $dim = 0 }     # 256 is stored as 0 in the entry
  $bw.Write([byte]$dim)
  $bw.Write([byte]$dim)
  $bw.Write([byte]0)                  # color count (0 for 32bpp)
  $bw.Write([byte]0)                  # reserved
  $bw.Write([uint16]1)                # planes
  $bw.Write([uint16]32)               # bit count
  $bw.Write([uint32]$e[1].Length)
  $bw.Write([uint32]$offset)
  $offset += $e[1].Length
}
foreach ($e in $entries) { $bw.Write([byte[]]$e[1]) }
$bw.Flush()
[System.IO.File]::WriteAllBytes($outPath, $ms.ToArray())
$bw.Dispose()
$ms.Dispose()
$master.Dispose()

Write-Host "written: $outPath ($((Get-Item $outPath).Length) bytes)"
foreach ($s in $sizes) {
  $icon = New-Object System.Drawing.Icon($outPath, $s, $s)
  Write-Host ("  {0,3}px -> loads {1}x{2}" -f $s, $icon.Width, $icon.Height)
  $icon.Dispose()
}

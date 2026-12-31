'use strict';

// path A icons (owner ruling 2026-11-27): an app's logo comes from its own machine at scan time, no network,
// no crafted art. cached as icons/<id>.png, a .miss marker for an icon-less CLI that is never retried.
// WU-7 (cleanse 2026-11-27): extraction runs OFF the request path, jobs write files only and never an apps row.

const fs = require('node:fs');
const path = require('node:path');
const { windowsPowerShell } = require('../cloak-core/psRuntime');
const { spawn } = require('node:child_process');

// the extractor travels inside the service bundle (owner order 2026-11-27), never read from the app copy
// a partial deploy may not carry.
const PS_SCRIPT = "# Path A icon extraction (owner ruling 2026-11-27): an app's logo comes from the app's\n# OWN machine — its Start-Menu shortcut or install-dir exe supplies the associated icon.\n# No network, no crafted art. Writes one PNG (or nothing when the app carries no icon).\n#\n# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File extract-app-icon.ps1 -Name \"Hermes\" -Out \"C:\\...\\icons\\hermes.png\"\nparam(\n  [Parameter(Mandatory = $true)][string]$Name,\n  [Parameter(Mandatory = $true)][string]$Out,\n  [string]$Bins = ''\n)\n$ErrorActionPreference = 'SilentlyContinue'\nAdd-Type -AssemblyName System.Drawing\n\n# Words of the app name (3+ chars) — every word must appear in the shortcut/dir name so\n# \"Claude Code\" never grabs Claude Desktop's icon.\n$words = @($Name -split '\\s+' | Where-Object { $_.Length -ge 3 })\n\n$targets = New-Object System.Collections.Generic.List[string]\n\n# 1) Start-Menu shortcuts of EVERY user profile (the service may run as SYSTEM).\n$menuRoots = @(\n  \"$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\"\n) + @(Get-ChildItem 'C:\\Users' -Directory -ErrorAction SilentlyContinue |\n  ForEach-Object { Join-Path $_.FullName 'AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs' })\n\n$shell = New-Object -ComObject WScript.Shell\nforeach ($root in $menuRoots) {\n  if (-not (Test-Path $root)) { continue }\n  Get-ChildItem $root -Recurse -Filter *.lnk -ErrorAction SilentlyContinue | ForEach-Object {\n    $lname = $_.BaseName\n    $hit = $true\n    foreach ($w in $words) { if ($lname -notmatch [regex]::Escape($w)) { $hit = $false; break } }\n    if ($hit) {\n      $t = $shell.CreateShortcut($_.FullName).TargetPath\n      if ($t -and (Test-Path $t) -and [System.IO.Path]::GetExtension($t) -ieq '.exe') { $targets.Add($t) }\n    }\n  }\n}\n\n# 2) Install dirs under %LocalAppData%\\Programs of every user profile (Electron apps).\nforeach ($u in (Get-ChildItem 'C:\\Users' -Directory -ErrorAction SilentlyContinue)) {\n  $prog = Join-Path $u.FullName 'AppData\\Local\\Programs'\n  if (-not (Test-Path $prog)) { continue }\n  Get-ChildItem $prog -Directory -ErrorAction SilentlyContinue | ForEach-Object {\n    $dname = $_.Name\n    $hit = $true\n    foreach ($w in $words) { if ($dname -notmatch [regex]::Escape($w)) { $hit = $false; break } }\n    if ($hit) {\n      Get-ChildItem $_.FullName -Filter *.exe -ErrorAction SilentlyContinue |\n        Sort-Object Length -Descending | Select-Object -First 2 | ForEach-Object { $targets.Add($_.FullName) }\n    }\n  }\n}\n\n# 3) The app's OWN resolved executable (Path A extension 2026-11-27): the icon travels\n# inside the binary. No word-match here — the bin name IS the app's identity. Path\n# resolution only (Get-Command never executes the binary).\nif ($targets.Count -eq 0 -and $Bins) {\n  foreach ($b in ($Bins -split ',' | Where-Object { $_ -match '^[A-Za-z0-9._-]{1,64}$' })) {\n    $cmd = Get-Command $b -ErrorAction SilentlyContinue | Select-Object -First 1\n    if ($cmd -and $cmd.Source -and [System.IO.Path]::GetExtension($cmd.Source) -ieq '.exe') { $targets.Add($cmd.Source) }\n  }\n}\n\nforeach ($exe in $targets) {\n  try {\n    $ico = [System.Drawing.Icon]::ExtractAssociatedIcon($exe)\n    if (-not $ico) { continue }\n    $bmp = $ico.ToBitmap()\n    if ($bmp) {\n      $dir = Split-Path -Parent $Out\n      if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }\n      $bmp.Save($Out, [System.Drawing.Imaging.ImageFormat]::Png)\n      Write-Output \"ok\"\n      exit 0\n    }\n  } catch { }\n}\n# Candidates existed but every extraction failed (context/permission issue): that is\r\n# NOT \"the app has no icon\" — report error so the resolver retries next scan.\r\nif ($targets.Count -gt 0) { Write-Output \"error\"; exit 2 }\r\nWrite-Output \"missing\"\r\nexit 1\n";

const PNG_ID = /^[a-z0-9][a-z0-9-]{0,63}$/;
const MAX_ICON_BYTES = 512 * 1024; // cached PNG bound (F04-8), a real 256px icon is ~10 KB
const MAX_SPAWN_MS = 45000;     // per-job kill budget (was the sync block ceiling)
const MAX_ENQUEUE_PER_SCAN = 3; // bounded work started per scan
const MAX_QUEUE = 24;           // backlog cap across scans

function iconFile(dataDir, id) {
  return path.join(dataDir, 'icons', `${id}.png`);
}

function missFile(dataDir, id) {
  return path.join(dataDir, 'icons', `${id}.miss`);
}

function pngToDataUri(file) {
  try {
    // F04-8: bound the read. an oversize cache entry reads as "no cached icon" and is re-extracted.
    if (fs.statSync(file).size > MAX_ICON_BYTES) return null;
    const buf = fs.readFileSync(file);
    if (!buf.length) return null;
    return `data:image/png;base64,${buf.toString('base64')}`;
  } catch { return null; }
}

// ---- background extraction queue (WU-7) -------------------------------------------

const queue = [];        // pending jobs { id, name, out, scriptDir, run }
const queuedIds = new Set(); // ids with a job queued or running (no double work)
const scriptWritten = new Set(); // scriptDirs whose helper script is on disk this process
let idle = null;         // resolves when the queue drains; null when nothing runs

function ensureScript(scriptDir) {
  if (scriptWritten.has(scriptDir)) return true;
  try {
    fs.mkdirSync(scriptDir, { recursive: true });
    fs.writeFileSync(path.join(scriptDir, '_extract-app-icon.ps1'), PS_SCRIPT);
    scriptWritten.add(scriptDir);
    return true;
  } catch { return false; }
}

// resolves 'ok' | 'missing' | 'error'. async since WU-7, never called on the request path.
function defaultRunPs(scriptDir, name, out, spawnImpl, bins) {
  const spawnFn = spawnImpl || spawn;
  return new Promise((resolve) => {
    if (!ensureScript(scriptDir)) return resolve('error');
    let child;
    try {
      child = spawnFn(windowsPowerShell, [
        '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', path.join(scriptDir, '_extract-app-icon.ps1'), '-Name', name, '-Out', out,
        '-Bins', Array.isArray(bins) ? bins.join(',') : '',
      ], { windowsHide: true });
    } catch { return resolve('error'); }
    let text = '';
    let settled = false;
    const done = (verdict) => {
      if (settled) return;
      settled = true;
      clearTimeout(killTimer);
      resolve(verdict);
    };
    const killTimer = setTimeout(() => { try { child.kill(); } catch { /* gone */ } done('error'); }, MAX_SPAWN_MS);
    if (killTimer.unref) killTimer.unref();
    if (child.stdout && child.stdout.on) child.stdout.on('data', (d) => { text += d; });
    child.on('error', () => done('error'));
    child.on('close', () => {
      if (/^ok/m.test(text)) return done('ok');
      if (/error/i.test(text)) return done('error');
      return done('missing');
    });
    if (child.unref) child.unref();
  });
}

/** File effects of one finished extraction. The job never touches any apps array. */
function applyVerdict(res, job) {
  if (res === 'missing') {
    // the extractor found no shortcut or exe: the app carries no icon, never retry.
    try {
      fs.mkdirSync(path.join(job.dataDir, 'icons'), { recursive: true });
      fs.writeFileSync(missFile(job.dataDir, job.id), '');
    } catch { /* marker is best-effort */ }
  }
  // 'ok' already wrote the PNG. 'error' marks NOTHING, so a broken first attempt never costs an app its logo.
}

async function drainQueue() {
  while (queue.length > 0) {
    const job = queue.shift();
    let res;
    try { res = await job.run(job.scriptDir, job.name, job.out, job.bins); } catch { res = 'error'; }
    queuedIds.delete(job.id);
    applyVerdict(res, job);
  }
}

function scheduleDrain() {
  if (idle) return;
  idle = new Promise((resolve) => {
    setImmediate(async () => {
      try { await drainQueue(); } catch { /* drainQueue never throws */ }
      idle = null;
      resolve();
    });
    // the scheduler stays referenced; the child and its kill timer are unref'd inside defaultRunPs.
  });
}

function iconQueueIdle() {
  return idle || Promise.resolve();
}

function resolveAppIcons(dataDir, apps, deps) {
  if (!dataDir) return 0;
  const iconsDir = path.join(dataDir, 'icons');
  // one-time migration: older resolvers marked apps icon-less on any failure, so drop every .miss and
  // re-derive under the wider source search.
  const stamp = path.join(iconsDir, '.resolver-v3');
  try {
    if (!fs.existsSync(stamp)) {
      fs.mkdirSync(iconsDir, { recursive: true });
      for (const f of fs.readdirSync(iconsDir)) if (f.endsWith('.miss')) { try { fs.unlinkSync(path.join(iconsDir, f)); } catch { /* gone */ } }
      fs.writeFileSync(stamp, '');
    }
  } catch { /* migration is best-effort */ }
  const run = (deps && deps.runPs)
    ? deps.runPs
    : (scriptDir, name, out, bins) => defaultRunPs(scriptDir, name, out, deps && deps.spawn, bins);
  let enqueued = 0;
  for (const app of apps || []) {
    if (!app || app.missing || !app.id || !PNG_ID.test(app.id)) continue;
    if (app.icon) continue;
    const cached = pngToDataUri(iconFile(dataDir, app.id));
    if (cached) { app.icon = cached; continue; }
    if (fs.existsSync(missFile(dataDir, app.id))) continue;
    if (enqueued >= MAX_ENQUEUE_PER_SCAN || queue.length >= MAX_QUEUE) continue;
    if (queuedIds.has(app.id)) continue;
    const bins = (Array.isArray(app.bins) ? app.bins : [])
      .filter((b) => typeof b === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(b))
      .slice(0, 4);
    queuedIds.add(app.id);
    queue.push({ id: app.id, name: app.name || app.id, dataDir, out: iconFile(dataDir, app.id), scriptDir: dataDir, run, bins });
    enqueued += 1;
    scheduleDrain();
  }
  return enqueued;
}

module.exports = { resolveAppIcons, iconFile, missFile, iconQueueIdle };

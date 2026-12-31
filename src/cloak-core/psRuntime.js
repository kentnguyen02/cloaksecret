'use strict';

// powershell resolver: pwsh 7+ when installed, else the inboxed 5.1.
// resolved once per process so a machine never mixes interpreters.

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

let cached = null;
let trayProbeCache = undefined;

function systemPath(root, fallback, ...parts) {
  const base = /^[a-z]:[\\/]/i.test(root || '') ? root : fallback;
  return path.win32.join(base, ...parts);
}

const windowsPowerShell = systemPath(process.env.SystemRoot, 'C:\\Windows',
  'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');

function psLiteral(value) {
  return "'" + String(value).replace(/'/g, "''") + "'";
}

function resolvePowerShell() {
  if (cached) return cached;
  const exe = systemPath(process.env.ProgramFiles, 'C:\\Program Files', 'PowerShell', '7', 'pwsh.exe');
  try {
    if (fs.statSync(exe).isFile()) cached = { exe, version: 'pwsh' };
  } catch { /* use inbox Windows PowerShell */ }
  return cached ||= { exe: windowsPowerShell, version: 'winps' };
}

function canCompileWinForms(exe) {
  const probe = path.join(__dirname, 'psProbe.ps1');
  const helper = path.join(__dirname, '..', 'shield', 'helper.ps1');
  const res = spawnSync(exe, ['-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', probe, helper],
    { timeout: 60000, windowsHide: true });
  return res.status === 0;
}

// tray runtime: pwsh only when the compile probe passes, else the 5.1 floor.
function resolveTrayRuntime() {
  if (trayProbeCache !== undefined) return trayProbeCache;
  const ps = resolvePowerShell();
  if (ps.version !== 'pwsh') { trayProbeCache = { ...ps }; return trayProbeCache; }
  const canCompile = canCompileWinForms(ps.exe);
  trayProbeCache = canCompile ? { exe: ps.exe, version: 'pwsh', probed: true } : { exe: windowsPowerShell, version: 'winps', probed: true };
  return trayProbeCache;
}

module.exports = { windowsPowerShell, psLiteral, resolvePowerShell, resolveTrayRuntime };

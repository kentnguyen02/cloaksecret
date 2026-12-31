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

function isFile(file) {
  try { return fs.statSync(file).isFile(); } catch { return false; }
}

// User-selected runtimes are only for a non-elevated interactive user.
function allowsUserRuntime() {
  if (process.platform !== 'win32') return false;
  const whoami = systemPath(process.env.SystemRoot, 'C:\\Windows', 'System32', 'whoami.exe');
  const res = spawnSync(whoami, ['/groups', '/fo', 'csv', '/nh'],
    { encoding: 'utf8', timeout: 3000, windowsHide: true });
  return res.status === 0 && /"S-1-16-(?:8192|8448)"/.test(res.stdout);
}

function portableRuntime(file) {
  const win = path.win32;
  if (!/^[a-z]:[\\/]/i.test(file) || win.basename(file).toLowerCase() !== 'pwsh.exe') return null;
  try {
    const exe = fs.realpathSync(file);
    const dir = win.dirname(exe);
    if (!/^[a-z]:[\\/]/i.test(exe) || win.basename(exe).toLowerCase() !== 'pwsh.exe' ||
        dir.toLowerCase() === process.cwd().toLowerCase()) return null;
    // Check the portable layout without running a candidate to identify it.
    if (isFile(exe) && isFile(win.join(dir, 'pwsh.dll')) && isFile(win.join(dir, 'pwsh.runtimeconfig.json'))) {
      return { exe, version: 'pwsh' };
    }
  } catch { /* unavailable PATH entry */ }
  return null;
}

function resolvePowerShell() {
  if (cached) return cached;
  const exe = systemPath(process.env.ProgramFiles, 'C:\\Program Files', 'PowerShell', '7', 'pwsh.exe');
  const installed = isFile(exe);
  const override = process.env.CLOAK_PWSH;
  if ((override || !installed) && allowsUserRuntime()) {
    if (override) cached = portableRuntime(override);
    if (!cached && !installed) {
      for (const entry of (process.env.PATH || '').split(';')) {
        const dir = entry.trim().replace(/^"(.*)"$/, '$1');
        if (!/^[a-z]:[\\/]/i.test(dir)) continue;
        cached = portableRuntime(path.win32.join(dir, 'pwsh.exe'));
        if (cached) break;
      }
    }
  }
  if (!cached && installed) cached = { exe, version: 'pwsh' };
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

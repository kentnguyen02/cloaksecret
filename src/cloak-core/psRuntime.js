'use strict';

// powershell resolver: pwsh 7+ when installed, else the inboxed 5.1.
// resolved once per process so a machine never mixes interpreters.

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

let cached = null;
let trayProbeCache = undefined;

function resolvePowerShell() {
  if (cached) return cached;
  try {
    const override = process.env.CLOAK_PWSH;
    if (override && fs.existsSync(override)) {
      cached = { exe: override, version: 'pwsh' };
      return cached;
    }
    const probe = spawnSync('where.exe', ['pwsh'], { timeout: 5000, windowsHide: true });
    const hit = (probe.stdout || '').toString().split(/\r?\n/).map(s => s.trim()).find(Boolean);
    if (hit && fs.existsSync(hit)) {
      cached = { exe: hit, version: 'pwsh' };
      return cached;
    }
    const programFiles = process.env.ProgramFiles || 'C:\\Program Files';
    if (fs.existsSync(path.join(programFiles, 'PowerShell', '7', 'pwsh.exe'))) {
      cached = { exe: path.join(programFiles, 'PowerShell', '7', 'pwsh.exe'), version: 'pwsh' };
      return cached;
    }
  } catch { /* fall through to the floor */ }
  cached = { exe: 'powershell.exe', version: 'winps' };
  return cached;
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
  trayProbeCache = canCompile ? { exe: ps.exe, version: 'pwsh', probed: true } : { exe: 'powershell.exe', version: 'winps', probed: true };
  return trayProbeCache;
}

module.exports = { resolvePowerShell, resolveTrayRuntime };

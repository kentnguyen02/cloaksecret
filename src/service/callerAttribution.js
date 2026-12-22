'use strict';

const path = require('node:path');
const { execFile } = require('node:child_process');
const { POWERSHELL } = require('./identity');

function attributeConsumer(fact, apps) {
  const unknown = reason => ({ state: 'unknown', reason });
  if (!fact?.pid) return unknown('socket-owner-unavailable');
  if (fact.pid !== fact.socketPid) return unknown('socket-owner-changed');
  if (!Number.isFinite(fact.startedAt) || fact.startedAt > fact.observedAt) return unknown('process-changed');
  if (!fact.image) return unknown('process-unavailable');
  const normalize = value => path.win32.normalize(value).toLowerCase();
  const image = normalize(fact.image);
  const base = path.win32.basename(image).replace(/\.exe$/i, '');
  if (/^(node|nodejs|python[\d.]*|pythonw|bun|deno|electron|java|dotnet|powershell|pwsh|cmd|sh|bash)$/.test(base)) return unknown('shared-runtime');
  const matches = new Map();
  for (const app of apps || []) {
    if (!app.root || app.needsApproval) continue;
    const names = [...new Set([app.id, app.name, ...(app.bins || [])].filter(name => typeof name === 'string' && name !== '.' && name !== '..' && !name.includes(':') && path.win32.basename(name) === name))];
    const dirs = [path.win32.join(app.root, '.local', 'bin'), path.win32.join(app.root, '.bun', 'bin')];
    for (const name of names) {
      dirs.push(path.win32.join(app.root, 'AppData', 'Local', 'Programs', name), path.win32.join(app.root, 'AppData', 'Local', name),
        path.win32.join(app.root, 'AppData', 'Local', name, 'bin'));
      if (process.env.ProgramFiles) dirs.push(path.win32.join(process.env.ProgramFiles, name));
    }
    if (dirs.some(dir => names.some(name => [name, `${name}.exe`].some(file => normalize(path.win32.join(dir, file)) === image)))) matches.set(app.id, app);
  }
  if (matches.size !== 1) return unknown(matches.size ? 'ambiguous-executable' : 'executable-not-mapped');
  const app = [...matches.values()][0];
  return { state: 'verified', appId: app.id, appName: app.name, evidence: 'direct-socket-executable' };
}

function readProcess(pid) {
  if (process.platform !== 'win32' || !Number.isSafeInteger(pid) || pid <= 0) return Promise.resolve(null);
  return new Promise(resolve => execFile(POWERSHELL, ['-NoProfile', '-NonInteractive', '-Command',
    `$p = Get-CimInstance Win32_Process -Filter "ProcessId = ${pid}" -ErrorAction SilentlyContinue; if ($p) { [pscustomobject]@{image=$p.ExecutablePath;startedAt=$p.CreationDate.ToUniversalTime().ToString('o')} | ConvertTo-Json -Compress }`,
  ], { windowsHide: true, timeout: 2000 }, (error, stdout) => {
    if (error) return resolve(null);
    try { const result = JSON.parse(stdout); resolve({ image: result.image, startedAt: Date.parse(result.startedAt) }); }
    catch { resolve(null); }
  }));
}

function createCallerAttribution({ readOwner, readProcess: inspect = readProcess, now = Date.now }) {
  return async (socket, apps) => {
    const observedAt = now();
    const tuple = { remoteAddress: socket.remoteAddress, remotePort: socket.remotePort, localAddress: socket.localAddress, localPort: socket.localPort };
    try {
      const pid = await readOwner(tuple);
      if (!pid) return { state: 'unknown', reason: 'socket-owner-unavailable' };
      const process = await inspect(pid);
      const socketPid = await readOwner(tuple);
      return attributeConsumer({ pid, socketPid, image: process?.image, startedAt: process?.startedAt, observedAt }, apps);
    } catch { return { state: 'unknown', reason: 'identity-unavailable' }; }
  };
}

module.exports = { attributeConsumer, createCallerAttribution };

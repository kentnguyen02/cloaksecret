'use strict';

// cross-process file lock and atomic write: several cloak processes share the vault, so mutations run as
// lock -> re-read from disk -> apply -> atomic write. a whole-file rewrite from an in-memory copy erased
// what another process had just stored.

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { resolvePowerShell } = require('./psRuntime');

// unique per process, provenance only, NOT a reclaim signal: a different token says nothing about liveness,
// and PID reuse is proven by the OS start time.
const HOLDER_TOKEN = crypto.randomBytes(8).toString('hex');

const LOCK_WAIT_MS = 5000;
const LOCK_STALE_MS = LOCK_WAIT_MS;

function sleepSync(ms) {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

function processAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; }
  catch (e) { return e.code === 'EPERM'; }
}

// start time proves PID reuse only, never liveness. null on failure: an unresolved start time never makes
// a live holder's lock reclaimable.
function processStartTime(pid) {
  if (process.platform !== 'win32' || !Number.isInteger(pid) || pid <= 0) return null;
  try {
    const { exe } = resolvePowerShell();
    const script = `$p = Get-CimInstance Win32_Process -Filter "ProcessId = ${pid}" -ErrorAction Stop\nif ($null -eq $p) { exit 1 }\n[Console]::Out.Write($p.CreationDate.ToUniversalTime().ToString('o'))`;
    const res = spawnSync(exe, ['-NoProfile', '-NonInteractive', '-EncodedCommand',
      Buffer.from(script, 'utf16le').toString('base64')], { encoding: 'utf8', timeout: 10000, windowsHide: true });
    if (res.status !== 0 || !res.stdout) return null;
    const value = res.stdout.trim();
    return /^\d{4}-\d{2}-\d{2}T/.test(value) ? value : null;
  } catch { return null; }
}

let holderStart = undefined;
function currentStartTimestamp() {
  if (holderStart === undefined) holderStart = processStartTime(process.pid) || null;
  return holderStart;
}

function readLock(lockPath) {
  try {
    const raw = fs.readFileSync(lockPath, 'utf8').trim();
    const sep1 = raw.indexOf(':');
    const pidStr = sep1 < 0 ? raw : raw.slice(0, sep1);
    const rest = sep1 < 0 ? '' : raw.slice(sep1 + 1);
    const sep2 = rest.indexOf(':');
    const pid = Number.parseInt(pidStr, 10);
    return {
      pid: Number.isInteger(pid) && pid > 0 ? pid : null,
      token: sep1 < 0 ? null : (sep2 < 0 ? rest : rest.slice(0, sep2)),
      startTime: sep2 < 0 ? null : rest.slice(sep2 + 1),
    };
  } catch { return { pid: null, token: null, startTime: null }; }
}

// the single stale-lock reclaim decision. a live pid is NEVER reclaimed: the OS start time is read only
// for a live pid with a stale stamp, and any failure to resolve it keeps the lock.
function isLockReclaimable(lockPath, { staleMs = LOCK_STALE_MS, resolveStartTime = processStartTime } = {}) {
  let mtimeMs;
  try { mtimeMs = fs.statSync(lockPath).mtimeMs; } catch { return false; }
  if (Date.now() - mtimeMs <= staleMs) return false;
  const { pid, startTime } = readLock(lockPath);
  if (pid === null || !processAlive(pid)) return true;
  if (!startTime) return false; // no start time recorded, cannot prove reuse
  let current;
  try { current = resolveStartTime(pid); } catch { return false; }
  if (!current || current === startTime) return false;
  return true;
}

function lockOwnerPid(lockPath) {
  return readLock(lockPath).pid;
}

function withFileLock(lockPath, fn, { waitMs = LOCK_WAIT_MS, staleMs = LOCK_STALE_MS, resolveStartTime } = {}) {
  const deadline = Date.now() + waitMs;
  // one OS start-time lookup per pid per wait: the query can spawn PowerShell (~0.6 s) and
  // the retry loop runs every 15 ms. a failure stays a failure (null keeps the lock).
  const startTimes = new Map();
  const resolveOnce = (pid) => {
    if (!startTimes.has(pid)) {
      let v = null;
      try { v = (resolveStartTime || processStartTime)(pid); } catch { v = null; }
      startTimes.set(pid, v);
    }
    return startTimes.get(pid);
  };
  let fd;
  for (;;) {
    try {
      fd = fs.openSync(lockPath, 'wx');
      break;
    } catch (e) {
      if (!['EEXIST', 'EPERM', 'EACCES', 'EBUSY'].includes(e.code)) throw e;
      try {
        // M11: mtime is stamped once and is not a heartbeat; isLockReclaimable is the only reclaim path.
        if (isLockReclaimable(lockPath, { staleMs, resolveStartTime: resolveOnce })) fs.rmSync(lockPath, { force: true });
      } catch { /* raced with the holder releasing it */ }
      if (Date.now() > deadline) throw new Error('lock-timeout');
      sleepSync(15);
    }
  }
  try {
    // token is provenance, start time is the only PID-reuse evidence; an unresolved start keeps the legacy form.
    const start = currentStartTimestamp();
    const record = start ? `${process.pid}:${HOLDER_TOKEN}:${start}` : `${process.pid}:${HOLDER_TOKEN}`;
    try { fs.writeSync(fd, record); } catch { /* best effort */ }
    return fn();
  } finally {
    try { fs.closeSync(fd); } catch { /* already closed */ }
    fs.rmSync(lockPath, { force: true });
  }
}

/** atomic write via temp + rename, so a crash or reader never sees a half-written file. the temp file is
*  flushed before the rename (F04-3): otherwise the rename can be durable while the bytes it points at are not. */
function atomicWriteFileSync(filePath, data, options = {}) {
  const tmp = path.join(path.dirname(filePath), `.${path.basename(filePath)}.${process.pid}.tmp`);
  const mode = options.mode === undefined ? 0o600 : options.mode;
  const fd = fs.openSync(tmp, 'w', mode);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  for (let attempt = 0; ; attempt++) {
    try {
      fs.renameSync(tmp, filePath);
      let dirFd;
      try {
        dirFd = fs.openSync(path.dirname(filePath), 'r');
        fs.fsyncSync(dirFd);
      } catch { /* best effort */ } finally {
        try { fs.closeSync(dirFd); } catch { /* never opened */ }
      }
      return;
    } catch (e) {
      if (attempt >= 20 || !['EPERM', 'EBUSY', 'EACCES'].includes(e.code)) {
        try { fs.rmSync(tmp, { force: true }); } catch { /* best effort */ }
        throw e;
      }
      sleepSync(10);
    }
  }
}

module.exports = {
  withFileLock, atomicWriteFileSync, processAlive, processStartTime, readLock,
  lockOwnerPid,
};

'use strict';

// kernel-verified caller identity + the stun board.
// same-user processes are token peers: a stolen token is indistinguishable on the wire. the only
// non-spoofable discriminator is the kernel PID that owns the TCP connection (netstat -ano).

const { execFile } = require('node:child_process');
const path = require('node:path');
const { pruneExpired } = require('../cloak-core/expiring');

// audit fix 2026-11-20 (finding 20): absolute paths, a caller-controlled CWD/PATH could shadow
// netstat or powershell and forge the kernel answers.
const SYSTEM_ROOT = process.env.SystemRoot || 'C:\\Windows';
const POWERSHELL = path.join(SYSTEM_ROOT, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const NETSTAT = path.join(SYSTEM_ROOT, 'System32', 'netstat.exe');

const STUN_LADDER_MS = [5000, 30000, 300000]; // strike 1, 2, 3+ stun ladder
const IMAGE_STUN_AT = 3;                      // from the third strike the IMAGE is stunned, not just the PID
const TABLE_TTL_MS = 600;
const IMAGE_TTL_MS = 60000;
const ROLE_TTL_MS = 30000;
const SHIELD_PID_TTL_MS = 2000;
// an expired strike stays on the board one more ladder so a repeat
// offense still escalates; past that it is memory only and gets pruned.
const STRIKE_RETENTION_MS = 10 * 60 * 1000;

function parseNetstat(text) {
  const map = new Map();
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line.startsWith('TCP')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 4) continue;
    const [, local, foreign, , pidPart] = parts;
    const pid = parseInt(pidPart, 10);
    if (!Number.isInteger(pid) || pid <= 0) continue;
    map.set(`${normAddr(local)}|${normAddr(foreign)}`, pid);
  }
  return map;
}

function normAddr(a) {
  return String(a || '').toLowerCase().replace(/^\[/, '').replace(/\]:/, ':');
}

// listening half of the same table. the caller must own the broker's listening socket (8788):
// a command line is argv and attacker-controlled, a socket owner is a kernel fact.
function parseListening(text) {
  const map = new Map(); // port -> pid
  for (const raw of String(text || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line.startsWith('TCP')) continue;
    const parts = line.split(/\s+/);
    if (parts.length < 5 || !/^LISTENING$/i.test(parts[3])) continue;
    const m = /:(\d+)$/.exec(parts[1] || '');
    const pid = parseInt(parts[4], 10);
    if (!m || !Number.isInteger(pid) || pid <= 0) continue;
    const port = parseInt(m[1], 10);
    if (!map.has(port)) map.set(port, pid);
  }
  return map;
}

function defaultReadImage(pid) {
  if (process.platform !== 'win32') return Promise.resolve(null);
  return new Promise((resolve) => {
    execFile(POWERSHELL, [
      '-NoProfile', '-NonInteractive', '-Command',
      `(Get-Process -Id ${pid} -ErrorAction SilentlyContinue).Path`,
    ], { timeout: 5000, windowsHide: true }, (err, stdout) => {
      if (err) return resolve(null);
      const p = String(stdout || '').trim();
      resolve(p || null);
    });
  });
}

function defaultProcessRole(pid) {
  if (process.platform !== 'win32') return Promise.resolve(null);
  return new Promise((resolve) => {
    execFile(POWERSHELL, ['-NoProfile', '-NonInteractive', '-Command',
      `$p = Get-CimInstance Win32_Process -Filter "ProcessId = ${pid}" -ErrorAction SilentlyContinue; if ($p) { Write-Output ($p.ExecutablePath + '|' + $p.CommandLine) }`,
    ], { timeout: 8000, windowsHide: true }, (err, stdout) => {
      if (err) return resolve(null);
      const s = String(stdout || '').trim();
      const idx = s.indexOf('|');
      if (idx < 0) return resolve(null);
      resolve({ image: s.slice(0, idx) || null, cmdline: s.slice(idx + 1) || null });
    });
  });
}

function defaultNetstat() {
  return new Promise((resolve, reject) => {
    execFile(NETSTAT, ['-ano', '-p', 'tcp'], { timeout: 5000, windowsHide: true }, (err, stdout) => {
      if (err) reject(err); else resolve(String(stdout || ''));
    });
  });
}

// the Shield runs `node ...\bin\cloak.js shield`, not shield/shield.js (the required module).
// a squatter can name itself the same way: accepted residual.
function looksLikeShield(cmdline, image) {
  const raw = `${String(cmdline || '')} ${String(image || '')}`
    .toLowerCase().split(String.fromCharCode(92)).join('/');
  const tokens = raw.replace(/"/g, ' ').split(/\s+/).filter(Boolean);
  const entry = tokens.some((t) => t === 'bin/cloak.js' || t.endsWith('/bin/cloak.js'));
  const role = tokens.some((t) => t === 'shield' || t === 'shield.js');
  return (entry && role) || raw.includes('shield/shield.js');
}

function defaultPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try { process.kill(pid, 0); return true; }
  catch (e) { return !!(e && e.code === 'EPERM'); }   // exists, we just may not signal it
}

function createIdentity(opts = {}) {
  const {
    mode = 'observe',                       // 'observe' (default, changes nothing) | 'enforce'
    brokerPort = 8788,                      // the Shield's broker listener, the mint anchor
    netstat = defaultNetstat,               // injectable: () => Promise<netstat stdout>
    readImage = defaultReadImage,           // injectable: (pid) => Promise<image path|null>
    shieldPid = () => null,                 // injectable: () => the shield.pid owner PID|null
    processRole = defaultProcessRole,       // injectable: (pid) => Promise<{image,cmdline}|null>
    pidAlive = defaultPidAlive,             // injectable: (pid) => boolean, is that process still running
    now = () => Date.now(),
    onEvent = () => {},                     // (event: {kind, ...}) the service wires logging/history
  } = opts;

  const win32 = process.platform === 'win32';
  let tableCache = { map: null, listen: null, at: 0 };
  // A1-R (audit 2026-11-28): who owned the broker socket AT BOOT. with the Shield down the port
  // is free, so "holds the port" was "asked first": probe 12 bound it and got the plaintext.
  const brokerPin = { pid: null, source: null, at: 0 };
  const imageCache = new Map();             // pid -> { image, at }
  const roleCache = new Map();              // pid -> { role, at }
  const imageInFlight = new Map();          // pid -> pending readImage promise (no double spawn)
  const shieldPidCache = { pid: null, at: 0 };
  const pidStrikes = new Map();             // pid -> { count, until, reason, image }
  const imageStrikes = new Map();           // image -> { count, until, reason }

  function sweepExpired(t) {
    pruneExpired(imageCache, (c) => c.at + IMAGE_TTL_MS, t);
    pruneExpired(roleCache, (c) => c.at + ROLE_TTL_MS, t);
    pruneExpired(pidStrikes, (s) => s.until + STRIKE_RETENTION_MS, t);
    pruneExpired(imageStrikes, (s) => s.until + STRIKE_RETENTION_MS, t);
  }

  // boot pin, read once. an early gate awaits it; a failed read leaves null and the gates refuse.
  const bootPinSettled = win32
    ? Promise.resolve().then(() => brokerOwner()).then((pid) => { setPin(pid, pid ? 'boot' : 'boot-free'); }).catch(() => { setPin(null, 'boot-failed'); })
    : Promise.resolve();

  async function getTable(force = false, ctx = null) {
    const t = now();
    if (!force && tableCache.map && t - tableCache.at < TABLE_TTL_MS) return tableCache.map;
    const text = await netstat(ctx ? ctx.remoteAddr : undefined, ctx ? ctx.remotePort : undefined, ctx ? ctx.localAddr : undefined, ctx ? ctx.localPort : undefined);
    const map = parseNetstat(text);
    // listening rows from the SAME snapshot: caller pid and broker pid must not drift.
    const listen = parseListening(text);
    tableCache = { map, listen, at: t };
    return map;
  }

  async function imageOf(pid) {
    if (!pid || !win32) return null;
    const t = now();
    sweepExpired(t);
    const c = imageCache.get(pid);
    if (c && t - c.at < IMAGE_TTL_MS) return c.image;
    if (imageInFlight.has(pid)) return imageInFlight.get(pid);
    const p = readImage(pid).catch(() => null).then((image) => {
      imageInFlight.delete(pid);
      imageCache.set(pid, { image: image || null, at: t });
      return image || null;
    });
    imageInFlight.set(pid, p);
    return p;
  }

  function setPin(pid, source) {
    const next = Number.isInteger(pid) && pid > 0 ? pid : null;
    const prev = brokerPin.pid;
    brokerPin.pid = next;
    brokerPin.source = next ? source : null;
    brokerPin.at = now();
    onEvent({ kind: 'broker-pin', pid: next, previous: prev, source });
    return { ...brokerPin };
  }

  function currentBrokerPin() {
    return { ...brokerPin };
  }

  async function brokerOwner() {
    if (!win32) return null;
    try {
      await getTable(true);
      const pid = (tableCache.listen && tableCache.listen.get(brokerPort)) || null;
      return Number.isInteger(pid) && pid > 0 ? pid : null;
    } catch { return null; }
  }

  async function armBrokerPin({ notPid = null } = {}) {
    const owner = await brokerOwner();
    if (!owner) return currentBrokerPin();
    if (notPid && owner === notPid) return currentBrokerPin();
    if (brokerPin.pid === owner) return currentBrokerPin();
    return setPin(owner, 'shield-start');
  }

  // A1-R follow-up (owner, 2026-11-29): the Shield restarts outside this service and the pin kept
  // naming a dead pid. it follows only when that pid is gone and the new owner proves it is the Shield.
  async function reconcileBrokerPin() {
    if (!win32) return currentBrokerPin();
    const pinned = brokerPin.pid;
    if (!Number.isInteger(pinned) || pinned <= 0) return currentBrokerPin(); // nothing pinned: the late-Shield watch owns that case
    let alive = true;
    try { alive = !!pidAlive(pinned); } catch { alive = true; }
    if (alive) return currentBrokerPin();
    let owner = null;
    try { owner = await brokerOwner(); } catch { owner = null; }
    if (!owner || owner === pinned) return currentBrokerPin();
    let role = null;
    try { role = await processRole(owner); } catch { role = null; }
    if (!looksLikeShield(role && role.cmdline, role && role.image)) return currentBrokerPin();
    return setPin(owner, 'owner-restart');
  }

  function currentShieldPid() {
    const t = now();
    if (shieldPidCache.at && t - shieldPidCache.at < SHIELD_PID_TTL_MS) return shieldPidCache.pid;
    let pid = null;
    try { pid = shieldPid(); } catch { pid = null; }
    shieldPidCache.pid = Number.isInteger(pid) && pid > 0 ? pid : null;
    shieldPidCache.at = t;
    return shieldPidCache.pid;
  }

  async function resolve(remoteAddr, remotePort, localAddr, localPort, { fresh = false, withImage = false } = {}) {
    if (!win32) return { pid: null, image: null, class: 'unknown', platform: 'unsupported', brokerPid: null };
    let pid = null;
    let brokerPid = null;
    try {
      const map = await getTable(fresh, { remoteAddr, remotePort, localAddr, localPort });
      pid = map.get(`${normAddr(remoteAddr)}:${remotePort}|${normAddr(localAddr)}:${localPort}`) || null;
      brokerPid = (tableCache.listen && tableCache.listen.get(brokerPort)) || null;
    } catch { pid = null; }
    if (!pid) return { pid: null, image: null, class: 'unknown', platform: 'win32', brokerPid };
    let klass = 'unknown';
    if (pid === process.pid) klass = 'self';
    // kernel listener table is the anchor (audit 2026-11-28, A1): the owner of the broker's
    // listening socket is the Shield; shield.pid is a same-user writable file. A1-R boot pin wins.
    else if (brokerPin.pid ? pid === brokerPin.pid : (brokerPid ? pid === brokerPid : pid === currentShieldPid())) klass = 'shield';
    const identityObj = { pid, image: null, class: klass, platform: 'win32', brokerPid };
    if (withImage) {
      identityObj.image = await imageOf(pid);
    } else {
      imageOf(pid).then((img) => { identityObj.image = img; }).catch(() => {});
    }
    return identityObj;
  }

  // record an offense. escalation: 5 s, 30 s, then 5 min plus an image stun, so a respawn or a
  // renamed copy does not escape. maxStunMs (audit 2026-11-23) caps a token caller at the floor.
  function strike(pid, image, reason, opts = {}) {
    const t = now();
    const prev = pidStrikes.get(pid) || { count: 0 };
    const count = prev.count + 1;
    const ladderMs = STUN_LADDER_MS[Math.min(count - 1, STUN_LADDER_MS.length - 1)];
    const capMs = Number.isFinite(opts.maxStunMs) && opts.maxStunMs > 0 ? opts.maxStunMs : null;
    const stunMs = capMs ? Math.min(ladderMs, capMs) : ladderMs;
    const entry = { count, until: t + stunMs, reason: String(reason || '').slice(0, 64), image: image || null };
    pidStrikes.set(pid, entry);
    if (!capMs && count >= IMAGE_STUN_AT && image) {
      const im = imageStrikes.get(image) || { count: 0 };
      im.count += 1;
      im.until = t + STUN_LADDER_MS[STUN_LADDER_MS.length - 1];
      im.reason = entry.reason;
      imageStrikes.set(image, im);
    }
    onEvent({ kind: 'strike', pid, image: image || null, count, stunMs, capped: !!capMs, reason: entry.reason });
    return entry;
  }

  function isStunned(pid, image) {
    const t = now();
    sweepExpired(t);
    const p = pid ? pidStrikes.get(pid) : null;
    if (p && p.until > t) {
      // pid-reuse guard (finding 22): a different image owns the pid, the strike does not transfer.
      if (p.image && image && p.image !== image) pidStrikes.delete(pid);
      else return { stunned: true, until: p.until, level: p.count, by: 'pid' };
    }
    const im = image ? imageStrikes.get(image) : null;
    if (im && im.until > t) return { stunned: true, until: im.until, level: im.count, by: 'image' };
    return { stunned: false };
  }

  // connection gate: resolve at accept, park the result on the socket and let the handler await it,
  // so a request cannot outrun its identity. enforce cuts; observe is cache-only and never cuts.
  async function gateConnection(socket) {
    const args = [socket.remoteAddress, socket.remotePort, socket.localAddress, socket.localPort];
    let settle;
    socket._identityReady = new Promise((res) => { settle = res; });
    try {
      let id = await resolve(...args);
      if (mode === 'enforce' && !id.pid) {
        id = await resolve(args[0], args[1], args[2], args[3], { fresh: true });
      }
      socket._cloakIdentity = id;
      // an already-cached image must count now (finding 21); an uncached one re-checks below.
      if (id.pid) {
        const cached = imageCache.get(id.pid);
        if (cached && now() - cached.at < IMAGE_TTL_MS) id.image = cached.image || null;
      }
      settle(id);
      if (mode === 'enforce') {
        const s = isStunned(id.pid, id.image);
        if (s.stunned) {
          onEvent({ kind: 'stun-cut', pid: id.pid, image: id.image, level: s.level, by: s.by });
          socket.destroy();
        } else if (id.pid && !id.image) {
          // late image re-check (finding 21): an image-stunned owner is cut when the image lands.
          imageOf(id.pid).then((img) => {
            if (!img) return;
            id.image = img;
            const s2 = isStunned(null, img);
            if (s2.stunned) {
              onEvent({ kind: 'stun-cut', pid: id.pid, image: img, level: s2.level, by: s2.by });
              if (!socket.destroyed) socket.destroy();
            }
          }).catch(() => {});
        }
      }
    } catch (e) {
      settle(null);
    }
  }

  return {
    mode,
    available: () => win32,
    async localListener(port, pid) {
      if (!win32) return null;
      await getTable(true);
      if (!tableCache.listen.has(port)) return undefined;
      return tableCache.listen.get(port) === pid ? imageOf(pid) : null;
    },
    resolve,
    gateConnection,
    strike,
    isStunned,
    currentShieldPid,
    brokerPin: currentBrokerPin,
    awaitPin: () => bootPinSettled,
    brokerOwner,
    armBrokerPin,
    reconcileBrokerPin,
    isShieldProcess: (role) => looksLikeShield(role && role.cmdline, role && role.image),
    pinBrokerOwner: (pid, source = 'manual') => setPin(pid, source),
    // does localPort belong to pid? the pipe lane's process proof (F06-1). ports are unique
    // per address, so a local-side match is enough: the client just has to hold the socket.
    pidOfLocalPort: async (localPort, { fresh = true } = {}) => {
      if (!win32 || !Number.isInteger(localPort) || localPort <= 0) return null;
      try {
        const map = await getTable(fresh, { remoteAddr: '127.0.0.1', remotePort: localPort, localAddr: '127.0.0.1', localPort: 0 });
        const suffix = `:${localPort}`;
        for (const [key, pid] of map) {
          if (key.split('|')[0].endsWith(suffix)) return pid;
        }
        return null;
      } catch { return null; }
    },
    processRole: async (pid) => {
      const t = now();
      sweepExpired(t);
      const c = roleCache.get(pid);
      if (c && t - c.at < ROLE_TTL_MS) return c.role;
      const role = await processRole(pid);
      roleCache.set(pid, { role, at: t });
      return role;
    },
    // fresh read, no cache: tests rewrite shield.pid between cases. status signal only, not a
    // trust anchor for the mint since the 2026-11-20 fix.
    shieldPidFresh: () => {
      try {
        const p = shieldPid();
        return Number.isInteger(p) && p > 0 ? p : null;
      } catch { return null; }
    },
    _resetBoard: () => { pidStrikes.clear(); imageStrikes.clear(); },
    _test: { parseNetstat, imageCache, roleCache, pidStrikes, imageStrikes },
  };
}

module.exports = { createIdentity, parseNetstat, parseListening, normAddr, POWERSHELL, NETSTAT };

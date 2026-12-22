'use strict';

// `cloak shield`: start the clipboard shield. one instance per data dir, so two copies never
// fight over the clipboard. fails loudly when it cannot protect.

const fs = require('node:fs');
const path = require('node:path');
const { SafeLogger, Redactor } = require('../cloak-core/redactor');
const { ShieldVault } = require('./vault');
const { Shield } = require('./shield');
const { HelperProcess } = require('./helperProcess');
const { MAX_SCAN_CHARS } = require('./analyze');
const { loadArmState } = require('./armState');
const { processAlive } = require('../cloak-core/filelock');

function acquireInstanceLock(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  const lockPath = path.join(dataDir, 'shield.pid');
  const release = () => { try { if (parseInt(fs.readFileSync(lockPath, 'utf8'), 10) === process.pid) fs.rmSync(lockPath); } catch { /* gone */ } };
  // P2 audit (TOCTOU): 'wx' creates the lock atomically, so exactly one starter can win.
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      fs.writeFileSync(lockPath, String(process.pid), { flag: 'wx' });
      return { ok: true, release };
    } catch (e) {
      if (e.code !== 'EEXIST') throw e;
    }
    let pid = NaN;
    try { pid = parseInt(fs.readFileSync(lockPath, 'utf8'), 10); } catch { /* unreadable: stale */ }
    if (pid && pid !== process.pid && processAlive(pid)) return { ok: false, pid };
    try { fs.rmSync(lockPath); } catch { /* another starter removed it first */ }
  }
  throw new Error('The Shield instance lock could not be acquired (another start keeps racing it).');
}

async function startShield({ dataDir, quiet = false, storeOptions = {}, helperFactory = null, options = {} }) {
  if (process.platform !== 'win32' && !helperFactory) throw new Error('The Clipboard Shield is Windows-only for now.');
  // updater stops the old shield and restarts at once, so the lock can linger a second or two
  // (owner report 2026-11-30): wait it out instead of failing the start.
  let lock = acquireInstanceLock(dataDir);
  for (let wait = 0; !lock.ok && wait < 16; wait++) {
    await new Promise((r) => setTimeout(r, 200));
    lock = acquireInstanceLock(dataDir);
  }
  if (!lock.ok) throw new Error(`The Shield is already running (pid ${lock.pid}).`);

  // M16 (audit 2026-11-12): the shield never holds a secret, so its logger masks key shapes
  // instead of writing them to shield.log.
  const logger = new SafeLogger(new Redactor({ maskKeyShapes: true }), { filePath: path.join(dataDir, 'shield.log'), console: !quiet });
  let vault;
  try {
    vault = new ShieldVault(dataDir, { storeOptions });
  } catch (e) {
    lock.release();
    throw new Error(`Cannot open the vault: ${e.message}`);
  }

  const helper = helperFactory ? helperFactory() : new HelperProcess({ maxChars: MAX_SCAN_CHARS });
  // armed at boot from shield-arm.json, missing or corrupt means armed. isolated mode never
  // reads it (audit 2026-11-23): it sits in the owner profile, a forged file would pass copies through.
  const armedAtBoot = vault.mode === 'isolated' ? true : loadArmState(dataDir);
  // after an update the shield restarts itself, detached and hidden.
  /* Queue and verify the update through Shield. */
  const hooks = { restart: null };
  const shield = new Shield({ helper, vault, logger, options: { installedUpdateChannel: !helperFactory && process.platform === 'win32',
    ...options, maxScan: MAX_SCAN_CHARS, armed: armedAtBoot, onUpdateInstalled: () => hooks.restart && hooks.restart() }, dataDir });

  let stopped = false;
  let resolveDone;
  const done = new Promise((r) => { resolveDone = r; });
  const stop = (code = 0) => {
    if (stopped) return;
    stopped = true;
    shield.stop();
    setTimeout(() => helper.kill?.(), 300).unref?.();
    lock.release();
    resolveDone(code);
  };

  const spawnRestart = options.spawnRestart || ((cmd, args, opts) => require('node:child_process').spawn(cmd, args, opts));
  hooks.restart = () => {
    if (stopped) return false;
    try {
      stop(0);
      const child = spawnRestart(process.execPath, process.argv.slice(1), {
        detached: true, stdio: 'ignore', windowsHide: true, cwd: process.cwd(),
      });
      child?.unref?.();
      logger.event('shield-restart-after-update', { pid: (child && child.pid) || null });
      return true;
    } catch (e) {
      logger.security('shield-restart-after-update-failed', { message: String((e && e.message) || e).slice(0, 120) });
      console.error('Cloak Shield: the new build is installed but the Shield could not restart itself. Start it from the dashboard.');
      return false;
    }
  };

  helper.on('exit', (info) => {
    if (stopped) return;
    const stderr = info && info.stderr ? String(info.stderr).slice(0, 400) : null;
    logger.security('shield-helper-exited', { code: info && info.code, stderr });
    console.error('Cloak Shield: the clipboard helper stopped. Your clipboard is NOT protected.');
    if (stderr) console.error('Cloak Shield helper stderr: ' + stderr);
    stop(1);
  });
  helper.on('quit', () => stop(0));

  shield.start();
  logger.event('shield-started', { storage: vault.mode === 'isolated' ? 'isolated-api' : vault.store.storageModeName, vaultMode: vault.mode, armed: armedAtBoot });
  if (vault.mode === 'isolated') vault.refreshRecent().catch((e) => logger.security('shield-recent-failed', { message: String(e?.message || '').slice(0, 80) }));
  return { shield, stop, done };
}

module.exports = { startShield, acquireInstanceLock };

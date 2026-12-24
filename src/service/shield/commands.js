'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { AGENT_CATALOG } = require('../../cloak-core/agentCatalog');
const { encKeyCachePath, resolveEncKey, encChromiumDecrypt } = require('../../cloak-core/appInventory');
const { atomicWriteFileSync } = require('../../cloak-core/filelock');

function createShieldCommands({
  options, selfStamp, repoRoot, dir, logger, demo, scanRootsFor, vaultMode, shieldStateDir,
}) {
  // shield command channel: page -> service -> Shield. FIFO queue, the Shield polls every
  // few seconds, each command stays pending until its ack. finding 5 (2026-11-20): queue,
  // never overwrite. the head persists in shield-cmd.json across a service restart.
  const shieldState = {
    shieldCommandQueue: [], shieldLastAck: null, shieldPausedReported: null, shieldSeenAt: 0,
    shieldToggleInFlight: false,
  };

  // tray pause: owned by the Shield, reported on change; never commanded.

  const SHIELD_STALE_MS = 10000;
  const SHIELD_COMMAND_QUEUE_MAX = 8;
  const updateChannel = require('../../cloak-core/updateChannel');
  let updateKey = options.updateChannelKey;
  if (!updateKey && selfStamp && !options.demo) {
    try { updateKey = fs.readFileSync(path.join(repoRoot, 'update-pair.bin')); } catch { /* pre-pairing install */ }
  }
  const verifyUpdate = updateChannel.serviceChannel(updateKey);
  const updates = { inlineSeen: 0, updateRequest: null };

  function currentUpdate() {
    if (!updates.updateRequest) return null;
    const { id, state, at } = updates.updateRequest;
    if (Date.now() - at > (state === 'queued' ? 15000 : 180000)) {
      const index = shieldState.shieldCommandQueue.findIndex(c => c.action === 'update' && c.id === id);
      if (index >= 0) { shieldState.shieldCommandQueue.splice(index, 1); persistShieldCommand(); }
      updates.updateRequest = null;
      return null;
    }
    return { id, state };
  }
  const shieldCmdPath = path.join(dir, 'shield-cmd.json');
  try {
    const raw = JSON.parse(fs.readFileSync(shieldCmdPath, 'utf8'));
    // update commands survive the restart they cause (owner, 2026-11-29). replay is harmless: ack before run, launcher idempotent.
    const restorable = (c) => c && typeof c.id === 'string'
      && (c.action === 'arm' || c.action === 'disarm' || c.action === 'update');
    const list = Array.isArray(raw) ? raw.filter(restorable) : (restorable(raw) ? [raw] : []);
    shieldState.shieldCommandQueue = list.map((c) => ({ id: c.id, action: c.action, ts: typeof c.ts === 'string' ? c.ts : new Date().toISOString() }));
  } catch {  }

  function persistShieldCommand() {
    try {
      if (shieldState.shieldCommandQueue.length) fs.writeFileSync(shieldCmdPath, JSON.stringify(shieldState.shieldCommandQueue), { mode: 0o600 });
      else if (fs.existsSync(shieldCmdPath)) fs.rmSync(shieldCmdPath, { force: true });
    } catch {  }
  }

  function enqueueShieldCommand(cmd) {
    if (shieldState.shieldCommandQueue.length >= SHIELD_COMMAND_QUEUE_MAX) {
      logger.security('shield-command-queue-full', { dropped: shieldState.shieldCommandQueue[0]?.action || null });
      shieldState.shieldCommandQueue.shift();
    }
    shieldState.shieldCommandQueue.push(cmd);
    persistShieldCommand();
    return cmd.id;
  }

  // internal issuer for the service's own reveal confirms. public route stays arm/disarm;
  // reveal commands are boot-ephemeral, so a restart re-asks.
  function issueShieldCommand(action, extra = {}) {
    const id = crypto.randomBytes(8).toString('hex');
    enqueueShieldCommand({ id, action, ts: new Date().toISOString(), ...extra });
    logger.security('shield-command-issued', { action, connected: shieldConnectedNow() });
    return id;
  }

  // enc-seed (owner plan 2026-12-01): the vault key lives here (SYSTEM), the app-store
  // DPAPI unwrap needs the owner session (Shield). the Shield hands the key over loopback
  // once; we cache it wrapped under the vault key. queued at boot.
  function queueEncSeeds() {
    if (demo) return;
    try {
      const roots = scanRootsFor('owner').roots || [];
      for (const fam of AGENT_CATALOG) {
        const hasEnc = (fam.configs || []).some(c => c.format === 'enc-chromium');
        if (!hasEnc) continue;
        for (const h of fam.homes || []) {
          for (const r of roots) {
            const home = path.join(r, h.rel);
            try { if (!fs.statSync(home).isDirectory()) continue; } catch { continue; }
            if (!fs.existsSync(path.join(home, 'Local State'))) continue;
            if (!fs.existsSync(path.join(home, 'accounts'))) continue;
            if (fs.existsSync(encKeyCachePath(home))) {
              let stale = false;
              try {
                const k = resolveEncKey(home, { dpapiKey: () => null });
                if (!k) { stale = true; } else {
                  let opened = false;
                  for (const acct of fs.readdirSync(path.join(home, 'accounts'))) {
                    const f = path.join(home, 'accounts', acct, 'third-party-providers.enc');
                    if (fs.existsSync(f) && encChromiumDecrypt(fs.readFileSync(f), k)) { opened = true; break; }
                  }
                  stale = !opened;
                }
              } catch { stale = true; }
              if (!stale) continue;
              try { fs.rmSync(encKeyCachePath(home), { force: true }); } catch {  }
            }
            if (shieldState.shieldCommandQueue.some(c => c.action === 'enc-seed' && c.home === home)) continue;
            issueShieldCommand('enc-seed', { home });
          }
        }
      }
    } catch {  }
  }

// ---- The confirm gate (Security architecture 2.0) -----------------------------------------
  // dangerous page actions -> page requests -> Shield dialog -> human presses Enter ->
  // Shield acks with ITS token -> one-shot grant -> page retries. a page-token attacker
  // can request the confirm (every attempt is visible in the tray) but can never grant it.
  const confirmation = { pendingConfirm: null, confirmGrant: null };

  const CONFIRM_GRANT_MS = 60000;
  // Audit fix 2026-11-20 (finding 18): a pending confirm EXPIRES, nothing used to check
  // issuedAt, so a confirm requested and abandoned stayed answerable forever.
  const CONFIRM_PENDING_MS = 10 * 60 * 1000;
  function pendingConfirmAlive() {
    if (!confirmation.pendingConfirm) return false;
    if (Date.now() - confirmation.pendingConfirm.issuedAt > CONFIRM_PENDING_MS) { confirmation.pendingConfirm = null; return false; }
    return true;
  }
  function stableConfirmParams(params) { return JSON.stringify(params || {}); }

  function issueConfirm(kind, params, label) {
    const reqId = crypto.randomBytes(8).toString('hex');
    confirmation.pendingConfirm = { reqId, kind, params: params || {}, issuedAt: Date.now() };
    issueShieldCommand('action-confirm', { label: label || kind, kind, reqId });
    return reqId;
  }

  function confirmGrantValid(kind, params) {
    if (!confirmation.confirmGrant || confirmation.confirmGrant.kind !== kind) return false;
    if (Date.now() > confirmation.confirmGrant.expiresAt) { confirmation.confirmGrant = null; return false; }
    // finding 4 (2026-11-20): the grant binds kind AND params; an approval cannot be replayed with different ones.
    if (stableConfirmParams(params) !== stableConfirmParams(confirmation.confirmGrant.params)) return false;
    return true;
  }

  function consumeConfirmGrant(kind, params) {
    if (!confirmGrantValid(kind, params)) return false;
    confirmation.confirmGrant = null;
    return true;
  }

  function shieldConnectedNow() { return Date.now() - shieldState.shieldSeenAt < SHIELD_STALE_MS; }

  // arm state: the Shield ack is truth, its arm file the fallback (isolated default:
  // ARMED).
  function lastKnownArmed() {
    if (shieldState.shieldLastAck) return shieldState.shieldLastAck.armed;
    // arm truth: isolated consults ONLY the SYSTEM-owned copy. the owner-profile file is
    // writable by the very process this guards, so a forged armed:false must not disarm the
    // Shield (audit 2026-11-23).
    const armPaths = vaultMode === 'isolated'
      ? [path.join(dir, 'shield-arm.json')]
      : [path.join(shieldStateDir, 'shield-arm.json'), path.join(dir, 'shield-arm.json')];
    for (const p of armPaths) {
      try {
        const raw = JSON.parse(fs.readFileSync(p, 'utf8'));
        if (raw && typeof raw.armed === 'boolean') return raw.armed;
      } catch {  }
    }
    return true;
  }

  function persistArmState(armed) {
    try {
      atomicWriteFileSync(path.join(dir, 'shield-arm.json'), JSON.stringify({ armed: !!armed }), { mode: 0o600 });
    } catch (e) {
      logger.security('shield-arm-persist-failed', { message: String(e?.message || e).slice(0, 80) });
    }
  }
  return {
    queueEncSeeds, pendingConfirmAlive, confirmation, confirmGrantValid, CONFIRM_GRANT_MS, shieldState,
    persistShieldCommand, consumeConfirmGrant, issueConfirm, currentUpdate, lastKnownArmed,
    issueShieldCommand, shieldConnectedNow, updates, SHIELD_STALE_MS, persistArmState,
    enqueueShieldCommand, updateChannel, verifyUpdate,
  };
}

module.exports = { createShieldCommands };

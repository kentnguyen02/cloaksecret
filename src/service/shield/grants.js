'use strict';

const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const { pruneExpired } = require('../../cloak-core/expiring');

function createShieldGrants({
  dir, options, systemCardMode, logger,
}) {
  // reveal limiter (M6, audit 2026-11-12): per credential + scope + caller, memory only
  // (a restart needs the admin token). passphrase factor removed.
  const revealAttempts = new Map(); // `${credentialId}:${scope}:${caller}` -> timestamps (plus one pass bucket per caller)
  // bucket sweep: dead buckets (newest attempt outside the window) evicted first, then
  // oldest-insertion. live rate-limit math is never weakened unless more than
  // REVEAL_ATTEMPTS_MAX_BUCKETS are active in one window.
  const REVEAL_ATTEMPTS_WINDOW_MS = 5 * 60 * 1000;
  const REVEAL_ATTEMPTS_MAX_BUCKETS = 500;
  // F08-4 (audit 2026-11-28): buckets are per caller and every caller gets ONE pass meter
  // across all credentials, so draining the vault costs REVEAL_PASS_MAX per window.
  const REVEAL_PASS_MAX = 60;

  function revealTake(bucketKey, cap) {
    const now = Date.now();
    const arr = revealAttempts.get(bucketKey) || [];
    while (arr.length && now - arr[0] > REVEAL_ATTEMPTS_WINDOW_MS) arr.shift();
    if (arr.length >= cap) {
      return { allowed: false, count: arr.length, retryAfterMs: REVEAL_ATTEMPTS_WINDOW_MS - (now - arr[0]) };
    }
    arr.push(now);
    revealAttempts.set(bucketKey, arr);
    if (revealAttempts.size > REVEAL_ATTEMPTS_MAX_BUCKETS) {
      for (const [k, v] of revealAttempts) {
        if (revealAttempts.size <= REVEAL_ATTEMPTS_MAX_BUCKETS) break;
        const newest = v[v.length - 1];
        if (now - newest > REVEAL_ATTEMPTS_WINDOW_MS) revealAttempts.delete(k);
      }
      for (const k of revealAttempts.keys()) {
        if (revealAttempts.size <= REVEAL_ATTEMPTS_MAX_BUCKETS) break;
        revealAttempts.delete(k);
      }
    }
    return { allowed: true, count: arr.length };
  }

  // reveal modes (owner design 2026-11-13): 'decoy' (default) = fakes + silent alarm.
  // 'tray' = ask once per session. mode persists in reveal-mode.json; grant is memory-only.
  const revealModePath = path.join(dir, 'reveal-mode.json');
  const reveal = { revealMode: 'decoy', revealSessionActive: false };
  try {
    const m = JSON.parse(fs.readFileSync(revealModePath, 'utf8'));
    if (m && (m.mode === 'tray' || m.mode === 'decoy')) reveal.revealMode = m.mode;
  } catch {  }

  // M2 (audit 2026-11-12): scan key ids are HMACs over the value under a per-boot secret,
  // so a guessed key cannot be confirmed by hashing it. never leaves the service.
  const keyIdSecret = crypto.randomBytes(32);

  // per-boot probe secret: only the service's own loopback probe can mark a call internal, so usage caps can't be refunded from outside.
  const probeToken = crypto.randomBytes(32).toString('hex');

  // pipe reveals need a one-time grant issued after the broker's human dialog. viaPipe alone proves nothing.
  const revealGrants = new Map();
  const REVEAL_GRANT_MS = 30000;
  function revealGrantValid(grant, credId) {
    const g = revealGrants.get(grant);
    if (!g || g.credId !== credId) return false;
    if (Date.now() > g.expiresAt) { revealGrants.delete(grant); return false; }
    return true;
  }
  function consumeRevealGrant(grant, credId) {
    if (!revealGrantValid(grant, credId)) return false;
    revealGrants.delete(grant);
    return true;
  }

  // mint gate: RevealAttestation is a service-issued 32-hex nonce, keyed by credId, 30 s
  // expiry, deleted on first use. only a real Shield dialog report can issue one.
  const ATTESTATION_TTL_MS = Number.isFinite(options.attestationTtlMs) && options.attestationTtlMs > 0
    ? options.attestationTtlMs
    : 30000;
  const attestations = new Map();

  // inline-only dialog state. isolated retires challenge/ack/grant; the only mint is the SYSTEM card over the attest pipe.
  const dialogProofState = systemCardMode ? null : {
    approvals: new Map(),
    challenges: new Map(),
    usedProofs: new Map(),
  };

  // PendingConfirm keyed by the one-time secret: the only thing the SYSTEM card carries and the only auth on the attest pipe.
  const pendingConfirms = new Map();
  const confirmWaiters = new Map();
  const CONFIRM_CARD_TTL_MS = 95000;

  function cancelReveal(credId) {
    attestations.delete(credId);
    dialogProofState?.approvals.delete(credId);
    for (const [key, item] of dialogProofState?.challenges || []) {
      if (item.credId === credId) dialogProofState.challenges.delete(key);
    }
    for (const [key, grant] of revealGrants) if (grant.credId === credId) revealGrants.delete(key);
    for (const [secret, card] of pendingConfirms) {
      if (card.credId !== credId) continue;
      pendingConfirms.delete(secret);
      const waiter = confirmWaiters.get(secret);
      if (waiter) {
        clearTimeout(waiter.timer);
        confirmWaiters.delete(secret);
        waiter.resolve('cancelled');
      }
    }
  }

  function mintRevealFor(credId, grant) {
    if (!/^cred_[0-9a-f]{24}$/.test(String(credId || '')) || !/^[0-9a-f]{32}$/.test(String(grant || ''))) return false;
    // a mint sweeps what already expired, so the maps stay bounded.
    pruneExpired(revealGrants, (g) => g.expiresAt);
    pruneExpired(attestations, (a) => a.expiresAt);
    const nonce = crypto.randomBytes(16).toString('hex');
    attestations.set(credId, { nonce, expiresAt: Date.now() + ATTESTATION_TTL_MS });
    revealGrants.set(grant, { credId, expiresAt: Date.now() + REVEAL_GRANT_MS });
    logger.security('reveal-grant-issued', { id: credId.slice(0, 12) });
    return true;
  }

  function consumeAttestation(credId) {
    const a = attestations.get(credId);
    if (!a) return false;
    if (Date.now() > a.expiresAt) { attestations.delete(credId); return false; }
    attestations.delete(credId);
    return true;
  }
  return {
    keyIdSecret, probeToken, reveal, dialogProofState, ATTESTATION_TTL_MS, attestations, mintRevealFor,
    pendingConfirms, CONFIRM_CARD_TTL_MS, confirmWaiters, revealModePath, revealTake, REVEAL_PASS_MAX,
    consumeAttestation, consumeRevealGrant, cancelReveal,
  };
}

module.exports = { createShieldGrants };

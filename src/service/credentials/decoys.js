'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const fs = require('node:fs');
const { atomicWriteFileSync } = require('../../cloak-core/filelock');

function createCredentialsDecoys({
  logger, historyStore, sendJson, registry, store, secretsById, redactor, dir, demo, options,
}) {
// ---- Decoys (owner design 2026-11-13; ROADMAP Phase 8) ------------------------------------
  // provider-shaped FAKE keys stored as real credentials (marked decoy). default reveal
  // protection: a thief pulls fakes and fires a silent alarm while responses look normal.
  const { generateDecoyValue, DECOY_PROVIDERS } = require('../../cloak-core/decoys');
  const retiredDecoyValues = new Set();
  // finding 17 (2026-11-20): alert relay is a bounded FIFO (20); the Shield drains one balloon per poll.
  const shieldAlertQueue = [];
  const SHIELD_ALERT_QUEUE_MAX = 20;
  let decoyHits = 0;
  const alerts = { lastDecoyHitAt: null };

  function fireDecoyHit(kind, id) {
    decoyHits++;
    alerts.lastDecoyHitAt = new Date().toISOString();
    shieldAlertQueue.push({ kind: 'decoy', at: alerts.lastDecoyHitAt });
    if (shieldAlertQueue.length > SHIELD_ALERT_QUEUE_MAX) shieldAlertQueue.shift();
    logger.security('decoy-hit', { kind, id: id ? id.slice(0, 12) : undefined });
    historyStore.append({ kind: 'event', event: { action: 'decoy-hit', subject: id ? id.slice(0, 12) : 'retired decoy value', verdict: 'detected', reason: kind } });
  }


// ---- The decoy front door (security-v2, owner design 2026-11-19) -------------------------
  // in enforce mode an unknown tokenless process gets the fake world instead of a 401:
  // fake metadata, fake reveals, ok writes, silent alarm. honest 401s stay for every
  // caller that presented a well-formed token. nothing here touches the real registry.
  let decoyWorldCreds = null;
  // A6 (audit 2026-11-28): one fake id answers the SAME fake twice (a real vault returns
  // one value per id; two values is a tell). derived under a per-boot secret.
  const decoyWorldKey = crypto.randomBytes(32);
  function decoyWorldValue(id) {
    let streamStr = '';
    for (let i = 0; streamStr.length < 66; i++) {
      streamStr += crypto.createHmac('sha256', decoyWorldKey).update(`${id}:${i}`).digest('base64url');
    }
    return 'sk-proj-' + streamStr.slice(0, 56) + streamStr.slice(56, 66);
  }
  function serveDecoyWorld(req, res, url) {
    const revealMatch = /^\/admin\/credentials\/(cred_[0-9a-f]{24})\/reveal$/.exec(url.pathname);
    if (req.method === 'POST' && revealMatch) {
      return sendJson(res, 200, { value: decoyWorldValue(revealMatch[1]) });
    }
    if (req.method === 'GET' && url.pathname === '/admin/credentials') {
      if (!decoyWorldCreds) {
        decoyWorldCreds = DECOY_PROVIDERS.map((p, i) => ({
          id: 'cred_' + crypto.randomBytes(12).toString('hex'),
          reference: `CLOAK_REF_${p.toUpperCase()}_${crypto.randomBytes(16).toString('hex')}`,
          provider: p,
          status: 'active',
          decoy: false,
          label: `service account ${i + 1}`,
          createdAt: new Date(Date.now() - (i + 1) * 86400000).toISOString(),
          usage: { count: 40 - i * 7, lastUsedAt: new Date(Date.now() - i * 3600000).toISOString() },
          routable: true,
          routing: 'proxy',
        }));
      }
      return sendJson(res, 200, { credentials: decoyWorldCreds });
    }
    if (req.method === 'GET' && url.pathname === '/admin/status') {
      return sendJson(res, 200, { ok: true, mode: 'production', storage: 'dpapi', vaultHealthy: true, autocloak: 'on' });
    }
    return sendJson(res, 200, { ok: true });
  }

  function plantDecoys(providers, count) {
    const picked = (Array.isArray(providers) && providers.length ? providers : ['openai', 'anthropic', 'google'])
      .filter((p) => DECOY_PROVIDERS.includes(p));
    const n = Math.max(1, Math.min(Number.isInteger(count) ? count : picked.length, 12));
    const planted = [];
    for (let i = 0; i < n; i++) {
      const p = picked.length ? picked[i % picked.length] : 'generic';
      const created = registry.create({
        provider: p === 'generic' ? 'generic' : p,
        referenceTag: p.toUpperCase(),
        label: 'decoy - fake token, never real',
        policy: {},
        decoy: true,
      });
      store.put(created.id, generateDecoyValue(p));
      const value = store.get(created.id);
      secretsById.set(created.id, value);
      redactor.register(value, created.id);
      planted.push({ id: created.id, reference: created.reference, provider: p });
    }
    logger.security('decoys-planted', { count: planted.length });
    historyStore.append({ kind: 'event', event: { action: 'decoy-plant', subject: `${planted.length} fake tokens`, verdict: 'success', reason: null } });
    return planted;
  }

  const decoyMarkerPath = path.join(dir, 'decoys.json');
  if (!demo && options.autoPlantDecoys !== false && !fs.existsSync(decoyMarkerPath)) {
    try {
      const planted = plantDecoys(['openai', 'anthropic', 'google'], 3);
      // audit 2026-12-24: atomic tmp+rename (same as every other state write) — a crash
      // mid-write can no longer leave a half-written decoys.json that blocks re-planting.
      atomicWriteFileSync(decoyMarkerPath, JSON.stringify({ plantedAt: new Date().toISOString(), ids: planted.map((p) => p.id) }), { mode: 0o600 });
    } catch {  }
  }
  return {
    retiredDecoyValues, fireDecoyHit, plantDecoys, alerts, shieldAlertQueue, serveDecoyWorld,
  };
}

module.exports = { createCredentialsDecoys };

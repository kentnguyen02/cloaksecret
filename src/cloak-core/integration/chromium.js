'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { beforePublish, managing } = require('../integrationPlan');
const {
  encChromiumDecrypt, encChromiumEncrypt, encKeyCachePath, readLocalStateKey, appProcessRunning,
  providerUrls,
} = require('../inventory/chromium');
const { takeBackup, writeDurableSync, fsyncDir, unwrapBackup, wrapBackup } = require('./backup');

function encWriteProviders(file, key, mutate) {
  const original = fs.readFileSync(file);
  const payload = encChromiumDecrypt(original, key);
  if (!payload) return { ok: false, error: 'decrypt-failed' };
  if (typeof payload.version === 'number' && payload.version > 1) return { ok: false, error: 'version-unsupported' };
  if (payload.version !== undefined && typeof payload.version !== 'number') return { ok: false, error: 'version-unsupported' };
  const next = mutate(payload);
  if (!next || typeof next !== 'object') return { ok: false, error: 'mutate-refused' };
  const bytes = encChromiumEncrypt(next, key);
  const verify = encChromiumDecrypt(bytes, key);
  if (!verify || JSON.stringify(verify) !== JSON.stringify(next)) return { ok: false, error: 'round-trip-failed' };
  const backupPath = takeBackup(file, original.toString('base64'));
  if (!backupPath) return { ok: false, error: 'backup-failed' };
  const tmp = `${file}.cloaktmp-${Date.now()}`;
  try {
    // F04-3 (WP8e): flush the tmp before the rename and the dir after it, same idiom as the config writes.
    writeDurableSync(tmp, bytes);
    beforePublish(file, bytes);
    fs.renameSync(tmp, file);
    fsyncDir(path.dirname(file));
    const after = encChromiumDecrypt(fs.readFileSync(file), key);
    if (!after || JSON.stringify(after) !== JSON.stringify(next)) {
      if (managing(file)) return { ok: false, error: 'verify-failed', backupPath };
      writeDurableSync(file, original); // roll back from the in-memory original
      fsyncDir(path.dirname(file));
      return { ok: false, error: 'verify-failed', backupPath, rolledBack: true };
    }
    return { ok: true, backupPath, payload: after };
  } catch (e) {
    if (managing(file)) {
      try { fs.unlinkSync(tmp); } catch { /* already published */ }
      return { ok: false, error: 'encrypted-write-failed', backupPath };
    }
    try { writeDurableSync(file, original); fsyncDir(path.dirname(file)); } catch { /* rollback best effort */ }
    return { ok: false, error: `write-failed:${e.message}`, backupPath, rolledBack: true };
  }
}

function resolveEncKey(appHome, opts = {}) {
  let cached = null;
  try {
    const p = encKeyCachePath(appHome);
    const k = Buffer.from(unwrapBackup(fs.readFileSync(p, 'utf8'), p), 'base64');
    if (k.length === 32) cached = k;
  } catch { cached = null; }
  const dpapi = typeof opts.dpapiKey === 'function' ? opts.dpapiKey : readLocalStateKey;
  let live = null;
  try { live = dpapi(appHome); } catch { live = null; }
  const key = live || cached;
  if (live && (!cached || !cached.equals(live))) {
    // WP8i: temp then rename, so a crash never leaves the cache torn.
    const p = encKeyCachePath(appHome);
    const tmp = `${p}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
    try {
      writeDurableSync(tmp, wrapBackup(live.toString('base64'), p));
      fs.renameSync(tmp, p);
      fsyncDir(appHome);
    } catch {
      try { fs.rmSync(tmp, { force: true }); } catch { /* never created */ }
    }
  }
  return key;
}

function encCloakWrite(opts) {
  const { file, key, reference, refUrl, matchValue, providerId, providerName, isAppRunning, appProcessName } = opts || {};
  if (!file || !key || !reference || !/^https?:\/\//.test(String(refUrl))) return { ok: false, error: 'insert-arguments-missing' };
  let running = null;
  try { running = typeof isAppRunning === 'function' ? isAppRunning() : appProcessRunning(appProcessName); } catch { running = null; }
  // Fail CLOSED (verify r4): a dead/throwing probe must refuse, never clear the way.
  if (running === null) return { ok: false, error: 'app-running-check-failed', detail: 'could not determine whether the app is running' };
  if (running) return { ok: false, error: 'app-running', detail: 'close the app first — it rewrites this store itself' };
  let appended = false;
  let res;
  try {
    res = encWriteProviders(file, key, (payload) => {
    const providers = Array.isArray(payload.providers) ? payload.providers : (payload.providers = []);
    const hit = matchValue ? providers.find(p => p && p.credential === matchValue) : null;
    if (matchValue && !hit) {
      // a rewrite that finds nothing must FAIL (verify r4), never turn into an append. the mutate runs
      // before any encrypt/backup/write, so throwing here leaves the store byte-identical.
      const e = new Error('rewrite-target-missing');
      e.code = 'rewrite-target-missing';
      throw e;
    }
    if (hit) {
      const urls = providerUrls(hit);
      if (urls.length > 1 || providers.filter(p => p?.credential === matchValue).length !== 1) {
        throw new Error('ambiguous-endpoint');
      }
      if (opts.expectedUrl && (urls[0] !== opts.expectedUrl || (hit.providerId || hit.name) !== opts.expectedId)) {
        throw new Error('endpoint-changed');
      }
      hit.credential = reference;
      if (hit.baseUrl || !urls.length) hit.baseUrl = String(refUrl);
      if (Array.isArray(hit.endpoints) && hit.endpoints.length) {
        hit.endpoints = hit.endpoints.map(e => e?.baseUrl ? { ...e, baseUrl: String(refUrl) } : e);
      }
      return payload;
    }
    appended = true;
    const proto = (providers.find(p => p && p.protocol) || {}).protocol || 'openai-responses';
    providers.push({
      id: crypto.randomUUID(),
      providerId: String(providerId || 'custom').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'custom',
      name: providerName || providerId || 'Custom',
      baseUrl: String(refUrl),
      protocol: proto,
      endpoints: [{ baseUrl: String(refUrl), protocol: proto }],
      credential: reference,
      models: [],
    });
    return payload;
    });
  } catch (e) {
    if (['ambiguous-endpoint', 'endpoint-changed'].includes(e?.message)) return { ok: false, error: e.message };
    if (e && e.code === 'rewrite-target-missing') {
      return { ok: false, error: 'rewrite-target-missing', detail: 'no entry holds that credential; the store is unchanged' };
    }
    throw e;
  }
  if (!res.ok) return res;
  return { ok: res.ok, backupPath: res.backupPath, appended };
}

module.exports = { resolveEncKey, encWriteProviders, encCloakWrite };

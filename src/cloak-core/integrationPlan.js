'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { withFileLock, atomicWriteFileSync } = require('./filelock');
const { encryptValue, decryptValue } = require('./store');
const { generateReference } = require('./reference');

const hash = bytes => crypto.createHash('sha256').update(bytes).digest('hex');
const canonical = file => process.platform === 'win32' ? path.resolve(file).toLowerCase() : path.resolve(file);
const journalKey = ctx => ctx.store.deriveKey('integration-journal-v1');

function integrationPlan(app, k, credentialId, endpoint) {
  const config = [app.id, canonical(k.root || app.root), canonical(k.file), k.format];
  const configurationId = 'config_' + hash(JSON.stringify(config)).slice(0, 32);
  const id = [...config, k.context];
  const files = [...new Set([k.file, k.overrideFile || k.boundFile].filter(Boolean))].sort();
  return { appId: app.id, credentialId, endpoint, files, configurationId, source: k,
    scopeRevision: k.scopeRevision ?? app.scopeRevision,
    providerId: k.overridePlan?.id || k.providerId || k.providerBlock || null,
    bindingId: 'binding_' + hash(JSON.stringify(id)).slice(0, 32) };
}

function matchesBinding(app, k, record) {
  if (!record?.bindingId) return true;
  const binding = record.bindings?.find(b => b.id === record.bindingId);
  const current = integrationPlan(app, k, record.id, k.baseUrl);
  if (!binding?.configurationId) return current.bindingId === record.bindingId;
  return binding.configurationId === current.configurationId && binding.context === k.context
    && (!binding.providerId || !current.providerId || binding.providerId === current.providerId);
}

// The writers are synchronous. A group holds the same locks as individual file edits.
let active = null;
function withConfigLock(file, fn) {
  if (!active) return withFileLock(file + '.cloak-lock', fn);
  if (!active.rows.has(file)) throw new Error('unplanned-write');
  return fn();
}

function lockFiles(files, fn, i = 0) {
  if (i === files.length) return fn();
  return withFileLock(files[i] + '.cloak-lock', () => lockFiles(files, fn, i + 1), { waitMs: 6000 });
}

function read(file) {
  try {
    if (!fs.lstatSync(file).isFile() || canonical(fs.realpathSync(file)) !== canonical(file)) throw new Error('target-outside-scope');
    return fs.readFileSync(file);
  } catch (e) {
    if (e.code === 'ENOENT') return null;
    throw e;
  }
}
const digest = bytes => bytes === null ? null : hash(bytes);

function persist(group) {
  const plain = JSON.stringify({ ...group.transaction, rows: [...group.rows.values()] });
  const encrypted = encryptValue(journalKey(group.ctx), Buffer.from(plain), group.path);
  atomicWriteFileSync(group.path, JSON.stringify(encrypted));
}

function approved(ctx, transaction) {
  return transaction.scopeRevision === undefined || ctx.scopeRevision?.() === transaction.scopeRevision;
}

function beforePublish(file, bytes) {
  if (!active) return;
  if (!approved(active.ctx, active.transaction)) throw new Error('scope-changed');
  const row = active.rows.get(file);
  if (!row || row.after || digest(read(file)) !== row.before) throw new Error('config-changed');
  row.after = digest(bytes);
  persist(active);
}

function rollback(rows) {
  let complete = true;
  for (const row of [...rows].reverse()) {
    if (!Object.hasOwn(row, 'after')) continue;
    try {
      const actual = digest(read(row.file));
      if (actual === row.before) continue;
      if (actual !== row.after) { complete = false; continue; }
      if (row.original === null) fs.unlinkSync(row.file);
      else atomicWriteFileSync(row.file, Buffer.from(row.original, 'base64'));
      if (digest(read(row.file)) !== row.before) complete = false;
    } catch { complete = false; }
  }
  return complete;
}

function cleanup(file) {
  try { fs.unlinkSync(file); } catch { /* A committed transaction is recognized on restart. */ }
}

// Receipts stay in this service session. Only opaque IDs leave the process.
function createUndo(ctx) {
  const saved = new Map();
  function remember(plan, tx, rows) {
    const changed = [...rows.values()].filter(r => r.after);
    if (!changed.length) return;
    const id = crypto.randomUUID();
    const expires = Date.now() + 10 * 60 * 1000;
    const plain = JSON.stringify({ ...tx, ownership: plan.ownership, rows: [...rows.values()] });
    if (plain.length > 4 * 1024 * 1024) return;
    const data = encryptValue(journalKey(ctx), Buffer.from(plain), id);
    if (saved.size >= 24) saved.delete(saved.keys().next().value);
    saved.set(id, { data, expires });
    return { id, expires, files: changed.length };
  }
  function restore(id) {
    const item = saved.get(id);
    if (!item || item.expires <= Date.now()) return { ok: false, error: 'undo-expired' };
    const tx = JSON.parse(decryptValue(journalKey(ctx), item.data, id).toString('utf8'));
    const rec = ctx.registry.getByReference(tx.reference);
    const binding = rec?.bindings?.find(b => b.id === tx.bindingId);
    if (rec?.id !== tx.credentialId || rec.status !== 'active' || binding?.revision !== tx.revision ||
        binding.disconnected) return { ok: false, error: 'binding-changed' };
    const result = runGroup(ctx, { ...tx, action: 'remove', source: tx, files: tx.rows.map(r => r.file) }, () => {
      for (const row of tx.rows) {
        if (digest(read(row.file)) !== (row.after || row.before)) throw Error('config-changed');
      }
      for (const row of tx.rows) {
        if (!row.after) continue;
        const bytes = row.original === null ? null : Buffer.from(row.original, 'base64');
        beforePublish(row.file, bytes);
        if (bytes === null) fs.unlinkSync(row.file);
        else atomicWriteFileSync(row.file, bytes);
      }
      return { ok: true };
    });
    if (result.ok) saved.delete(id);
    return result;
  }
  return { remember, restore };
}

function runGroup(ctx, plan, apply) {
  if (active) throw new Error('nested-config-write');
  if (ctx.requestActive?.(plan.bindingId, plan.credentialId)) return { ok: false, error: 'request-active' };
  if (!approved(ctx, plan)) return { ok: false, error: 'scope-changed' };
  const ext = plan.external;
  if (ext && (typeof ext.id !== 'string' || !ext.id ||
      !['apply', 'verify', 'owned', 'restore'].every(name => typeof ext[name] === 'function'))) {
    return { ok: false, error: 'recovery-unavailable' };
  }
  const journal = path.join(ctx.dir, plan.bindingId + '.pending.enc');
  return lockFiles(plan.files, () => {
    if (!approved(ctx, plan)) return { ok: false, error: 'scope-changed' };
    if (fs.existsSync(journal)) return { ok: false, error: 'recovery-pending' };
    const rows = new Map(plan.files.map(file => {
      const original = read(file);
      return [file, { file, original: original?.toString('base64') ?? null, before: digest(original) }];
    }));
    const tx = { bindingId: plan.bindingId, credentialId: plan.credentialId, action: plan.action, scopeRevision: plan.scopeRevision };
    let fresh = false;
    if (plan.action === 'install') {
      const rec = ctx.registry.get(plan.credentialId);
      if (!rec || rec.status !== 'active') return { ok: false, error: 'credential-unavailable' };
      const previous = rec.bindings?.find(b => b.id === plan.bindingId);
      fresh = !previous && !ext && !rec.pausedSlots?.includes(plan.bindingId);
      tx.reference = plan.reference || previous?.reference || generateReference(rec.provider);
      tx.revision = crypto.randomBytes(16).toString('hex');
    } else if (plan.action === 'remove') tx.reference = plan.source.reference;
    active = { rows, ctx, path: journal, transaction: tx };
    let result;
    try {
      result = apply(tx.reference);
      if (result?.ok) {
        if (!approved(ctx, tx)) throw new Error('scope-changed');
        if (ext) {
          tx.external = ext.id;
          persist(active);
          if (ext.apply(tx.reference) !== true || ext.verify(tx.reference) !== true) throw new Error('external-write');
          if (!approved(ctx, tx)) throw new Error('scope-changed');
        }
        for (const row of rows.values()) {
          if (digest(read(row.file)) !== (Object.hasOwn(row, 'after') ? row.after : row.before)) throw new Error('config-changed');
        }
        if (plan.action === 'install') {
          const metadata = { origin: plan.origin, protocol: plan.protocol, templateApi: plan.templateApi, appId: plan.appId, configurationId: plan.configurationId, providerId: plan.providerId,
            context: plan.observedContext || plan.source.context, verifiedAt: new Date().toISOString(), revision: tx.revision };
          ctx.registry.ensureBinding(plan.credentialId, plan.bindingId,
            { reference: tx.reference, ownership: plan.ownership, upstream: plan.endpoint, metadata });
        } else if (plan.action === 'remove' &&
          !ctx.registry.revokeBinding(plan.credentialId, plan.bindingId, tx.reference, plan.ownership, plan.pause)) {
          throw new Error('binding-changed');
        }
        if (plan.action === 'remember' && !ctx.registry.rememberSlot(plan.credentialId, plan.bindingId, plan.pause)) {
          throw Error('binding-changed');
        }
        if (fresh && ctx.undo) {
          try { result.undo = ctx.undo.remember(plan, tx, rows); } catch { /* optional receipt */ }
        }
        cleanup(journal);
        return result;
      }
    } catch (e) {
      result = { ok: false, error: ['scope-changed', 'config-changed', 'binding-changed', 'destination-changed'].includes(e.message)
        ? e.message : 'integration-write-failed' };
    } finally { active = null; }
    let externalRestored = !tx.external;
    if (tx.external && approved(ctx, tx)) {
      try { externalRestored = ext.owned(tx.reference) === true && ext.restore() === true; }
      catch { externalRestored = false; }
    }
    const restored = rollback(rows.values()) && externalRestored;
    if (restored) cleanup(journal);
    return { ...result, ok: false, rolledBack: restored && [...rows.values()].some(row => row.after),
      error: restored ? result?.error : 'ROLLBACK INCOMPLETE' };
  });
}

// A new binding becomes routable only after the final file verifies. Its registry
// mutation doubles as the commit record if the process exits before journal removal.
function recoverPending(ctx) {
  let pending = 0;
  for (const name of fs.readdirSync(ctx.dir)) {
    if (!/^binding_[a-f0-9]{32}\.pending\.enc$/.test(name)) continue;
    const file = path.join(ctx.dir, name);
    try {
      const encrypted = JSON.parse(fs.readFileSync(file, 'utf8'));
      const tx = JSON.parse(decryptValue(journalKey(ctx), encrypted, file).toString('utf8'));
      if (!approved(ctx, tx)) { pending++; continue; }
      lockFiles(tx.rows.map(r => r.file), () => {
        if (!fs.existsSync(file)) return;
        if (!approved(ctx, tx)) { pending++; return; }
        const record = tx.reference && ctx.registry.getByReference(tx.reference);
        const installed = record && record.id === tx.credentialId && record.bindingId === tx.bindingId;
        const committed = tx.action === 'remove' ? !record : installed &&
          record.bindings.some(b => b.id === tx.bindingId && b.revision === tx.revision);
        if (committed || (!tx.external && rollback(tx.rows))) cleanup(file);
        else pending++;
      });
    } catch { pending++; }
  }
  return pending;
}

// Service I/O awaits reloads. Never hold the synchronous file lock across an await.
const serviceWrites = new Set();
async function runServicePlan(ctx, plan, adapter) {
  const [file] = plan.files;
  const journal = path.join(ctx.dir, plan.bindingId + '.pending.enc');
  const busy = () => ctx.requestActive?.(plan.bindingId, plan.credentialId);
  if (busy()) return { ok: false, error: 'request-active' };
  if (serviceWrites.has(file) || fs.existsSync(journal)) return { ok: false, error: 'recovery-pending' };
  serviceWrites.add(file);
  let expected, original, paused, changed = false, started = false;
  function guard() {
    if (!approved(ctx, plan) || digest(read(file)) !== expected) throw Error('config-changed');
  }
  function publish(bytes) {
    withConfigLock(file, () => {
      guard();
      if (bytes === null) fs.unlinkSync(file);
      else atomicWriteFileSync(file, bytes);
      expected = digest(bytes);
      guard();
    });
  }
  try {
    original = read(file);
    expected = digest(original);
    const config = adapter.prepare(original);
    paused = Buffer.from(config.paused);
    const final = config.final === null ? null : Buffer.from(config.final);
    guard();
    persist({ ctx, path: journal, transaction: { bindingId: plan.bindingId, credentialId: plan.credentialId,
      scopeRevision: plan.scopeRevision, external: plan.source?.context || 'service', recovery: adapter.recovery,
      action: plan.action, reference: plan.reference, revision: plan.revision },
      rows: new Map([[file, { file, before: expected, original: original?.toString('base64') ?? null,
        paused: digest(paused), after: digest(final) }]]) });
    started = true;
    publish(paused);
    await adapter.wait('paused');
    guard();
    if (busy()) throw Error('request-active');
    changed = true;
    await adapter.replace();
    publish(final);
    await adapter.wait('final');
    guard();
    adapter.commit();
    cleanup(journal);
    return { ok: true };
  } catch (err) {
    if (started) {
      try {
        guard();
        if (changed) {
          if (expected !== digest(paused)) publish(paused);
          await adapter.wait('paused');
          await adapter.restore();
        }
        if (expected !== digest(original)) publish(original);
        await adapter.wait('original');
        cleanup(journal);
      } catch { return { ok: false, error: 'ROLLBACK INCOMPLETE' }; }
    }
    return { ok: false, rolledBack: started, error: ['request-active', 'config-changed', 'service-changed',
      'activity-unknown', 'unsupported-layout'].includes(err.message) ? err.message : 'service-write-failed' };
  } finally { serviceWrites.delete(file); }
}

module.exports = { createUndo, runServicePlan, integrationPlan, matchesBinding, runGroup, withConfigLock, beforePublish, recoverPending,
  managing: file => !!active?.rows.has(file) };

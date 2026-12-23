'use strict';

const crypto = require('node:crypto');
const { encryptValue, decryptValue } = require('../cloak-core/store');

function createRotation(ctx, probe, invalidate) {
  const { store, registry, secretsById, redactor } = ctx;
  const candidates = new Map();
  const receipts = new Map();
  const key = () => store.deriveKey('rotation-rollback-v1');
  const signature = rec => rec && JSON.stringify([rec.id, rec.reference, rec.status, rec.upstream?.baseUrl,
    rec.bindings, rec.pausedSlots, rec.consumerOverrides, rec.openCodeOverrides]);

  function candidate(token, rec) {
    const item = candidates.get(token);
    if (item && item.reference === rec.reference && item.id === rec.id && item.base === rec.upstream?.baseUrl) return item.value;
    throw Error('rotation-changed');
  }

  async function verify(rec, value, bindings) {
    const token = crypto.randomUUID();
    try {
      for (const binding of bindings.length ? bindings : [rec]) {
        candidates.set(token, { value, id: rec.id, reference: binding.reference, base: rec.upstream?.baseUrl });
        const result = await probe({ ...rec, reference: binding.reference, bindingId: binding.id },
          { candidateId: token, protocol: binding.protocol, templateApi: binding.templateApi });
        if (result?.verdict !== 'working') return false;
      }
      return true;
    } finally { candidates.delete(token); }
  }

  function remember(id, old, parent) {
    const token = crypto.randomUUID();
    const data = encryptValue(key(), Buffer.from(old), token);
    if (receipts.size >= 24) receipts.delete(receipts.keys().next().value);
    receipts.set(id, { data, token, expires: Date.now() + 600000, current: signature(registry.get(id)),
      parent, previous: parent && signature(registry.get(parent)) });
    return token;
  }

  function rollback(id, token) {
    const item = receipts.get(id);
    const rec = registry.get(id);
    if (!item || item.token !== token || item.expires <= Date.now() || !rec || item.current !== signature(rec) ||
        ctx.requestActive(null, id)) return false;
    const old = decryptValue(key(), item.data, token);
    const current = store.get(id);
    if (item.parent) {
      if (item.previous !== signature(registry.get(item.parent)) || ctx.requestActive(null, item.parent) ||
          store.get(item.parent) !== old || !registry.rejoinBinding(item.parent, id, rec.bindings[0].reference)) return false;
      secretsById.delete(id);
      try { store.remove(id); } catch { ctx.logger.security('refresh-cleanup-failed', { id: id.slice(0, 12) }); }
    } else {
      if ([...secretsById.values()].includes(old)) return false;
      store.put(id, old);
      secretsById.set(id, old);
      redactor.register(old, id);
    }
    redactor.unregister(current);
    receipts.delete(id);
    invalidate(rec);
    return true;
  }
  return { verify, candidate, signature, remember, rollback, forget: id => receipts.delete(id) };
}

module.exports = { createRotation };

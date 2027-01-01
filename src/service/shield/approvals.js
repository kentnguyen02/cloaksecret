'use strict';

const crypto = require('node:crypto');

const PENDING_MS = 10 * 60 * 1000;
const GRANT_MS = 60000;

// Scope comes from the service only. Unscoped operations use the global slot.
function createApprovals(enqueue, remove) {
  const pending = new Map();
  const grants = new Map();
  let last = null;

  function record(item, status) {
    last = { kind: item.kind, status };
  }

  function finish(scope, status) {
    const item = pending.get(scope);
    if (!item) return;
    pending.delete(scope);
    remove(item.reqId);
    record(item, status);
  }

  function revoke(scope, status) {
    const grant = grants.get(scope);
    if (!grant) return;
    grants.delete(scope);
    record(grant, status);
  }

  function expire() {
    const now = Date.now();
    for (const [scope, item] of pending) if (now >= item.expiresAt) finish(scope, 'expired');
    for (const [scope, item] of grants) if (now >= item.expiresAt) revoke(scope, 'expired');
  }

  function issue(kind, params, label, source = 'page', scope = null) {
    expire();
    const current = pending.get(scope);
    const signature = JSON.stringify(params || {});
    if (current && current.kind === kind && current.signature === signature && current.source === source) return current.reqId;
    finish(scope, 'invalidated');
    const reqId = crypto.randomBytes(8).toString('hex');
    const expiresAt = Date.now() + PENDING_MS;
    pending.set(scope, { reqId, kind, signature, label, source, expiresAt });
    enqueue('action-confirm', { label, kind, reqId, source, expiresAt });
    return reqId;
  }

  function answer(reqId, granted, outcome, persistUnlock) {
    expire();
    for (const [scope, item] of pending) {
      if (item.reqId !== reqId) continue;
      const status = granted ? 'approved' : ['cancelled', 'expired'].includes(outcome) ? outcome : 'denied';
      if (granted && item.kind === 'consumer-unlock') {
        if (!persistUnlock) throw new Error('unlock persistence required');
        persistUnlock(scope);
      } else if (granted && item.kind !== 'reveal-session') {
        grants.set(scope, { kind: item.kind, signature: item.signature, expiresAt: Date.now() + GRANT_MS });
      }
      finish(scope, status);
      return item.kind;
    }
    return null;
  }

  function consume(kind, params, scope = null) {
    expire();
    const grant = grants.get(scope);
    // finding 4: grants bind both the operation and its exact parameters.
    if (!grant || grant.kind !== kind || grant.signature !== JSON.stringify(params || {})) return false;
    revoke(scope, 'consumed');
    return true;
  }

  function cancel(scope) {
    finish(scope, 'cancelled');
    revoke(scope, 'invalidated');
  }

  function state() {
    expire();
    const item = pending.get(null);
    return {
      pending: item ? { kind: item.kind, label: item.label, source: item.source, expiresAt: item.expiresAt } : null,
      grantKind: grants.get(null)?.kind || null,
      last,
    };
  }

  function isPending(scope, kind) {
    expire();
    return pending.get(scope)?.kind === kind;
  }

  return { issue, answer, consume, cancel, state, expire, isPending };
}

module.exports = { createApprovals };

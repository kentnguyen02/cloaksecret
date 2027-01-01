'use strict';

const NEXT = require('../http/next');

function createConsumerLocks({ ctx, confirmation, shieldConnectedNow, sendJson, broadcastScanChanged, cancelReveal }) {
  const locks = ctx.consumerLocks;
  const requestIds = new Map();

  function snapshot() {
    const locked = locks.list();
    return { locked, pending: locked.filter(id => confirmation.isPending(id, 'consumer-unlock')) };
  }

  function complete(reqId, granted) {
    for (const [appId, id] of requestIds) {
      if (id !== reqId) continue;
      requestIds.delete(appId);
      if (granted && confirmation.consume('consumer-unlock', { appId }, appId)) {
        try { locks.set(appId, false); }
        catch { return false; }
        broadcastScanChanged();
      }
      return true;
    }
  }

  function route(req, res, url, scope) {
    const match = /^\/admin\/consumer-locks(?:\/([a-z0-9_-]{1,64})\/(lock|unlock))?$/.exec(url.pathname);
    if (!match) return NEXT;
    if (scope !== 'page' && scope !== 'admin') return sendJson(res, 403, { error: 'dashboard_only' });
    const [, appId, action] = match;
    if (!appId && req.method === 'GET') return sendJson(res, 200, snapshot());
    if (!appId || req.method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' });

    if (action === 'lock') {
      const records = ctx.registry.list().map(r => ctx.registry.get(r.id))
        .filter(r => r?.bindings?.some(b => b.appId === appId));
      if (!records.length && !locks.has(appId)) return sendJson(res, 409, { error: 'no_app_binding' });
      try { locks.set(appId, true); }
      catch { return sendJson(res, 503, { error: 'lock_save_failed' }); }
      confirmation.cancel(appId);
      requestIds.delete(appId);
      for (const record of records) cancelReveal(record.id);
      broadcastScanChanged();
      return sendJson(res, 200, snapshot());
    }
    if (!locks.has(appId)) return sendJson(res, 200, snapshot());
    if (!shieldConnectedNow()) return sendJson(res, 409, { error: 'shield_not_connected' });
    const reqId = confirmation.issue('consumer-unlock', { appId }, 'Unlock API access for ' + appId + '?', scope, appId);
    requestIds.set(appId, reqId);
    return sendJson(res, 202, snapshot());
  }
  return { route, complete };
}

module.exports = { createConsumerLocks };

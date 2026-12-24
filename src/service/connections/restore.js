'use strict';

const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const NEXT = require('../http/next');

function createConnectionsRestore({
  sendJson, connectionState, ctx, broadcastScanChanged, historyStore,
}) {
  let restoringConnections = false;
  return async function route(req, res, url, scope) {
    if (req.method === 'POST' && url.pathname === '/admin/apps/undo') {
      if (scope !== 'page' && scope !== 'admin') return sendJson(res, 403, { error: 'admin_only' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let id;
      try { id = JSON.parse(rb.buffer.toString('utf8')).id; } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (connectionState.cloakAllBusy || restoringConnections) return sendJson(res, 409, { error: 'busy' });
      let result;
      try { result = ctx.undo.restore(id); } catch { result = { ok: false, error: 'undo-unavailable' }; }
      if (result.ok) broadcastScanChanged();
      historyStore.append({ kind: 'event', event: { action: 'undo', verdict: result.ok ? 'success' : 'fail', reason: result.error } });
      return sendJson(res, result.ok ? 200 : 409, result);
    }
    if (req.method === 'POST' && url.pathname === '/admin/apps/restore-connections') {
      if (scope !== 'page' && scope !== 'admin') return sendJson(res, 403, { error: 'admin_only' });
      if (restoringConnections) return sendJson(res, 409, { error: 'restore_in_progress' });
      restoringConnections = true;
      const messages = [];
      try {
        const { prepareRemoval } = require('../../cloak-core/integration/removal');
        const rb = await readBody(req, JSON_BODY_LIMIT);
        if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
        let apps;
        if (rb.buffer.length) {
          try {
            const body = JSON.parse(rb.buffer.toString('utf8'));
            if (!body || typeof body !== 'object' || Array.isArray(body)) {
              return sendJson(res, 400, { error: 'invalid_selection' });
            }
            if (body.checkEmpty === true) {
              const ok = await prepareRemoval('http://127.0.0.1:' + ctx.boundPort, { confirm: () => false, out() {} });
              return sendJson(res, ok ? 200 : 409, { ok, remaining: !ok });
            }
            apps = Object.keys(body).length === 0 && !Array.isArray(body) ? undefined : body.apps ?? null;
          }
          catch { return sendJson(res, 400, { error: 'invalid_json' }); }
          if (apps !== undefined && (!Array.isArray(apps) || !apps.length || apps.length > 100 ||
              new Set(apps.map(a => a?.id)).size !== apps.length ||
              apps.some(a => typeof a?.id !== 'string' || !a.id || !Array.isArray(a.targets) || !a.targets.length ||
                a.targets.some(id => typeof id !== 'string' || !id)))) {
            return sendJson(res, 409, { error: 'invalid-selection' });
          }
        }
        const results = [];
        for (const selection of apps || [null]) {
          const ok = await prepareRemoval('http://127.0.0.1:' + ctx.boundPort, {
            selection, confirm: () => true,
            out: message => { if (messages.length < 30) messages.push(message); },
          });
          results.push({ app: selection?.id, ok });
        }
        const ok = results.every(r => r.ok);
        const empty = await prepareRemoval('http://127.0.0.1:' + ctx.boundPort, { confirm: () => false, out() {} });
        return sendJson(res, ok ? 200 : 409, { ok, messages, results, remaining: !empty });
      } finally {
        restoringConnections = false;
      }
    }
    return NEXT;
  };
}

module.exports = { createConnectionsRestore };

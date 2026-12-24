'use strict';

const crypto = require('node:crypto');
const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const { scopeExpired, makeHandoffScope, safeUrl } = require('../handoffScope');
const NEXT = require('../http/next');

function createHistoryHandoff({
  sendJson, handoffScopes, saveProofs, secretsById, registry, handoffAppCatalog, proxyUrlFor,
  handoffScopeSweep, publicHandoff,
}) {
  return async function route(req, res, url, scope) {
    if (req.method === 'POST' && ['/admin/history/handoff', '/admin/history/handoff/copied'].includes(url.pathname)) {
      if (scope !== 'admin' && scope !== 'page') return sendJson(res, 403, { error: 'admin_only' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (url.pathname.endsWith('/copied')) {
        const approved = handoffScopes.get(payload?.handoffId);
        if (scopeExpired(approved)) return sendJson(res, 409, { error: 'handoff-expired' });
        return sendJson(res, 200, { ok: true, credentialId: approved.credentialId });
      }
      const proof = saveProofs.get(payload?.credentialId);
      const saved = secretsById.get(payload?.credentialId);
      if (!proof || !saved || proof.saveProof !== payload.saveProof || Date.now() - proof.at > 30 * 60 * 1000 ||
          proof.fingerprint !== crypto.createHmac('sha256', saved).update(proof.saveProof).digest('hex')) {
        return sendJson(res, 403, { error: 'save-required' });
      }
      const record = registry.get(payload?.credentialId);
      const scopeResult = makeHandoffScope({ payload, record, appCatalog: handoffAppCatalog(),
        proxyUrl: proxyUrlFor(record?.upstream?.baseUrl || payload?.upstreamUrl),
        usedReferences: new Set(registry.list().flatMap(item => [item.reference, ...(item.bindings || []).map(binding => binding.reference)]).filter(Boolean)) });
      if (scopeResult.error) {
        const status = ['raw-secret-not-accepted', 'invalid-handoff', 'invalid-app-scope', 'unsupported-protocol', 'invalid-url', 'invalid-proxy-url', 'proxy-mismatch', 'invalid-provider', 'invalid-provider-name', 'invalid-model'].includes(scopeResult.error) ? 400
          : ['app-not-approved', 'provider-mismatch', 'destination-mismatch'].includes(scopeResult.error) ? 403 : 409;
        return sendJson(res, status, { error: scopeResult.error, ...(scopeResult.app ? { app: scopeResult.app } : {}) });
      }
      const handoff = scopeResult.value;
      if (payload.proxyUrl && safeUrl(payload.proxyUrl) !== handoff.proxyUrl) return sendJson(res, 400, { error: 'proxy-mismatch' });
      handoffScopes.set(handoff.handoffId, handoff);
      handoffScopeSweep();
      return sendJson(res, 200, publicHandoff(handoff));
    }
    return NEXT;
  };
}

module.exports = { createHistoryHandoff };

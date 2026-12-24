'use strict';

const { CLOAK_PROTOCOLS, CLOAK_PROTOCOL_NAMES } = require('../../cloak-core/endpointProtocol');
const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const { isReference } = require('../../cloak-core/reference');
const { MAX_SECRET_CHARS } = require('../../cloak-core/store');
const NEXT = require('../http/next');

function createCredentialsVerification({
  logger, sendJson, registry, probeCredential, historyStore, syncSecrets, connectionState, rotation,
  scanApps, buildVaultView, scanRootsFor, ctx, keyIdSecret, keyRows, credentialTargetChanged,
  secretsById, store, redactor, modelCalls, broadcastScanChanged,
}) {
  return async function route(req, res, url, scope) {
    // connection test ("one click, one diagnosis"): the shared probeCredential.
    const testMatch = /^\/admin\/credentials\/(cred_[0-9a-f]{24})\/test$/.exec(url.pathname);
    if (req.method === 'POST' && testMatch) {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('connection-test-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Connection tests are a dashboard action.' });
      }
      const rec = registry.get(testMatch[1]);
      if (!rec || rec.status !== 'active') return sendJson(res, 404, { error: 'not_found' });
      const bindings = [...new Map((rec.bindings || []).filter(b => CLOAK_PROTOCOLS.has(b.protocol))
        .map(b => [b.protocol, b])).values()];
      const targets = bindings.length ? bindings.map(b => ({ ...rec, reference: b.reference, bindingId: b.id, protocol: b.protocol, templateApi: b.templateApi })) : [rec];
      const outcomes = [];
      for (const target of targets) {
        const result = await probeCredential(target, { rateLimited: outcomes.length === 0 });
        outcomes.push(result);
        if (result.verdict === 'rate-limited') break;
      }
      let outcome = outcomes.find(result => result.verdict !== 'working') || outcomes[0];
      if (outcomes.length > 1) outcome = { ...outcome,
        steps: outcomes.flatMap((result, i) => result.steps.map(step => ({ ...step,
          detail: CLOAK_PROTOCOL_NAMES.get(targets[i].protocol) + ': ' + step.detail }))),
        attempts: outcomes.flatMap(result => result.attempts || []),
      };
      if (outcome.verdict === 'rate-limited') {
        return sendJson(res, 429, { error: 'test_too_frequent', retryAfterMs: outcome.retryAfterMs });
      }
      const HINTS = {
        'not-routable': 'No destination yet. Copy the vendor\'s base URL (from their docs), then copy the key again — they pair automatically.',
        'working': 'This key works. Point the app at the proxy base URL with the reference as the key.',
        'auth-rejected': 'The vendor was reached but rejected this key. If the vendor URL was paired to the wrong vendor, delete this credential and re-cloak. If the key was rotated at the vendor, use Refresh with the new key.',
        'reachable': 'The vendor is reachable and the key was accepted at the transport level, but neither /v1/models nor /v1/chat/completions answered with an auth verdict. Real requests are what matter — try the app.',
        'vendor-error': 'The vendor answered with an error. This is usually temporary (rate limit, vendor outage) — retry, or check the vendor status page.',
        'unreachable': 'The vendor could not be reached from this machine. Check your internet connection, or the vendor may be down.',
      };
      // F03-4: the destination answered, so an unverified binding is verified now.
      if (outcome.verdict === 'working' || outcome.verdict === 'reachable' || outcome.verdict === 'auth-rejected') {
        registry.markUpstreamVerified(rec.id);
      }
      logger.event('connection-test', { id: rec.id.slice(0, 12), verdict: outcome.verdict, ...(outcome.status ? { status: outcome.status } : {}) });
      historyStore.append({
        kind: 'event',
        event: {
          action: 'connection-test',
          subject: rec.id,
          verdict: outcome.verdict === 'working' ? 'success' : 'fail',
          reason: outcome.status ? `${outcome.verdict} (${outcome.status})` : outcome.verdict,
        },
      });
      return sendJson(res, 200, { verdict: outcome.verdict, steps: outcome.steps, attempts: outcome.attempts, hint: HINTS[outcome.verdict] || 'Unclear result — retry.' });
    }
    const refreshMatch = /^\/admin\/credentials\/(cred_[0-9a-f]{24})\/refresh$/.exec(url.pathname);
    if (req.method === 'POST' && refreshMatch) {
      if (scope !== 'admin') {
        logger.security('credential-refresh-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Key rotation needs the composer opened with the admin launch URL (printed when the service starts).' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (payload?.rollback !== undefined) {
        syncSecrets();
        const ok = !connectionState.cloakAllBusy && rotation.rollback(refreshMatch[1], payload.rollback);
        return sendJson(res, ok ? 200 : 409, ok ? { ok } : { error: 'rollback-expired-or-changed' });
      }
      const newValue = payload?.value;
      if (typeof newValue !== 'string' || !newValue.trim() || isReference(newValue) || newValue.length > MAX_SECRET_CHARS) {
        return sendJson(res, 400, { error: 'invalid_value' });
      }
      syncSecrets();
      const rec = registry.get(refreshMatch[1]);
      if (!rec || rec.status !== 'active') return sendJson(res, 404, { error: 'not_found' });
      const shared = rec.bindings?.length > 1 || rec.pausedSlots?.length > 0;
      let selected;
      if (payload.targetId && !connectionState.cloakAllBusy) {
        const scan = scanApps(buildVaultView(), { ...scanRootsFor('owner'), values: true, proxyUrl: ctx.proxyBaseUrl, keyIdSecret });
        const hits = keyRows(scan).filter(({ k }) => k.credentialId === rec.id && k.targetId === payload.targetId);
        if (hits.length === 1) selected = hits[0].k;
      }
      if (payload.targetId !== undefined
        ? !(selected?.canRotateBinding || (!selected?.bindingId && !rec.bindings?.length && !shared && selected?.canEditCredential))
        : shared || rec.bindings?.length || credentialTargetChanged(payload, rec.id)) {
        return sendJson(res, 409, { error: 'shared-or-changed-key' });
      }
      if (ctx.requestActive(selected?.bindingId, rec.id)) {
        return sendJson(res, 409, { error: 'request-active', detail: 'Wait for this key’s request to finish, then retry.' });
      }
      const group = payload.targets !== undefined;
      const eligible = () => {
        if (connectionState.cloakAllBusy) return false;
        if (!payload.targetId) return !group && !credentialTargetChanged(payload, rec.id);
        const scan = scanApps(buildVaultView(), { ...scanRootsFor('owner'), values: true, proxyUrl: ctx.proxyBaseUrl, keyIdSecret });
        const keys = keyRows(scan).map(row => row.k).filter(k => k.credentialId === rec.id);
        if (!group) return keys.some(k => k.targetId === selected.targetId && (k.canRotateBinding || k.canEditCredential));
        return payload.verify === true && Array.isArray(payload.targets) && !rec.pausedSlots?.length &&
          keys.length === rec.bindings?.length && keys.length === payload.targets.length &&
          new Set(keys.map(k => k.bindingId)).size === keys.length &&
          keys.every(k => k.canRotateBinding && payload.targets.includes(k.targetId));
      };
      if (group && !eligible()) return sendJson(res, 409, { error: 'shared-or-changed-key' });
      if (payload.verify === true) {
        if ([...secretsById.values()].includes(newValue)) return sendJson(res, 409, { error: 'key-already-in-vault' });
        const prior = store.get(rec.id);
        const shape = rotation.signature(rec);
        const bindings = (rec.bindings || []).filter(b => group || b.id === selected?.bindingId);
        if (!await rotation.verify(rec, newValue, bindings)) {
          return sendJson(res, 422, { error: 'probe-failed', detail: 'The provider did not accept the new key. Current keys were kept.' });
        }
        syncSecrets();
        if (shape !== rotation.signature(registry.get(rec.id)) || store.get(rec.id) !== prior ||
            ctx.requestActive(null, rec.id) || [...secretsById.values()].includes(newValue) || !eligible()) {
          return sendJson(res, 409, { error: 'shared-or-changed-key' });
        }
      }
      if (shared && !group) {
        if ([...secretsById.values()].includes(newValue)) {
          return sendJson(res, 409, { error: 'key-already-in-vault' });
        }
        let stagedId, credentialId;
        try {
          credentialId = registry.splitBinding(rec.id, selected, id => {
            store.put(id, newValue);
            stagedId = id;
          });
        } catch {
          if (stagedId) {
            try { store.remove(stagedId); }
            catch { logger.security('refresh-cleanup-failed', { id: stagedId.slice(0, 12) }); }
          }
          logger.security('binding-refresh-failed', { id: rec.id.slice(0, 12) });
          return sendJson(res, 500, { error: 'store_unavailable' });
        }
        if (!credentialId) return sendJson(res, 409, { error: 'shared-or-changed-key' });
        rotation.forget(rec.id);
        const rollback = payload.verify === true ? rotation.remember(credentialId, store.get(rec.id), rec.id) : undefined;
        secretsById.set(credentialId, newValue);
        redactor.register(newValue, credentialId);
        modelCalls.delete(selected.bindingId);
        broadcastScanChanged();
        logger.security('binding-refreshed', { id: credentialId.slice(0, 12), bindingId: selected.bindingId });
        return sendJson(res, 200, { ok: true, credentialId, rollback, reference: selected.reference,
          note: 'Key saved for this app only. Other apps still use the old key.' });
      }
      const oldValue = store.get(rec.id);
      try {
        store.put(rec.id, newValue);
      } catch {
        logger.security('refresh-store-failed', { id: rec.id.slice(0, 12) });
        return sendJson(res, 500, { error: 'store_unavailable' });
      }
      for (const b of rec.bindings || []) modelCalls.delete(b.id);
      rotation.forget(rec.id);
      const rollback = payload.verify === true ? rotation.remember(rec.id, oldValue) : undefined;
      secretsById.set(rec.id, newValue);
      broadcastScanChanged();
      if (typeof oldValue === 'string') redactor.unregister(oldValue);
      redactor.register(newValue, rec.id);
      logger.security('credential-refreshed', { id: rec.id.slice(0, 12) });
      return sendJson(res, 200, {
        ok: true,
        reference: rec.reference, rollback,
        note: 'Key saved under the same reference. Test each app with the new key before you revoke the old key at the provider.',
      });
    }
    return NEXT;
  };
}

module.exports = { createCredentialsVerification };

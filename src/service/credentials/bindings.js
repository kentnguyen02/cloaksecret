'use strict';

const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const { getProvider, providerNames } = require('../../cloak-core/policy');
const NEXT = require('../http/next');

function createCredentialsBindings({
  logger, sendJson, customProviders, demo, registry, credentialTargetChanged, historyStore,
  deleteCredentialRecord, resolveUpstreamBinding, assertPublicDestination, isUnresolvedOnly,
}) {
  return async function route(req, res, url, scope) {
    const reclassMatch = /^\/admin\/credentials\/(cred_[0-9a-f]{24})\/reclassify$/.exec(url.pathname);
    if (req.method === 'POST' && reclassMatch) {
      if (scope !== 'admin') {
        logger.security('credential-reclassify-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Re-classifying a key needs the admin launch URL (printed when the service starts).' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const target = getProvider(payload?.provider, customProviders());
      if (!target) return sendJson(res, 400, { error: 'unknown_provider', supported: providerNames(demo, customProviders()) });
      const updated = registry.reclassify(reclassMatch[1], { provider: payload.provider, allowedPathPrefixes: [...target.allowedPathPrefixes] });
      if (!updated) return sendJson(res, 404, { error: 'not_found' });
      logger.event('credential-reclassified', { id: reclassMatch[1].slice(0, 12), provider: payload.provider });
      return sendJson(res, 200, { id: updated.id, provider: updated.provider, reference: updated.reference });
    }
    const discoveryMatch = /^\/admin\/credentials\/(cred_[0-9a-f]{24})\/discovery$/.exec(url.pathname);
    if (req.method === 'POST' && discoveryMatch) {
      if (scope !== 'admin') {
        logger.security('credential-discovery-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Toggling metadata discovery needs the admin launch URL (printed when the service starts).' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof payload?.enabled !== 'boolean') return sendJson(res, 400, { error: 'invalid_enabled', hint: 'Body must be {"enabled":true|false}.' });
      const rec = registry.get(discoveryMatch[1]);
      if (!rec || rec.status !== 'active') return sendJson(res, 404, { error: 'not_found' });
      if (credentialTargetChanged(payload, rec.id)) return sendJson(res, 409, { error: 'shared-or-changed-key' });
      const updated = registry.setPolicyFlag(discoveryMatch[1], { allowDiscovery: payload.enabled });
      if (!updated) return sendJson(res, 404, { error: 'not_found' });
      logger.security('credential-discovery-set', { id: discoveryMatch[1].slice(0, 12), enabled: payload.enabled });
      historyStore.append({ kind: 'event', event: { action: 'discovery', subject: discoveryMatch[1], verdict: payload.enabled ? 'enabled' : 'disabled', reason: null } });
      return sendJson(res, 200, { id: updated.id, allowDiscovery: payload.enabled });
    }
    const delMatch = /^\/admin\/credentials\/(cred_[0-9a-f]{24})$/.exec(url.pathname);
    if (req.method === 'DELETE' && delMatch) {
      // deletion is a PAGE power (mirrors creation, pentest P5);
      // deleting destroys, it never discloses. the page's two-step Confirm is the human gate.
      // reclassify and bind stay admin-only: those REDIRECT a key's destination.
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('credential-delete-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Credential deletion is a dashboard action.' });
      }
      const id = delMatch[1];
      let removed;
      try {
        removed = deleteCredentialRecord(id);
      } catch (e) {
        if (!/instant-forget-persist-failed/.test(String(e && e.message))) throw e;
        logger.security('credential-delete-instant-forget-failed', { id: id.slice(0, 12) });
        return sendJson(res, 503, { error: 'instant_forget_unavailable', hint: 'The delete was refused: its InstantForget record could not be persisted, so the key would re-list after a restart.' });
      }
      logger.event('credential-deleted', { id: id.slice(0, 12), existed: removed });
      return sendJson(res, 200, {
        deleted: removed,
        note: 'Local deletion removes the stored secret and its reference mapping. It does NOT revoke the key at the provider — revoke it in the provider console.',
      });
    }
    const rewindMatch = /^\/admin\/shield\/rewind\/(cred_[0-9a-f]{24})$/.exec(url.pathname);
    if (req.method === 'DELETE' && rewindMatch) {
      if (scope !== 'shield' && scope !== 'admin') {
        logger.security('rewind-delete-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only' });
      }
      const id = rewindMatch[1];
      const outcome = registry.removeIfUnused(id);
      if (!outcome.removed) {
        if (outcome.reason === 'in_use') logger.event('rewind-kept-in-use', { id: id.slice(0, 12) });
        return sendJson(res, 200, { deleted: false, reason: outcome.reason });
      }
      deleteCredentialRecord(id, true, { instantForget: false });
      logger.event('credential-rewind-deleted', { id: id.slice(0, 12) });
      return sendJson(res, 200, { deleted: true });
    }
    const bindMatch = /^\/admin\/credentials\/(cred_[0-9a-f]{24})\/bind$/.exec(url.pathname);
    if (req.method === 'POST' && bindMatch) {
      if (scope !== 'admin') {
        logger.security('credential-bind-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Pairing here needs the admin launch URL (printed when the service starts). The clipboard flow works without it: copy the vendor URL, then the key.' });
      }
      const rec = registry.get(bindMatch[1]);
      if (!rec || rec.status !== 'active') return sendJson(res, 404, { error: 'not_found' });
      if (getProvider(rec.provider, customProviders())) return sendJson(res, 409, { error: 'table-routed', hint: 'This key already routes through its built-in provider table entry — no pairing needed.' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const bind = resolveUpstreamBinding(payload?.upstreamUrl);
      if (!bind.ok) return sendJson(res, 400, { error: 'invalid_url', hint: bind.error });
      const dest = await assertPublicDestination(bind.upstream.baseUrl);
      if (!dest.ok) {
        if (!isUnresolvedOnly(dest)) {
          logger.security('credential-bind-destination-refused', { reason: dest.error });
          return sendJson(res, 400, { error: 'invalid_url', hint: dest.error });
        }
        bind.upstream = { ...bind.upstream, verified: false, verifyError: dest.error };
        logger.event('credential-bind-destination-unverified', { host: bind.upstream.host });
      }
      if (rec.upstream && bind.upstream.baseUrl === rec.upstream.baseUrl) {
        return sendJson(res, 200, { ok: true, upstreamHost: bind.upstream.host, reference: rec.reference, note: 'already bound to this URL' });
      }
      if (credentialTargetChanged(payload, rec.id)) return sendJson(res, 409, { error: 'shared-or-changed-key' });
      const r = registry.setUpstream(rec.id, bind.upstream);
      if (!r || !r.ok) {
        historyStore.append({ kind: 'event', event: { action: 'bind', subject: rec.id, verdict: 'fail', reason: (r && r.reason) || 'already-bound' } });
        return sendJson(res, 409, { error: 'already-bound', hint: 'This credential has been used, so its binding is permanent. Delete the credential and re-cloak to change the vendor.' });
      }
      historyStore.append({ kind: 'event', event: { action: r.rebound ? 'rebind' : 'bind', subject: rec.id, verdict: 'success', reason: r.rebound ? 'never-used binding corrected (manual bind)' : null } });
      logger.security('credential-bound-manual', { id: rec.id.slice(0, 12), host: bind.upstream.host, rebound: !!r.rebound });
      return sendJson(res, 200, { ok: true, rebound: !!r.rebound, upstreamHost: bind.upstream.host, reference: rec.reference });
    }
    return NEXT;
  };
}

module.exports = { createCredentialsBindings };

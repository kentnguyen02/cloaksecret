'use strict';

const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT, PROXY_BODY_LIMIT } = require('../http/limits');
const { MAX_SECRET_CHARS } = require('../../cloak-core/store');
const { isReference } = require('../../cloak-core/reference');
const { getProvider, providerNames } = require('../../cloak-core/policy');
const { scrubText } = require('../../cloak-core/scrubber');
const { classOf } = require('../../cloak-core/classify');
const { storeDetectedSecret } = require('../../cloak-core/vault');
const NEXT = require('../http/next');

function createCredentialsRoutes({
  logger, sendJson, vaultDamagedCount, demo, registry, maxCredentials, customProviders, store,
  secretsById, redactor, savedForSetup, ctx, copied, scrubLimiter, callerKey, syncSecrets, swapLimiter,
  composerValue, repairCapturedEndpoint, resolveUpstreamBinding, assertPublicDestination, isUnresolvedOnly, fireDecoyHit,
  historyStore,
}) {
  return async function route(req, res, url, scope) {
    if (req.method === 'POST' && url.pathname === '/admin/credentials') {
      // Scope note (honest, pentest P5): creating a credential is a PAGE power, the
      // composer's core feature. Planting a value the caller already knows is not an
      // escalation (the vault is not an integrity boundary for attacker-known values).
      // mcp/shield have no create path.
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('credential-create-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Credential creation is a dashboard action.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const { value, provider: prov, label } = payload || {};
      if (typeof value !== 'string' || value.length === 0 || value.length > MAX_SECRET_CHARS) {
        return sendJson(res, 400, { error: 'invalid_value' });
      }
      // owner #3 (2026-12-09): pasting an existing CLOAK_REF here would vault a ref as a
      // "secret"; every later copy of that ref would then swap against itself. refuse at the door.
      if (isReference(value)) {
        return sendJson(res, 400, { error: 'ref_value', hint: 'That value is already a Cloak reference. Place it in your app config; only the REAL key (or an uncloaked secret) is stored here.' });
      }
      const damaged = vaultDamagedCount();
      if (damaged > 0) {
        logger.security('credential-create-refused-vault-damaged', { damaged });
        return sendJson(res, 503, {
          error: 'vault_damaged',
          detail: 'A stored credential cannot be read, so storing a new one could duplicate it. Run `cloak doctor` to see the damaged record.',
        });
      }
      if (prov === 'mock-provider' && !demo) {
        return sendJson(res, 400, { error: 'mock_provider_disabled', detail: 'Production mode has no demo provider. Use a real provider key, or start with --demo.' });
      }
      if (registry.list().length >= maxCredentials) {
        logger.security('credential-cap-reached', { route: 'create' });
        return sendJson(res, 409, { error: 'credential_cap_reached', hint: `The vault holds the maximum of ${maxCredentials} credentials. Delete one first.` });
      }
      const real = getProvider(prov, customProviders());
      // 'generic' = protect-only (no proxy destination): unknown vendors, entropy findings.
      if (!real && prov !== 'generic') return sendJson(res, 400, { error: 'unknown_provider', supported: providerNames(demo, customProviders()) });
      const referenceTag = payload.referenceTag === undefined ? null : String(payload.referenceTag);
      if (referenceTag !== null && !/^[A-Za-z0-9]{1,24}$/.test(referenceTag)) {
        return sendJson(res, 400, { error: 'invalid_reference_tag' });
      }
      const caps = {};
      if (payload.maxRequests !== undefined) {
        if (!Number.isInteger(payload.maxRequests) || payload.maxRequests < 1) return sendJson(res, 400, { error: 'invalid_max_requests' });
        caps.maxRequests = payload.maxRequests;
      }
      if (payload.rateLimit !== undefined) {
        const rl = payload.rateLimit || {};
        if (!Number.isInteger(rl.count) || rl.count < 1 || !Number.isInteger(rl.windowMs) || rl.windowMs < 100) {
          return sendJson(res, 400, { error: 'invalid_rate_limit' });
        }
        caps.rateLimit = { count: rl.count, windowMs: rl.windowMs };
      }
      let created;
      try {
        created = registry.create({
          provider: prov, referenceTag, label,
          policy: { allowedPathPrefixes: real ? [...real.allowedPathPrefixes] : [], ...caps },
        });
        store.put(created.id, value);
      } catch (e) {
        if (created) registry.remove(created.id);
        return sendJson(res, 500, { error: 'store_write_failed' });
      }
      secretsById.set(created.id, value);
      redactor.register(value, created.id);
      logger.event('credential-created', { id: created.id.slice(0, 12), provider: prov, storageMode: store.storageModeName });
      return sendJson(res, 201, {
        id: created.id, reference: created.reference, provider: prov, ...savedForSetup(created.id),
        storageMode: store.storageModeName,
        proxyBaseUrl: ctx.proxyBaseUrl,
        note: 'Reference is safe to place in agent-visible config. It will not authenticate directly with the provider; applications must use the Cloak proxy base URL.',
      });
    }
    if (req.method === 'GET' && url.pathname === '/admin/credentials') {
      // finding 19 (2026-11-20): explicit scope gate on the credentials list. page/shield see
      // full metadata, mcp a reduced projection.
      if (scope !== 'admin' && scope !== 'page' && scope !== 'shield' && scope !== 'mcp') {
        logger.security('credential-list-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The credential list is a dashboard/Shield view.' });
      }
      const full = scope !== 'mcp';
      const credentials = registry.list().map(r => {
        const routed = getProvider(r.provider, customProviders());
        const raw = registry.get(r.id);
        const row = {
          ...r,
          allowDiscovery: !!(raw && raw.policy && raw.policy.allowDiscovery === true),
          routable: !!routed,
          routing: (routed || r.upstream) ? 'proxy' : 'protect-only',
          upstreamVerified: r.upstream ? r.upstream.verified !== false : null,
        };
        if (!full) {
          return {
            id: row.id, reference: row.reference, provider: row.provider,
            status: row.status, createdAt: row.createdAt, caps: row.caps,
          };
        }
        if (copied.has(r.id)) row.copyOrder = copied.get(r.id);
        if (raw?.pausedSlots?.length || raw?.bindings?.some(b => b.disconnected)) row.hasDisconnectedBinding = true;
        // A6 (audit 2026-11-28): non-admin projections say decoy:false for everything, so a row
        // cannot reveal which world it came from. the Shield keeps the real value.
        if (scope !== 'admin' && scope !== 'shield') row.decoy = false;
        return row;
      });
      logger.event('credential-list', { count: credentials.length, scope });
      return sendJson(res, 200, { credentials });
    }
    // server-side exact-match replacement for the isolated Shield (Stage 2 Option A).
    // scope: page + shield (clipboard path) + admin. mcp is metadata-only.
    if (req.method === 'POST' && url.pathname === '/admin/scrub') {
      if (scope !== 'admin' && scope !== 'page' && scope !== 'shield') {
        logger.security('scrub-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Scrubbing is a dashboard/Shield action.' });
      }
      const scrubGate = scrubLimiter(await callerKey(req));
      if (!scrubGate.allowed) {
        logger.security('admin-scrub-rate-limited', { caller: await callerKey(req) });
        return sendJson(res, 429, { error: 'rate_limited', retryAfterMs: scrubGate.retryAfterMs });
      }
      const rb = await readBody(req, PROXY_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const text = typeof payload?.text === 'string' ? payload.text : null;
      if (text === null) return sendJson(res, 400, { error: 'invalid_text' });
      syncSecrets();
      const stored = new Map();
      for (const [id, v] of secretsById) {
        const rec = registry.get(id);
        if (rec) stored.set(v, rec.reference);
      }
      const result = scrubText(text, { stored, autocloak: 'off' });
      return sendJson(res, 200, { text: result.text, replacements: result.replacements });
    }
    if (req.method === 'POST' && url.pathname === '/admin/swap') {
      if (scope !== 'admin' && scope !== 'page' && scope !== 'shield') {
        logger.security('swap-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Swapping is a dashboard/Shield action.' });
      }
      const swapGate = swapLimiter(await callerKey(req));
      if (!swapGate.allowed) {
        logger.security('admin-swap-rate-limited', { caller: await callerKey(req) });
        return sendJson(res, 429, { error: 'rate_limited', retryAfterMs: swapGate.retryAfterMs });
      }
      const swapDamaged = vaultDamagedCount();
      if (swapDamaged > 0) {
        logger.security('credential-swap-refused-vault-damaged', { damaged: swapDamaged });
        return sendJson(res, 503, {
          error: 'vault_damaged',
          detail: 'A stored credential cannot be read, so this value cannot be checked against the vault. Run `cloak doctor` to see the damaged record.',
        });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const { provider } = payload || {};
      await repairCapturedEndpoint(payload, scope);
      const value = composerValue(payload, scope);
      if (payload?.captureId && !value) return sendJson(res, 409, { error: 'capture-or-destination-changed' });
      if (typeof value !== 'string' || value.length === 0 || value.length > MAX_SECRET_CHARS) {
        return sendJson(res, 400, { error: 'invalid_value' });
      }
      // owner #3 (2026-12-09): swapping an existing CLOAK_REF would vault a ref as a "secret"
      // and later re-swap itself. storeDetectedSecret refuses this too (choke point); the API
      // answers with a plain-language 400 so Shield/dashboard surfaces know why.
      if (isReference(value)) {
        return sendJson(res, 400, { error: 'ref_value', hint: 'That value is already a Cloak reference, not a secret. Nothing to swap.' });
      }
      syncSecrets();
      // universal routing (2026-11-05): the owner's clipboard carries the vendor base URL; the pairing becomes the binding.
      const bind = resolveUpstreamBinding(payload?.upstreamUrl);
      if (bind.ok) {
        // M7 (audit 2026-11-12): the destination must also RESOLVE to a public address.
        const dest = await assertPublicDestination(bind.upstream.baseUrl);
        if (!dest.ok) {
          if (!isUnresolvedOnly(dest)) {
            logger.security('credential-swap-destination-refused', { reason: dest.error });
            return sendJson(res, 400, { error: 'invalid_url', hint: dest.error });
          }
          bind.upstream = { ...bind.upstream, verified: false, verifyError: dest.error };
          logger.event('credential-swap-destination-unverified', { host: bind.upstream.host });
        }
      }
      if (payload.captureId && composerValue(payload, scope) !== value) return sendJson(res, 409, { error: 'capture-unavailable' });
      for (const [id, v] of secretsById) {
        if (v === value) {
          const rec = registry.get(id);
          if (rec) {
            // decoy alarm (silent): something just swapped a FAKE key.
            if (rec.decoy) fireDecoyHit('swap', id);
            let bound = null;
            let bindNote;
            if (getProvider(rec.provider, customProviders())) {
            } else if (rec.upstream) {
              if (bind.ok && bind.upstream.baseUrl !== rec.upstream.baseUrl) bindNote = 'already-bound: the destination was fixed when the key was cloaked and cannot be repointed through this API';
            } else if (bind.ok) {
              const r = registry.setUpstream(id, bind.upstream);
              if (r && r.ok) bound = bind.upstream;
            }
            const effective = getProvider(rec.provider, customProviders()) || rec.upstream;
            historyStore.append({ kind: 'event', event: { action: 'pair', subject: id, verdict: 'success', reason: 'already-stored' } });
            return sendJson(res, 200, {
              reference: rec.reference, created: false, id, ...(scope === 'shield' ? {} : savedForSetup(id)),
              provider: rec.provider,
              routing: effective ? 'proxy' : 'protect-only',
              upstreamHost: (bound || rec.upstream)?.host || undefined,
              note: bindNote || (!bind.ok ? bind.error : undefined),
            });
          }
        }
      }
      if (payload.captureId) return sendJson(res, 409, { error: 'capture-unavailable' });
      const cls = classOf(value, { name: typeof payload?.name === 'string' ? payload.name : null });
      if (cls.class === 'pub') {
        logger.event('swap-skipped-public', { provider: cls.provider });
        return sendJson(res, 200, { reference: null, created: false, class: 'pub', provider: cls.provider, note: cls.note });
      }
      if (registry.list().length >= maxCredentials) {
        logger.security('credential-cap-reached', { route: 'swap' });
        return sendJson(res, 409, { error: 'credential_cap_reached', hint: `The vault holds the maximum of ${maxCredentials} credentials. Delete one first.` });
      }
      const created = storeDetectedSecret({
        registry, store, value,
        provider: typeof provider === 'string' ? provider : 'generic',
        label: 'swapped from clipboard',
        upstream: bind.ok ? bind.upstream : null,
        customByName: customProviders(),
      });
      secretsById.set(created.id, value);
      redactor.register(value, created.id);
      const storedRecord = registry.get(created.id);
      const routed = getProvider(storedRecord.provider, customProviders()) || storedRecord.upstream;
      const routing = routed ? 'proxy' : 'protect-only';
      const note = routed
        ? undefined
        : 'No proxy destination yet: this ref protects the key at rest and in AI chats, but a vendor config using it directly will fail. Copy the key TOGETHER with its API base URL and Cloak binds the destination automatically.';
      logger.event('credential-swap-created', { id: created.id.slice(0, 12), provider: provider || 'generic', routing, upstreamHost: storedRecord.upstream?.host });
      historyStore.append({ kind: 'event', event: { action: 'pair', subject: created.id, verdict: 'success', reason: bind.ok ? null : 'unbound (no usable vendor URL)' } });
      return sendJson(res, 200, {
        reference: created.reference, created: true, id: created.id, ...(scope === 'shield' ? {} : savedForSetup(created.id)), provider: storedRecord.provider, routing,
        upstreamHost: storedRecord.upstream?.host || undefined,
        note: bind.ok ? note : (note ? note + ' (the URL on the clipboard was not usable: ' + bind.error + ')' : note),
      });
    }
    return NEXT;
  };
}

module.exports = { createCredentialsRoutes };

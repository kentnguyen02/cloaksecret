'use strict';

const crypto = require('node:crypto');
const net = require('node:net');
const { maskValue: maskHistoryValue } = require('../../cloak-core/history');
const { inferAuthStyle, isPrivateAddress, upstreamUrlError } = require('../../cloak-core/policy');
const { secretVariants } = require('../../cloak-core/variants');
const { createCallerAttribution } = require('../callerAttribution');
const { JSON_BODY_LIMIT } = require('../http/limits');
const { readBody } = require('../requestBody');
const { createForwarder } = require('./forward');

function createProxyHandlers({
  options, demo, modelPort, modelBackendUrl, providerPort, ctx, identity, historyStore, logger,
  syncSecrets, secretsById, probeToken, registry, retiredDecoyValues, fireDecoyHit, recordForRawKey,
  trackPending, pendingByBinding, pendingByCredential, modelCalls, sendScanEvent, customProviders,
  store, sendJson, timingSafeEqualStr, getCallerApps, getRotation,
}) {
  // count of stored secrets in the text, as plaintext or in a common re-encoding.
  function countLeaks(text) {
    syncSecrets();
    let n = 0;
    for (const v of secretsById.values()) {
      if (text.includes(v) || secretVariants(v).some(x => text.includes(x))) n++;
    }
    return n;
  }

  async function handleChat(req, res) {
    const rb = await readBody(req, JSON_BODY_LIMIT);
    if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
    let payload;
    try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
    const message = typeof payload?.message === 'string' ? payload.message : null;
    if (message === null) return sendJson(res, 400, { error: 'invalid_message' });

    // FINAL model gate: no raw secret reaches the model. fail closed.
    const matched = countLeaks(message);
    if (matched > 0) {
      logger.security('model-gate-blocked', { matchedCount: matched, length: message.length });
      return sendJson(res, 422, { error: 'blocked_secret_detected', verified: false, reply: null });
    }

    const backend = demo ? `http://127.0.0.1:${modelPort}/v1/messages` : (modelBackendUrl ? `${modelBackendUrl.replace(/\/+$/, '')}/v1/messages` : null);
    if (!backend) {
      logger.security('model-backend-unconfigured', {});
      return sendJson(res, 503, {
        error: 'model_backend_unconfigured',
        detail: 'Production mode has no demo model. Set CLOAK_MODEL_BACKEND_URL (POST {message} -> 200 {reply}) or start with --demo.',
        verified: false, reply: null,
      });
    }

    let upstream;
    try {
      upstream = await fetch(backend, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ message }),
        signal: AbortSignal.timeout(10000),
      });
    } catch (e) {
      logger.security('model-backend-unreachable', { code: e?.cause?.code || e?.name || 'unknown' });
      return sendJson(res, 503, { error: 'verification_backend_unavailable', verified: false, reply: null });
    }
    if (!upstream.ok) {
      logger.security('model-backend-error', { status: upstream.status });
      return sendJson(res, 502, { error: 'model_backend_error', verified: false, reply: null });
    }
    const data = await upstream.json().catch(() => null);
    if (!data || typeof data.reply !== 'string') {
      return sendJson(res, 502, { error: 'model_backend_error', verified: false, reply: null });
    }
    logger.event('chat-forwarded', { length: message.length, checkedSecrets: secretsById.size, verified: true });
    return sendJson(res, 200, { reply: data.reply, verification: { verified: true, checkedSecrets: secretsById.size } });
  }

  // validate a cloak-time upstream binding (universal routing, 2026-11-05): https +
    // public domain; loopback http only under CLOAK_ALLOW_LOCAL_UPSTREAMS. M7/S9
    // (audit 2026-11-12): a destination resolving to a private/loopback/link-local address
    // is refused at BIND time. F03-4: a name that does not resolve
    // right now is MISSING, not refused: store unverified. its forward-time half is superseded
    // by (2A): the dial now refuses an unresolved host outright. only a
    // destination that DOES resolve somewhere private is a refusal.
  function isUnresolvedOnly(dest) {
    return !!dest && dest.ok === false && dest.error === 'destination-unresolved';
  }

  async function assertPublicDestination(baseUrl) {
    let parsed;
    try { parsed = new URL(baseUrl); } catch { return { ok: false, error: 'invalid-url' }; }
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (host === '127.0.0.1' || host === 'localhost' || host === '::1') {
      if (process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS !== '1') return { ok: false, error: 'local-destination-not-allowed' };
      return { ok: true };
    }
    // F03-5 (audit 2026-11-28): 0.0.0.0 is the unspecified address, not loopback.
    let addrs;
    if (net.isIP(host)) {
      // a literal IP needs no resolver; its text IS the answer.
      addrs = [{ address: host, family: net.isIP(host) }];
    } else {
      // F03-4: resolution goes through the boot's dnsLookup seam.
      const lookup = options.dnsLookup
        || (async (h) => require('node:dns').promises.lookup(h, { all: true }));
      try {
        addrs = await lookup(host);
      } catch {
        // fail closed: a resolver that cannot answer leaves the binding unverified and blocked.
        logger.security('upstream-dns-unresolved', { host, verdict: 'refused' });
        return { ok: false, error: 'destination-unresolved' };
      }
      if (!addrs || addrs.length === 0) return { ok: false, error: 'destination-unresolved' };
    }
    for (const a of addrs) {
      if (isPrivateAddress(a.address)) return { ok: false, error: 'private-destination-not-allowed' };
    }
    return { ok: true, addrs };
  }

  function resolveUpstreamBinding(rawUrl) {
    if (typeof rawUrl !== 'string' || rawUrl.length === 0) return { ok: false, error: 'no-url' };
    if (rawUrl.length > 2048) return { ok: false, error: 'url-too-long' };
    let parsed;
    try { parsed = new URL(rawUrl); } catch { return { ok: false, error: 'invalid-url' }; }
    const host = parsed.hostname.toLowerCase();
    const hostKey = host.replace(/^\[|\]$/g, '');
    const isLoopback = hostKey === '127.0.0.1' || hostKey === 'localhost' || hostKey === '::1';
    if (isLoopback) {
      // loopback is local (no exfil): allowed under the test escape, never by default.
      if (process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS !== '1') return { ok: false, error: 'local-urls-not-allowed' };
      if (parsed.username || parsed.password) return { ok: false, error: 'no credentials in URL' };
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return { ok: false, error: 'invalid-url' };
    } else {
      const err = upstreamUrlError(rawUrl, { allowIpLiteral: true });
      if (err) return { ok: false, error: err };
    }
    if (parsed.pathname && parsed.pathname.replace(/\/+$/, '').includes('..')) return { ok: false, error: 'invalid-url' };
    const baseUrl = rawUrl.trim().replace(/\/+$/, '');
    return {
      ok: true,
      upstream: {
        baseUrl,
        host,
        port: parsed.port ? Number(parsed.port) : null,
        // A4 leftover: the forward path infers the auth header style for destinations with no table entry.
        authInjection: inferAuthStyle(baseUrl) || 'authorization-bearer',
        boundAt: new Date().toISOString(),
      },
    };
  }

  const handleProxyInner = createForwarder({
    options, demo, providerPort, ctx, historyStore, logger, syncSecrets, secretsById, probeToken,
    registry, retiredDecoyValues, fireDecoyHit, recordForRawKey, trackPending, pendingByBinding,
    pendingByCredential, modelCalls, sendScanEvent, customProviders, store, timingSafeEqualStr,
    getRotation,
  });

  const captureCaller = demo && options.testDistribution === true && typeof options.testCaptureCaller === 'function'
    ? options.testCaptureCaller : demo ? async () => ({ state: 'unknown', reason: 'fixture-identity-unavailable' }) : createCallerAttribution({ readOwner: async tuple => {
    const owner = await identity.resolve(tuple.remoteAddress, tuple.remotePort, tuple.localAddress, tuple.localPort, { fresh: true });
    return owner.pid;
  } });

  async function handleProxy(req, res, url) {
    const startedAt = Date.now();
    const probe = timingSafeEqualStr(String(req.headers['x-cloak-probe'] || ''), probeToken);
    const operationId = probe && /^[0-9a-f]{32}$/.test(String(req.headers['x-cloak-operation'] || '')) ? req.headers['x-cloak-operation'] : null;
    const trace = { requestId: crypto.randomBytes(16).toString('hex'), refMask: null, credentialId: null,
      destination: null, method: req.method, path: url.pathname, status: null, mute: false,
      responseSource: 'cloak', reason: null, caller: { state: 'unknown', reason: probe ? 'cloak-probe' : 'identity-pending' }, probe, operationId };
    let recorded = false;
    let recordId = null;
    const ts = new Date().toISOString();
    const persist = () => {
      if (recorded || trace.status === null || trace.mute) return;
      recorded = true;
      const deliveryOutcome = res.writableFinished ? 'completed' : 'interrupted';
      const row = historyStore.append({ kind: 'proxy-request', ts, req: {
        ...trace, path: String(trace.path).slice(0, 120), deliveryOutcome, totalMs: Date.now() - startedAt,
        outcome: trace.status >= 400 || trace.modelResult === 'error' || deliveryOutcome === 'interrupted' ? 'fail' : 'success',
      }, activity: { type: probe ? 'keys' : 'connections', ...(operationId ? { operationId, role: 'probe' } : {}) } });
      recordId = row?.id || null;
    };
    res.once('finish', persist);
    res.once('close', persist);
    if (!probe) {
      captureCaller(req.socket, getCallerApps()).then(caller => {
        trace.caller = caller;
        if (recordId) historyStore.append({ kind: 'caller-enrichment', event: { targetEventId: recordId, requestId: trace.requestId, caller } });
      }).catch(() => {});
    }
    const respond = (status, obj) => {
      trace.status = status;
      trace.responseSource = 'cloak';
      trace.reason = obj?.error || null;
      if (probe) res.setHeader('x-cloak-probe-source', 'cloak');
      return sendJson(res, status, obj);
    };
    try {
      return await handleProxyInner(req, res, url, trace, respond, startedAt);
    } catch (e) {
      historyStore.append({ kind: 'internal-error', err: { where: 'handleProxy', message: String(e?.message || e).slice(0, 200) } });
      if (trace.status === null) trace.status = 500;
      throw e;
    }
  }

  return { countLeaks, handleChat, isUnresolvedOnly, assertPublicDestination, resolveUpstreamBinding, handleProxy };
}

module.exports = { createProxyHandlers };

'use strict';

const net = require('node:net');
const { pipeline } = require('node:stream/promises');
const { CLOAK_PROTOCOLS } = require('../../cloak-core/endpointProtocol');
const { maskValue: maskHistoryValue } = require('../../cloak-core/history');
const { buildAuthHeaders, evaluateProxyRequest, isPrivateAddress, sanitizeForwardHeaders } = require('../../cloak-core/policy');
const { isReference } = require('../../cloak-core/reference');
const { createProxyResponseScrubber, scrubText } = require('../../cloak-core/scrubber');
const { PROXY_BODY_LIMIT, PROXY_RESPONSE_LIMIT } = require('../http/limits');
const {
  responseDecoders, dialUpstream, PROXY_TIMEOUT_MS,
  createForwardResolution, localDiscoveryAnswer, unauthDiscoveryAnswers,
} = require('../proxyDial');
const { readBody, decodeRequestBody, encodeRequestBody, INFLATED_BODY_LIMIT } = require('../requestBody');

// upstream response headers that never ride back: hop-by-hop (RFC 7230), content-length
// (scrubbing changes it, Node re-frames), set-cookie, cache-control (we force no-store).
// content-encoding is stripped only when we actually decompressed it (finding 11).
const RESPONSE_SKIP_HEADERS = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te',
  'trailer', 'transfer-encoding', 'upgrade',
  'content-length', 'set-cookie', 'cache-control',
]);

function createForwarder({
  options, demo, providerPort, ctx, historyStore, logger, syncSecrets, secretsById, probeToken,
  registry, retiredDecoyValues, fireDecoyHit, recordForRawKey, trackPending, pendingByBinding,
  pendingByCredential, modelCalls, sendScanEvent, customProviders, store, timingSafeEqualStr,
  getRotation,
}) {
  // split contract Unit 2: the S9 forward-time DNS recheck lives in ../proxyDial.
  const assertForwardResolution = createForwardResolution({ dnsLookup: options.dnsLookup, logger, historyStore });

  // MCP GET memo (2026-11-08): Streamable-HTTP servers may answer 405 to a GET; remember it per (credential, path).
  const MCP_NO_STREAM_TTL_MS = 5 * 60 * 1000;
  const mcpNoStreamMemo = new Map();
  // memo cap: one entry per (credential, /mcp path).
  const MCP_NO_STREAM_MEMO_MAX_ENTRIES = 200;
  // a long-lived SYSTEM process adds memo keys forever, so the map needs the sweep.
  const mcpMemoMarkedAtMaxEntries = Number.isInteger(options.mcpMemoMarkedAtMaxEntries) && options.mcpMemoMarkedAtMaxEntries > 0
    ? options.mcpMemoMarkedAtMaxEntries
    : 200;
  const mcpMemoMarkedAt = new Map();

  async function handleProxyInner(req, res, url, trace, respond, startedAt, attribution) {
    // WP3 (finding 1, owner B1 2026-12-07): any SDK carrier; a ref wins over a raw key.
    const authHeader = req.headers['authorization'] || '';
    const bearer = /^Bearer\s+(\S+)$/.exec(authHeader);
    const arrivals = [];
    if (bearer) arrivals.push(bearer[1]);
    else {
      const fallback = authHeader.replace(/^Bearer\s+/, '').split(/\s+/)[0] || '';
      if (fallback) arrivals.push(fallback);
    }
    const xApiKey = String(req.headers['x-api-key'] || '').trim();
    if (xApiKey) arrivals.push(xApiKey);
    const xGoogApiKey = String(req.headers['x-goog-api-key'] || '').trim();
    if (xGoogApiKey) arrivals.push(xGoogApiKey);
    trace.refMask = maskHistoryValue(arrivals[0] || '');
    // discovery probes are capability checks, not secret calls: the app already knows its
    // own key. answer them locally.
    // WP8a (finding 10): a malformed percent sequence is 400 invalid_path, not a 500.
    let discoverySuffix;
    try {
      discoverySuffix = decodeURIComponent(url.pathname.slice('/proxy'.length));
    } catch {
      return respond(400, { error: 'invalid_path' });
    }
    let discoveryBody = localDiscoveryAnswer(req.method, discoverySuffix);
    if (discoveryBody === undefined && !authHeader && !xApiKey && !xGoogApiKey) {
      // no carrier at all: a model-list probe cannot be a real call. answer locally.
      discoveryBody = unauthDiscoveryAnswers[req.method + ' ' + discoverySuffix];
    }
    if (discoveryBody !== undefined) {
      trace.destination = '(local discovery)';
      return respond(200, discoveryBody);
    }
    // decoy tripwire across all carriers before any winner (finding 1).
    if (arrivals.length) {
      syncSecrets();
      const scanned = new Set();
      for (const value of arrivals) {
        if (scanned.has(value)) continue;
        scanned.add(value);
        let fired = false;
        for (const [cid, v] of secretsById) {
          if (!timingSafeEqualStr(v, value)) continue;
          const rec = registry.get(cid);
          if (rec && rec.decoy) { fireDecoyHit('proxy-raw-key', cid); fired = true; break; }
        }
        if (!fired && retiredDecoyValues.has(value)) fireDecoyHit('proxy-retired', null);
      }
    }
    // winner selection (owner B1 2026-12-07): 401 only when no carrier is valid.
    const carriers = [];
    const blocked = (locked = ctx.consumerLocks.read()) => carriers.some(hit => ctx.consumerLocks.blocks(hit, locked)) ||
      (trace.caller.state === 'verified' && locked.has(trace.caller.appId));
    let record = null;
    let winner = null;
    let winnerIsRef = false;
    let sawRef = false;
    const rawPool = [];
    for (const value of arrivals) {
      if (isReference(value)) {
        sawRef = true;
        const hit = registry.getByReference(value);
        // dead ref (the entry is deleted): fall through to the raw-key fallback below.
        if (!hit) { rawPool.push(value); continue; }
        if (hit.bindingId && hit.bindings?.some(b => b.id === hit.bindingId && b.disconnected)) {
          trace.bindingId = hit.bindingId;
          trace.credentialId = hit.id;
          trace.bindingAppId = hit.bindings.find(b => b.id === hit.bindingId).appId;
          return respond(410, { error: 'binding_disconnected' });
        }
        carriers.push(hit);
        if (record && record.id !== hit.id) {
          logger.security('proxy-ambiguous-reference', {});
          return respond(401, { error: 'ambiguous_reference' });
        }
        if (!record) { record = hit; winner = value; winnerIsRef = true; }
      } else {
        rawPool.push(value);
      }
    }
    if (!record) {
      // raw-key fallback: an app already running when cloak-all rewrote its config still holds the raw key.
      for (const value of rawPool) {
        const hit = recordForRawKey(value);
        if (!hit) continue;
        carriers.push(hit);
        if (record && record.id !== hit.id) {
          logger.security('proxy-ambiguous-reference', {});
          return respond(401, { error: 'ambiguous_reference' });
        }
        if (!record) { record = hit; winner = value; winnerIsRef = false; }
      }
    }
    if (!record) {
      if (sawRef) logger.security('proxy-unknown-reference', {});
      else logger.security('proxy-invalid-reference', { path: url.pathname.slice(0, 64) });
      return respond(401, { error: 'invalid_reference' });
    }
    trace.refMask = maskHistoryValue(winner);
    trace.credentialId = record.id;
    if (!trace.probe && !res.destroyed) {
      trackPending(pendingByBinding, record.bindingId || record.id, res);
    }
    if (blocked()) {
      trace.bindingId = record.bindingId;
      trace.bindingAppId = record.bindings?.find(b => b.id === record.bindingId)?.appId;
      return respond(423, { error: 'consumer_locked' });
    }
    let upstreamAbort;
    function abortInterrupted() {
      if (!res.writableFinished) upstreamAbort?.abort();
    }
    if (record.bindingId) {
      trace.bindingId = record.bindingId;
      if (!trace.probe && req.method === 'POST' && /\/(?:chat\/completions|responses|messages)\/?$/.test(url.pathname)) {
        const id = record.bindingId;
        // Reinstalling in the same slot keeps its ID but gets a fresh reference.
        const previous = modelCalls.get(id);
        const evidence = previous?.reference === record.reference ? previous : { reference: record.reference };
        modelCalls.set(id, evidence);
        trace.modelResult = 'unconfirmed';
        const first = !evidence.started;
        evidence.started = true;
        res.once('close', () => {
          abortInterrupted();
          if (modelCalls.get(id) !== evidence) return;
          const confirmed = res.writableFinished && trace.modelResult === 'confirmed';
          const failed = !res.writableFinished || trace.status >= 400 || trace.modelResult === 'error';
          // A late first response must not restore the label after a second call.
          const previousLabel = evidence.firstCall;
          evidence.firstCall = !first || previousLabel === 'done' ? 'done'
            : confirmed ? 'succeeded' : failed ? 'failed' : 'done';
          if (confirmed) evidence.at = Date.now();
          if (confirmed || previousLabel !== evidence.firstCall) {
            sendScanEvent('model-call', { id, at: evidence.at, firstCall: evidence.firstCall });
          }
        });
      }
      trace.bindingAppId = record.bindings?.find(b => b.id === record.bindingId)?.appId;
    }
    if (!winnerIsRef) logger.event('proxy-raw-key-accepted', { id: record.id.slice(0, 12) });
    // decoy alarm: ANY proxied traffic on a decoy credential fires the alarm.
    if (record.decoy) fireDecoyHit('proxy', record.id);
    if (record.status !== 'active') {
      logger.security('proxy-revoked-reference', { id: record.id.slice(0, 12) });
      return respond(410, { error: 'reference_revoked' });
    }
    // owner rule: a demo-era credential in a production vault must not proxy.
    if (!demo && record.provider === 'mock-provider') {
      logger.security('proxy-demo-provider-refused', { id: record.id.slice(0, 12) });
      return respond(403, { error: 'demo_provider_disabled' });
    }

    let suffix;
    try {
      suffix = decodeURIComponent(url.pathname.slice('/proxy'.length));
    } catch {
      return respond(400, { error: 'invalid_path' });
    }
    // F03-6 (audit 2026-11-28): a client that percent-encodes the whole path still resolves to the same route.
    const encodedQueryAt = suffix.indexOf('?');
    // H3's rule: the trace records the PATH only; the query is scrubbed.
    if (encodedQueryAt !== -1) trace.path = ('/proxy' + suffix.slice(0, encodedQueryAt)).slice(0, 256);
    const requestedProtocol = req.headers['x-cloak-protocol'];
    if (CLOAK_PROTOCOLS.has(requestedProtocol) &&
        timingSafeEqualStr(String(req.headers['x-cloak-probe'] || ''), probeToken)) {
      record = { ...record, protocol: requestedProtocol };
    }
    const decision = evaluateProxyRequest(record, { method: req.method, pathSuffix: suffix, runtimePort: providerPort, upstreamOverrides: ctx.upstreamOverrides, customByName: customProviders() });
    if (!decision.ok) {
      logger.security('proxy-policy-denied', { id: record.id.slice(0, 12), reason: decision.reason, method: req.method, path: suffix.slice(0, 64) });
      return respond(decision.status, { error: decision.reason });
    }
    trace.destination = decision.target.hostname;

    // S9: the forward-time DNS recheck (assertForwardResolution), per-boot resolution cache.
    const fwdHost = decision.target.hostname;
    const loopbackHost = fwdHost === 'localhost' || fwdHost === '127.0.0.1' || fwdHost === '::1';
    const literalHost = net.isIP(fwdHost);
    const overrideActive = !!(ctx.upstreamOverrides && ctx.upstreamOverrides[record.provider]);
    // finding 2 (2026-11-20): dial EXACTLY the validated addresses, never re-resolve at forward time.
    let validatedAddrs = null;
    if (!loopbackHost && !overrideActive && process.env.CLOAK_ALLOW_LOCAL_UPSTREAMS !== '1') {
      const dnsStart = performance.now();
      const resolution = literalHost
        ? (isPrivateAddress(fwdHost)
          ? { ok: false, address: fwdHost }
          : { ok: true, addrs: [{ address: fwdHost, family: literalHost }] })
        : await assertForwardResolution(fwdHost);
      trace.resolutionMs = Math.round(performance.now() - dnsStart);
      if (!resolution.ok) {
        if (resolution.lost) {
          logger.security('proxy-dns-unresolvable-refused', { id: record.id.slice(0, 12), host: fwdHost });
          historyStore.append({ kind: 'event', event: { action: 'dns-lost', subject: fwdHost, verdict: 'blocked', reason: 'resolved earlier this boot, then stopped resolving' } });
          return respond(502, { error: 'destination_unresolvable', detail: 'This destination resolved earlier and now does not resolve at all — forwarding refused (DNS rebinding guard).' });
        }
        logger.security('proxy-dns-rebind-refused', { id: record.id.slice(0, 12), host: fwdHost, address: resolution.address });
        historyStore.append({ kind: 'event', event: { action: 'dns-rebind', subject: fwdHost, verdict: 'blocked', reason: resolution.address } });
        return respond(502, { error: 'destination_resolved_private', detail: 'The destination hostname now resolves to a private/loopback address — forwarding refused (DNS rebinding guard).' });
      }
      validatedAddrs = resolution.addrs || null;
      if (resolution.unresolved) {
        // (2A): an unresolved host is refused at the dial (S9 rebinding window).
        logger.security('proxy-dns-unresolved-refused', { id: record.id.slice(0, 12), host: fwdHost });
        historyStore.append({ kind: 'event', event: { action: 'dns-unresolved', subject: fwdHost, verdict: 'blocked', reason: 'never resolved this boot' } });
        return respond(502, { error: 'destination_unresolvable', detail: "This destination has not resolved yet - forwarding refused (DNS rebinding guard). Once DNS answers, the request goes through and an unverified binding verifies itself." });
      }
    }

    // short-circuit: a previously-405'd /mcp GET is served locally.
    if (req.method === 'GET' && /^\/mcp(\/|$)/.test(suffix)) {
      const memoKey = `${record.id}|${suffix}`;
      const last405At = mcpNoStreamMemo.get(memoKey);
      if (last405At && Date.now() - last405At < MCP_NO_STREAM_TTL_MS) {
        logger.event('proxy-mcp-get-short-circuit', { id: record.id.slice(0, 12) });
        // finding 13: a memo hit answers without a per-call failure log.
        const lastMark = mcpMemoMarkedAt.get(memoKey) || 0;
        if (Date.now() - lastMark >= MCP_NO_STREAM_TTL_MS) {
          mcpMemoMarkedAt.set(memoKey, Date.now());
          if (mcpMemoMarkedAt.size > mcpMemoMarkedAtMaxEntries) {
            const sweepNow = Date.now();
            for (const [k, v] of mcpMemoMarkedAt) {
              if (mcpMemoMarkedAt.size <= mcpMemoMarkedAtMaxEntries) break;
              if (sweepNow - v >= MCP_NO_STREAM_TTL_MS) mcpMemoMarkedAt.delete(k);
            }
            for (const k of mcpMemoMarkedAt.keys()) {
              if (mcpMemoMarkedAt.size <= mcpMemoMarkedAtMaxEntries) break;
              mcpMemoMarkedAt.delete(k);
            }
          }
          historyStore.append({ kind: 'event', event: { action: 'mcp-get-short-circuit', subject: record.id.slice(0, 12), verdict: 'info', reason: 'memoized 405 served locally' } });
        }
        trace.mute = true;
        return respond(405, {});
      }
    }

    // finding 7 (2026-11-20): query strings ride through SCRUBBED too.
    const searchToScrub = url.search || decision.target.search;
    if (searchToScrub) {
      syncSecrets();
      const queryStored = new Map();
      for (const [id, value] of secretsById) {
        const rec = registry.get(id);
        if (rec) queryStored.set(value, rec.reference);
      }
      try {
        decision.target.search = scrubText(searchToScrub, { stored: queryStored, autocloak: 'off', egress: true, query: true }).text;
      } catch {
        // finding 7 fail-closed: a scrub error refuses the request, the raw query never rides upstream.
        logger.security('proxy-request-query-scrub-failed', { id: record.id.slice(0, 12) });
        return respond(500, { error: 'request_scrub_failed' });
      }
    }

    let body;
    if (req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH') {
      const rb = await readBody(req, PROXY_BODY_LIMIT);
      if (!rb.ok) return respond(413, { error: 'body_too_large' });
      body = rb.buffer;
    }

    // audit 2026-11-21 (3.2): the request body is scrubbed, not just query and response.
    const headers = sanitizeForwardHeaders(req.headers);
    delete headers['x-cloak-operation'];
    delete headers['x-cloak-probe'];
    delete headers['x-cloak-candidate'];
    delete headers['x-cloak-protocol'];
    if (body && body.length > 0) {
      syncSecrets();
      const bodyStored = new Map();
      for (const [id, value] of secretsById) {
        const rec = registry.get(id);
        if (rec) bodyStored.set(value, rec.reference);
      }
      // A3 (audit 2026-11-28): a compressed body is decoded before scrubbing; an utf8 scan finds nothing in gzip.
      const encoding = headers['content-encoding'] ? String(headers['content-encoding']).toLowerCase() : null;
      const decoded = encoding ? await decodeRequestBody(body, encoding) : { ok: true, buffer: body };
      // 4.2: a body whose INFLATED size passes the cap is refused, not buffered.
      if (!decoded.ok && decoded.error === 'inflated_too_large') {
        logger.security('proxy-request-body-inflated', { encoding, bytes: body.length, limit: INFLATED_BODY_LIMIT });
        return respond(413, {
          error: 'body_inflated_too_large',
          hint: `The compressed request body decodes to more than ${Math.round(INFLATED_BODY_LIMIT / (1024 * 1024))} MB.`,
        });
      }
      const plain = decoded.ok ? decoded.buffer : null;
      if (!plain) {
        logger.event('proxy-request-body-undecoded', { encoding, bytes: body.length });
      } else {
        const scrubbed = scrubText(plain.toString('utf8'), { stored: bodyStored, autocloak: 'off', egress: true });
        if (scrubbed.replacements > 0) {
          const recoded = encoding ? encodeRequestBody(Buffer.from(scrubbed.text, 'utf8'), encoding) : null;
          if (recoded) {
            body = recoded;
          } else {
            // a recorded replacement cannot be dropped, so the decoded text is dialled as-is.
            if (encoding) {
              logger.event('proxy-request-body-unrecoded', { encoding, replacements: scrubbed.replacements });
              delete headers['content-encoding'];
            }
            body = Buffer.from(scrubbed.text, 'utf8');
          }
        }
      }
    }

    let key;
    try {
      const readStart = performance.now();
      key = trace.probe && req.headers['x-cloak-candidate']
        ? getRotation().candidate(req.headers['x-cloak-candidate'], record) : store.get(record.id);
      trace.vaultReadMs = Math.round(performance.now() - readStart);
    } catch {
      // M26 (audit 2026-11-12): a missing id throws; the proxy fails closed.
      logger.security('proxy-store-decrypt-failed', { id: record.id.slice(0, 12) });
      return respond(500, { error: 'store_unavailable' });
    }

    // A7 (audit 2026-11-28): the length always describes the bytes actually dialled.
    if (body && body.length > 0) headers['content-length'] = body.length;
    else delete headers['content-length'];
    // the reference becomes the real key at the last possible moment, inside the forward.
    Object.assign(headers, buildAuthHeaders(decision.authInjection, key));

    // spend cap + rate limit: per-reference policy (owner gap G3).
    const isProbe = timingSafeEqualStr(String(req.headers['x-cloak-probe'] || ''), probeToken);
    // Last gate before spending quota and starting the dial. Existing streams finish.
    let locked = ctx.consumerLocks.read();
    if (locked.size && attribution && trace.caller.reason === 'identity-pending') {
      await attribution;
      locked = ctx.consumerLocks.read();
    }
    if (blocked(locked)) return respond(423, { error: 'consumer_locked' });
    const use = registry.checkAndRecordUse(record.id);
    if (!use.allowed) {
      logger.security('proxy-use-denied', { id: record.id.slice(0, 12), reason: use.reason, count: use.count });
      const out = { error: use.reason };
      if (use.retryAfterMs !== undefined) out.retryAfterMs = use.retryAfterMs;
      return respond(429, out);
    }

    if (!isProbe && !res.destroyed) {
      trace.concurrentAtStart = trackPending(pendingByCredential, record.id, res);
    }
    trace.upstreamStartMs = Date.now() - startedAt;
    upstreamAbort = new AbortController();
    if (res.destroyed) upstreamAbort.abort();
    else if (!trace.modelResult) res.once('close', abortInterrupted);
    let upstream;
    try {
      // S9 TOCTOU (finding 2): dial exactly the validated addresses.
      const dialInput = { target: decision.target, method: req.method, headers, body, validatedAddrs, timeoutMs: PROXY_TIMEOUT_MS,
        signal: upstreamAbort.signal };
      upstream = typeof options.upstreamDial === 'function'
        ? await options.upstreamDial(dialInput)
        : await dialUpstream(dialInput);
    } catch (e) {
      logger.security('proxy-upstream-error', { id: record.id.slice(0, 12), code: e?.cause?.code || e?.name || 'unknown' });
      // the refund lands in the charge's OWN window (registry audit 2026-11-20).
      registry.refundUse(record.id, use.windowStart);
      if (upstreamAbort.signal.aborted) return;
      if (e?.message === 'upstream_timeout') return respond(504, { error: 'upstream_timeout' });
      return respond(502, { error: 'upstream_unreachable' });
    }

    // finding 10 (2026-11-20): 304 is a normal conditional-GET answer, not an error.
    if (upstream.statusCode >= 300 && upstream.statusCode < 400 && upstream.statusCode !== 304) {
      logger.security('proxy-redirect-blocked', { id: record.id.slice(0, 12), status: upstream.statusCode });
      registry.refundUse(record.id, use.windowStart);
      return respond(502, { error: 'redirect_blocked', detail: 'Provider attempted a redirect; policy forbids following redirects.' });
    }
    if (isProbe) registry.refundUse(record.id, use.windowStart);

    // response side: stream instead of buffering the vendor answer.
    const declaredLen = Number(upstream.headers['content-length']);
    if (Number.isFinite(declaredLen) && declaredLen > PROXY_RESPONSE_LIMIT) {
      logger.security('proxy-response-too-large', { id: record.id.slice(0, 12), declared: declaredLen });
      return respond(502, { error: 'response_too_large' });
    }

    // finding 11 (2026-11-20): we decompress gzip/deflate/br ourselves; only a decoded encoding is stripped.
    const outHeaders = { 'cache-control': 'no-store' };
    for (const [name, value] of Object.entries(upstream.headers)) {
      const lower = String(name).toLowerCase();
      if (RESPONSE_SKIP_HEADERS.has(lower)) continue;
      // A8 (audit 2026-11-28): a vendor's access-control-* claim never reaches the caller.
      if (lower.startsWith('access-control-') || lower === 'x-cloak-probe-source') continue;
      outHeaders[name] = value;
    }
    const decompressors = responseDecoders(upstream.headers['content-encoding']);
    const willStream = req.method !== 'HEAD' && upstream.statusCode !== 204 && upstream.statusCode !== 304;
    if (willStream && decompressors.length) delete outHeaders['content-encoding'];
    trace.upstreamHeadersMs = Date.now() - startedAt;
    trace.status = upstream.statusCode;
    trace.responseSource = 'upstream';
    logger.event('proxy-forwarded', {
      id: record.id.slice(0, 12), provider: record.provider,
      method: req.method, path: suffix.slice(0, 64), status: upstream.statusCode,
    });
    // F03-4 residual: an unverified binding clears on the first real answer.
    if (record.upstream && record.upstream.verified === false) registry.markUpstreamVerified(record.id);
    // learn the vendor's no-SSE answer only on a REAL request.
    if (req.method === 'GET' && /^\/mcp(\/|$)/.test(suffix) && upstream.statusCode === 405) {
      mcpNoStreamMemo.set(`${record.id}|${suffix}`, Date.now());
      if (mcpNoStreamMemo.size > MCP_NO_STREAM_MEMO_MAX_ENTRIES) {
        const sweepNow = Date.now();
        for (const [k, v] of mcpNoStreamMemo) {
          if (mcpNoStreamMemo.size <= MCP_NO_STREAM_MEMO_MAX_ENTRIES) break;
          if (sweepNow - v >= MCP_NO_STREAM_TTL_MS) mcpNoStreamMemo.delete(k);
        }
        for (const k of mcpNoStreamMemo.keys()) {
          if (mcpNoStreamMemo.size <= MCP_NO_STREAM_MEMO_MAX_ENTRIES) break;
          mcpNoStreamMemo.delete(k);
        }
      }
    }

    res.writeHead(upstream.statusCode, outHeaders);
    if (!willStream) return res.end();
    if (/^text\/event-stream\b/i.test(String(outHeaders['content-type'] || ''))) res.flushHeaders();

    // value -> reference over the whole vault: a vendor echo quoting ANY stored secret is scrubbed.
    const scrubStart = performance.now();
    syncSecrets();
    const stored = new Map();
    for (const [id, value] of secretsById) {
      const rec = registry.get(id);
      if (rec) stored.set(value, rec.reference);
    }
    stored.set(key, record.reference);

    const scrubber = createProxyResponseScrubber(stored, PROXY_RESPONSE_LIMIT);
    trace.scrubberSetupMs = Math.round(performance.now() - scrubStart);
    // the handler stays pending until the stream completes; errors (byte limit, hostile body) still end it.
    try {
      upstream.once('data', () => { trace.upstreamFirstByteMs = Date.now() - startedAt; });
      scrubber.once('data', () => { trace.firstForwardedByteMs = Date.now() - startedAt; });
      if (trace.modelResult && trace.status >= 200 && trace.status < 300) {
        const observer = require('../modelResult').modelResult(/^text\/event-stream\b/i.test(outHeaders['content-type'] || ''));
        scrubber.on('data', observer.write);
        scrubber.once('end', () => { trace.modelResult = observer.finish(); });
      }
      await pipeline(upstream, ...decompressors, scrubber, res);
    } catch (err) {
      if (err.message === 'proxy_response_too_large') {
        logger.security('proxy-response-too-large', { id: record.id.slice(0, 12) });
      } else {
        // mostly ordinary SSE client disconnects: event, not a security finding.
        logger.event('proxy-response-stream-error', {
          id: record.id.slice(0, 12),
          code: String(err.code || err.name || err.message || 'unknown').slice(0, 48),
        });
      }
      if (!res.destroyed) res.destroy();
    }
  }

  return handleProxyInner;
}

module.exports = { createForwarder };

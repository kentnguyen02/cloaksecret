'use strict';

// seat 2: model-traffic pass-through. routes /llm/<upstream>/* to the real vendor; the request
// body is scrubbed (stored secrets -> references) before the vendor sees it, responses stream
// through. routes are keyed by wire format, not by CLI.

const { sendJson, dialUpstreamPinned } = require('./http-util');
const { responseDecoders } = require('./proxyDial');
const { scrubText, createProxyResponseScrubber } = require('../cloak-core/scrubber');
const { storeDetectedSecret } = require('../cloak-core/vault');
const { upstreamUrlError, isPrivateAddress } = require('../cloak-core/policy');
const dns = require('node:dns').promises;
const { loadCustomProviders } = require('../cloak-core/upstreamTable');
const { REF_IN_TEXT_SOURCE } = require('../cloak-core/reference');

const LLM_UPSTREAMS = {
  openai: 'https://api.openai.com',
  anthropic: 'https://api.anthropic.com',
  google: 'https://generativelanguage.googleapis.com',
};

const LLM_BODY_LIMIT = 32 * 1024 * 1024;
const LLM_TIMEOUT_MS = 600000; // dial budget only since 2026-12-09: headers clear it, streams are free

// env this lane reads for operator overrides. the service swaps in a filtered view for an
// isolated run (setLlmEnvGate): there CLOAK_UPSTREAM_OPENAI_URL + CLOAK_ALLOW_LOCAL_UPSTREAMS=1
// would hand the real key to a local listener in a plain header, no card and nothing to audit.
let envGate = null;
function llmEnv() { return envGate ? envGate() : process.env; }
function setLlmEnvGate(fn) { envGate = typeof fn === 'function' ? fn : null; }

const DROP_RESPONSE_HEADERS = new Set([
  'host', 'connection', 'keep-alive', 'transfer-encoding', 'content-length',
  'content-encoding', 'set-cookie',
]);
// A8 (audit 2026-11-28): a vendor `access-control-allow-origin: *` used to ride back through, so
// one upstream undid cloak's CORS posture. the whole family is the vendor's claim, not ours.
function isVendorCorsHeader(name) {
  return name.startsWith('access-control-');
}
const DROP_REQUEST_HEADERS = new Set([
  'host', 'connection', 'keep-alive', 'content-length', 'accept-encoding', 'cookie',
  // client-supplied forwarding headers never go upstream: a smuggling/log-poisoning channel.
  'forwarded', 'x-forwarded-for', 'x-forwarded-host', 'x-forwarded-proto', 'x-forwarded-port',
  'x-real-ip', 'via',
]);
// auth headers get a REF-only drop (audit 2026-11-10): the CLI's own vendor credential must ride
// upstream or the lane cannot work, but a CLOAK_REF_* can never authenticate and only leaks the format.
const AUTH_HEADERS = new Set(['authorization', 'x-api-key', 'x-goog-api-key']);
const REF_IN_AUTH = new RegExp(`(?:^|\\s)${REF_IN_TEXT_SOURCE}`);

// audit fix 2026-11-22 (finding 11): the pinned dial decompresses gzip/deflate/br itself. any
// other encoding stays undecodable, so the body is forwarded as received with its header dropped.
// F03-8 (audit 2026-11-28, WP8d): the last codec applied is undone first, same as proxyDial.js:21.
// the build itself lives in proxyDial.js, one implementation for both lanes.

// (R3-C): an undecodable response already dies on the decoder error path and
// nothing leaks. log it once so a vendor hitting this shape is visible, not random breakage.
function attachResponseDecoders(upstream, res, logger, name) {
  const encoding = String(upstream.headers['content-encoding'] || '').slice(0, 40);
  const decoders = responseDecoders(encoding);
  for (const decoder of decoders) {
    decoder.on('error', () => {
      logger.event('llm-pass-decode-failed', { upstream: name, encoding });
      res.destroy();
    });
  }
  return decoders;
}

const FETCH_INJECTED_HEADERS = {
  connection: 'keep-alive', accept: '*/*', 'accept-language': '*',
  'sec-fetch-mode': 'cors', 'user-agent': 'node', 'accept-encoding': 'gzip, deflate',
};

function normalizePassPath(p) {
  if (typeof p !== 'string' || !p.startsWith('/') || p.includes('\0') || p.includes('\\')) return null;
  if (p.includes('..') || /%2e|%2f|%5c/i.test(p)) return null;
  const encodes = p.match(/%[0-9a-fA-F]{2}/g);
  if (encodes && encodes.some(e => { const n = parseInt(e.slice(1), 16); return n < 0x20 || n > 0x7e; })) return null;
  if (/%(?![0-9a-fA-F]{2})/.test(p)) return null;
  if (p.includes('://')) return null;
  return p;
}

function llmUpstreamOverrideError(u) {
  let parsed;
  try { parsed = new URL(u); } catch { return 'invalid URL'; }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const loopback = host === '127.0.0.1' || host === 'localhost' || host === '::1' || host === '0.0.0.0';
  if (loopback) {
    // audit 2026-11-23: read through the env gate. the service drops these keys in an isolated
    // deployment, where the combo is a plain header-exfil path for the real key.
    return llmEnv().CLOAK_ALLOW_LOCAL_UPSTREAMS === '1'
      ? null
      : 'loopback upstream requires CLOAK_ALLOW_LOCAL_UPSTREAMS=1';
  }
  return upstreamUrlError(u);
}

function resolveUpstreams(overrides = {}, onInvalid = null) {
  // operator-override env, gated in an isolated service (audit 2026-11-23).
  const env = llmEnv();
  // Null-prototype lookup table: '__proto__' and friends can never resolve.
  const out = Object.assign(Object.create(null), LLM_UPSTREAMS);
  for (const k of Object.keys(out)) {
    const envValue = env[`CLOAK_UPSTREAM_${k.toUpperCase()}_URL`];
    if (envValue) {
      const u = String(envValue).trim().replace(/\/+$/, '');
      const err = llmUpstreamOverrideError(u);
      if (err) { if (onInvalid) onInvalid(k, err); continue; }
      out[k] = u;
    }
  }
  for (const [k, v] of Object.entries(overrides || {})) {
    if (out[k] === undefined || !v) continue;
    const u = String(v).trim().replace(/\/+$/, '');
    let parsed;
    try { parsed = new URL(u); } catch {
      if (onInvalid) onInvalid(k, 'invalid URL');
      continue;
    }
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1') {
      const err = upstreamUrlError(u);
      if (err) { if (onInvalid) onInvalid(k, err); continue; }
    }
    out[k] = u;
  }
  return out;
}

// scrub stored secrets out of a query string. URLSearchParams decodes '+' as a space, so a secret
// containing '+' never matched and was forwarded (audit 2026-11-20). match both decodings of the
// same byte: a literal '+' in the url and %2B.
function scrubSearchWith(search, stored) {
  if (!search || search === '?') return { search: search || '', replaced: 0, dropped: 0 };
  const params = new URLSearchParams(search);
  const plusDecoded = new Map();
  for (const [value, ref] of stored) {
    if (value.includes('+')) plusDecoded.set(value.replace(/\+/g, ' '), ref);
  }
  let replaced = 0;
  let dropped = 0;
  for (const [k, v] of [...params]) {
    if (REF_IN_AUTH.test(v)) { params.delete(k); dropped++; continue; }
    const ref = stored.get(v) || plusDecoded.get(v);
    if (ref) { params.set(k, ref); replaced++; }
  }
  const result = scrubText(params.toString(), { stored, autocloak: 'off', egress: true, query: true });
  replaced += result.replacements;
  const out = result.text;
  return { search: out ? `?${out}` : '', replaced, dropped };
}

function createLlmPassHandler(ctx, { responseByteLimit = Infinity } = {}) {
  let lastRefusalSig = '';
  function upstreams() {
    const refusals = [];
    const resolved = resolveUpstreams(ctx.upstreamOverrides, (name, why) => refusals.push({ upstream: name, why }));
    if (refusals.length) {
      const sig = JSON.stringify(refusals);
      if (sig !== lastRefusalSig) {
        lastRefusalSig = sig;
        ctx.logger.security('llm-upstream-override-refused', { refusals });
      }
    }
    return resolved;
  }

  function storedMap() {
    ctx.syncSecrets();
    const map = new Map();
    for (const [id, value] of ctx.secretsById) {
      const rec = ctx.registry.get(id);
      if (rec) map.set(value, rec.reference);
    }
    return map;
  }

  function storeNewSecret(value, provider) {
    let customByName = null;
    try { customByName = loadCustomProviders(ctx.dir).byName; } catch { customByName = null; }
    const created = storeDetectedSecret({
      registry: ctx.registry, store: ctx.store, value, provider, label: 'auto-cloaked from model traffic',
      customByName,
    });
    ctx.secretsById.set(created.id, value);
    ctx.redactor.register(value, created.id);
    ctx.logger.event('credential-autocloaked', { id: created.id.slice(0, 12), provider });
    return created.reference;
  }

  return async function handleLlmPass(req, res, url) {
    const m = /^\/llm\/([a-z0-9_-]+)(\/.*)$/.exec(url.pathname);
    const resolved = upstreams();
    if (!m) {
      return sendJson(res, 404, { error: 'unknown_upstream', supported: Object.keys(resolved) });
    }
    const name = m[1];
    const base = resolved[name];
    if (!base) return sendJson(res, 404, { error: 'unknown_upstream', supported: Object.keys(resolved) });
    const passPath = normalizePassPath(m[2]);
    if (passPath === null) {
      ctx.logger.security('llm-pass-path-denied', { upstream: name });
      return sendJson(res, 400, { error: 'invalid_path' });
    }

    let storedCache = null;
    const storedMapOnce = () => { if (!storedCache) storedCache = storedMap(); return storedCache; };

    // query string (audit 2026-11-10): a secret riding `?api_key=` was forwarded verbatim, the body
    // scrubber never saw it. a CLOAK_REF_* param is dropped; alt=sse and friends survive.
    const qs = scrubSearchWith(url.search, storedMapOnce());
    if (qs.replaced || qs.dropped) {
      ctx.logger.security('llm-pass-query-scrubbed', { upstream: name, replaced: qs.replaced, dropped: qs.dropped });
    }
    const target = base + passPath + qs.search;

    let body = null;
    if (req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH') {
      const chunks = [];
      let size = 0;
      let tooBig = false;
      let readFailed = null;
      await new Promise((resolve, reject) => {
        req.on('data', (c) => {
          if (tooBig) return;
          size += c.length;
          if (size > LLM_BODY_LIMIT) { tooBig = true; resolve(); return; }
          chunks.push(c);
        });
        req.on('end', resolve);
        // M7 (audit 2026-11-12): an aborted read must not resolve with the half-read body.
        req.on('aborted', () => { readFailed = new Error('request-aborted'); reject(readFailed); });
        req.on('error', (e) => { readFailed = e; reject(readFailed); });
      }).catch(() => { /* handled below */ });
      if (readFailed) {
        ctx.logger.security('llm-pass-body-aborted', { upstream: name });
        try { sendJson(res, 400, { error: 'request_aborted' }); } catch { /* the client is gone */ }
        return;
      }
      if (tooBig) return sendJson(res, 413, { error: 'body_too_large' });
      body = Buffer.concat(chunks);
    }

    // scrub before the vendor can see the bytes. replacement and the strict-mode block apply to
    // every body (audit 2026-11-10); autocloak stays text-only so binary uploads are not corrupted.
    let replacements = 0;
    let newCloaked = 0;
    const contentType = String(req.headers['content-type'] || '');
    const isTextish = !contentType || /json|text|xml|yaml|form-urlencoded/i.test(contentType);
    if (body && body.length > 0) {
      const original = body;
      const result = scrubText(body.toString('utf8'), {
        stored: storedMapOnce(), egress: true,
        autocloak: ctx.autocloakMode === 'strict' ? 'strict' : (isTextish ? ctx.autocloakMode : 'off'),
        onNewSecret: (value, provider) => storeNewSecret(value, provider),
      });
      if (result.blocked) {
        ctx.llmStats.blocked++;
        ctx.logger.security('llm-pass-blocked', {
          upstream: name, replacements: result.replacements,
          uncloakedFindings: result.leftDetected + (result.storeFailed ? 0 : 1),
          storeFailed: result.storeFailed === true,
        });
        return sendJson(res, 409, {
          error: result.storeFailed ? 'store_unavailable' : 'uncloaked_secret_detected',
          detail: result.storeFailed
            ? 'A likely secret was detected but the store refused it; the request was NOT forwarded.'
            : 'A likely uncloaked secret was detected in outgoing model traffic (autocloak=strict); the request was NOT forwarded.',
        });
      }
      replacements = result.replacements;
      newCloaked = result.newCloaked;
      if (result.replacements > 0 || result.newCloaked > 0) body = Buffer.from(result.text, 'utf8');
      else body = original;
    }

    const headers = {};
    let droppedAuthRefs = 0;
    for (const [k, v] of Object.entries(req.headers)) {
      const lk = k.toLowerCase();
      if (DROP_REQUEST_HEADERS.has(lk)) continue;
      if (AUTH_HEADERS.has(lk)) {
        const first = Array.isArray(v) ? v[0] : v;
        if (typeof first === 'string' && REF_IN_AUTH.test(first)) { droppedAuthRefs++; continue; }
      }
      headers[k] = Array.isArray(v) ? v[0] : v;
    }
    if (droppedAuthRefs) {
      ctx.logger.security('llm-pass-auth-ref-dropped', { upstream: name, count: droppedAuthRefs });
    }
    for (const [k, v] of Object.entries(FETCH_INJECTED_HEADERS)) {
      if (headers[k] === undefined) headers[k] = v;
    }

    let upstream;
    try {
      // S9: resolve once, refuse private answers and pin the dial to the validated addresses. fetch
      // re-resolved at dial time, so a flip or a hijack to a public attacker IP could reroute the key.
      const targetUrl = new URL(target);
      const host = targetUrl.hostname;
      let validatedAddrs = null;
      if (host && !/^\d/.test(host) && host !== 'localhost') {
        const answers = await dns.lookup(host, { all: true });
        if ((answers || []).some((a) => isPrivateAddress(a.address))) {
          ctx.logger.security('llm-dns-rebind-refused', { upstream: name, host });
          return sendJson(res, 502, { error: 'destination_resolved_private' });
        }
        validatedAddrs = answers;
      }
      upstream = await dialUpstreamPinned(targetUrl, {
        method: req.method,
        headers,
        body,
        validatedAddrs,
        timeoutMs: ctx.llmDialTimeoutMs || LLM_TIMEOUT_MS,
      });
    } catch (e) {
      ctx.logger.security('llm-upstream-error', { upstream: name, code: e?.cause?.code || e?.name || 'unknown' });
      return sendJson(res, 502, { error: 'upstream_unreachable' });
    }

    // 304 is a normal conditional-GET answer, not an error (same rule as /proxy).
    if (upstream.statusCode >= 300 && upstream.statusCode < 400 && upstream.statusCode !== 304) {
      ctx.logger.security('llm-redirect-blocked', { upstream: name, status: upstream.statusCode });
      return sendJson(res, 502, { error: 'redirect_blocked', detail: 'Vendor attempted a redirect; policy forbids following redirects.' });
    }

    const outHeaders = {};
    const rawHeaders = upstream.rawHeaders;
    for (let i = 0; i < rawHeaders.length; i += 2) {
      const k = rawHeaders[i].toLowerCase();
      if (!DROP_RESPONSE_HEADERS.has(k) && !isVendorCorsHeader(k)) outHeaders[k] = rawHeaders[i + 1];
    }
    // parity with the /proxy lane: only an encoding THIS proxy actually
    // decompressed is stripped. an undecodable label rides, so the app can decode what the
    // proxy could not - raw compressed bytes without their label read as a failed call.
    const decoders = attachResponseDecoders(upstream, res, ctx.logger, name);
    if (decoders.length === 0) {
      const enc = upstream.headers['content-encoding'];
      if (enc) outHeaders['content-encoding'] = enc;
    }
    res.writeHead(upstream.statusCode, outHeaders);
    const responseScrubber = createProxyResponseScrubber(storedMapOnce(), responseByteLimit);
    upstream.on('error', () => res.destroy());
    upstream.on('aborted', () => res.destroy()); // a socket killed mid-stream tears the client response down like the fetch abort did
    let stream = upstream;
    for (const decoder of decoders) {
      stream = stream.pipe(decoder);
    }
    if (stream !== upstream) stream.on('error', () => res.destroy());
    responseScrubber.on('error', () => res.destroy());
    stream.pipe(responseScrubber).pipe(res);

    ctx.llmStats.requests++;
    ctx.llmStats.replacements += replacements;
    ctx.llmStats.newCloaked += newCloaked;
    ctx.logger.event('llm-pass', {
      upstream: name, method: req.method, path: passPath.slice(0, 64),
      status: upstream.statusCode, replacements, newCloaked,
    });
  };
}

module.exports = { createLlmPassHandler, resolveUpstreams, scrubSearchWith, responseDecoders, attachResponseDecoders, LLM_UPSTREAMS, setLlmEnvGate, llmUpstreamOverrideError };

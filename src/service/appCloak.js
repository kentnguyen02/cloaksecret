'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { integrationPlan, matchesBinding, runGroup } = require('../cloak-core/integrationPlan');

const {
  fillEmptySlot, rewriteValueToFile, rewriteYamlBlocks, rollbackFile, sameUrlTarget, isProxyUrl,
  unwrapBackup, extractYamlBindings, writeOpenCodeOverride,
  writeConsumerOverride, encCloakWrite, resolveEncKey, encHomeOf, configUrlConflict,
} = require('../cloak-core/appInventory');
const { evaluateProxyRequest, getProvider } = require('../cloak-core/policy');
const { storeDetectedSecret } = require('../cloak-core/vault');
const { maskValue: maskHistoryValue, currentHistoryOperation } = require('../cloak-core/history');
const { fileStamp, sourceMayExist } = require('../cloak-core/agentDiscovery');
const { sameEndpoint, consumerProtocol, resolveProtocol } = require('../cloak-core/endpointProtocol');

function currentFileStamp(file) {
  try {
    const st = fs.statSync(file);
    return st.isFile() ? fileStamp(st) : null;
  } catch { return null; }
}

function configVersionsMatch(k, file) {
  return (k.configVersions || []).every(version => (file && version.file !== file)
    || (version.absent ? !sourceMayExist(version.file) : currentFileStamp(version.file) === version.stamp));
}

function confirmConfigVersions(k, entry) {
  if (configVersionsMatch(k)) return true;
  entry.status = 'skipped';
  entry.error = 'config-changed';
  entry.steps.push({ step: 'write', ok: false, detail: entry.error });
  return false;
}

function updateConfigVersion(k, file) {
  const version = k.configVersions?.find(candidate => candidate.file === file);
  if (version) version.stamp = currentFileStamp(file);
}

// owner ask 2026-12-09: the surfaced wording for a vendor refusal. fixed words of our own
// (F02-4: never vendor text), attached to every auth-rejected skip so the reader knows the
// refusal came FROM the vendor across a delivered request, never from Cloak blocking it.
const CLOAK_REFUSED_PROBE = 'CredLoop refused the probe before forwarding it.';
const VENDOR_REJECTED_HINT = 'The provider rejected CredLoop’s probe. Check the endpoint, API type and key before trying Fix again.';

// WP4 (owner R1 2026-12-07): a model-shaped 400 means the key passed auth (F02-4).
function isModelShaped400(text) {
  let parsed = null;
  try { parsed = JSON.parse(text); } catch { return false; }
  const err = parsed && parsed.error;
  if (!err || typeof err !== 'object' || typeof err.type !== 'string') return false;
  const authMarker = /auth|api[\s_-]?key|unauthorized|forbidden|credential|permission/i;
  const message = typeof err.message === 'string' ? err.message : '';
  return !authMarker.test(err.type) && !authMarker.test(message);
}

// pirouter case (2026-12-12): OpenRouter-style routers resolve the model after auth, so a
// valid key with the unknown probe model answers 404 naming the model (a bad key 401s).
// a 404 that names the model or endpoints, no auth marker, is a key accepted, not a route miss.
function isModelShaped404(text) {
  let parsed = null;
  try { parsed = JSON.parse(text); } catch { return false; }
  const err = parsed && parsed.error;
  if (!err || typeof err !== 'object') return false;
  const authMarker = /auth|api[\s_-]?key|unauthorized|forbidden|credential|permission/i;
  const type = typeof err.type === 'string' ? err.type : '';
  const message = typeof err.message === 'string' ? err.message : '';
  return /model|endpoint/i.test(`${type} ${message}`) && !authMarker.test(type) && !authMarker.test(message);
}

async function readCappedBodyText(res, cap) {
  const reader = res.body && typeof res.body.getReader === 'function' ? res.body.getReader() : null;
  if (!reader) return '';
  const chunks = [];
  let total = 0;
  try {
    while (total < cap) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(Buffer.from(value));
      total += value.length;
    }
    await reader.cancel();
  } catch { /* a partial body is enough for a shape check */ }
  return Buffer.concat(chunks).subarray(0, cap).toString('utf8');
}

function probeFailure(probe) {
  if (probe.detail === 'destination-unresolved') return probe.detail;
  return probe.status ? `${probe.verdict} (${probe.status})` : probe.verdict;
}

function createAppCloak({ ctx, historyStore, customProviders, resolveUpstreamBinding, assertPublicDestination, instantForget }) {
  const { registry, store, redactor, logger, secretsById, probeToken, providerPort } = ctx;
  const testRate = new Map(); // credential id -> last connection-test ms (2 s cooldown)

  // probe a credential end to end through the loopback proxy: reference, destination, vendor, auth.
  // two-step probe (2026-11-07): 401/403/404/410 on GET /models only means that route. retry once
  // with POST chat/completions, then mcp initialize. configs are rewritten only on 'working'.
  // audit fix 2026-11-20 (finding 8): probe paths come from the record's own prefixes, not a
  // hardwired /v1/*. a credential bound to /api was never probeable and cloak-all skipped it forever.
  function allowedPrefixesOf(rec) {
    // same prefix chain as evaluateProxyRequest: stored, bound path, provider, defaults.
    const stored = rec.policy && rec.policy.allowedPathPrefixes;
    if (stored && stored.length) return stored;
    const provider = getProvider(rec.provider, customProviders());
    if (!provider && rec.upstream) {
      try {
        const p = new URL(rec.upstream.baseUrl);
        if (p.pathname && p.pathname !== '/') return [`${p.pathname.replace(/\/+$/, '')}/`];
      } catch { /* fall through to the default */ }
      return ['/v1/', '/v1beta/', '/mcp/', '/mcp'];
    }
    return provider ? provider.allowedPathPrefixes : ['/v1/', '/v1beta/', '/mcp/', '/mcp'];
  }
  function probePathsFor(rec, templateApi = rec.templateApi) {
    let models = null;
    let chat = null;
    let messages = null;
    let mcp = null;
    for (const pre of allowedPrefixesOf(rec)) {
      if (typeof pre !== 'string' || !pre.startsWith('/')) continue;
      if (pre === '/mcp' || pre === '/mcp/') { mcp = '/mcp'; continue; }
      if (pre.endsWith('/')) {
        if (!models) models = `${pre}models`;
        if (!chat) chat = `${pre}chat/completions`;

        if (!messages) messages = `${pre}messages`;
      }
    }
    if (templateApi === 'anthropic-messages' && messages && !messages.endsWith('/v1/messages')) {
      messages = messages.replace(/messages$/, 'v1/messages');
    }
    return { models, chat, messages, mcp };
  }

  // WP4 (finding 8, owner R1 2026-12-07): internal authVerdict beside the frozen verdict strings.
  async function probeCredential(rec, opts) {
    const result = await probeCredentialInner(rec, opts);
    if (!result) return result;
    result.authVerdict = result.verdict === 'working' ? 'accepted'
      : result.verdict === 'auth-rejected' ? 'rejected' : 'unknown';
    // M10: the auth style the accepted probe proved lands on the binding (non-table only).
    if (!opts?.candidateId && !opts?.protocol && !rec.protocol && result.authVerdict === 'accepted' && !getProvider(rec.provider, customProviders())) {
      const paths = probePathsFor(rec);
      const d = evaluateProxyRequest(rec, { method: 'GET', pathSuffix: paths.models || paths.chat || paths.mcp || '/mcp', runtimePort: providerPort, upstreamOverrides: ctx.upstreamOverrides, customByName: customProviders() });
      if (d.ok && d.authInjection) {
        try { registry.recordAuthInjection(rec.id, d.authInjection); } catch { /* style persistence never fails a probe */ }
      }
    }
    return result;
  }

  async function probeCredentialInner(rec, { rateLimited = false, protocol = rec.protocol, templateApi, candidateId } = {}) {
    if (rateLimited) {
      const last = testRate.get(rec.id);
      if (last && Date.now() - last < 2000) {
        return { verdict: 'rate-limited', status: 0, detail: 'test_too_frequent', retryAfterMs: 2000 - (Date.now() - last), steps: [{ step: 'reference', ok: true, detail: rec.reference }] };
      }
      testRate.set(rec.id, Date.now());
    }
    const steps = [{ step: 'reference', ok: true, detail: rec.reference }];
    const attempts = []; // one entry per proxied attempt
    const probeRecord = protocol ? { ...rec, protocol } : rec;
    const probeDecision = (method, pathSuffix) => evaluateProxyRequest(probeRecord, { method, pathSuffix, runtimePort: providerPort, upstreamOverrides: ctx.upstreamOverrides, customByName: customProviders() });
    const paths = probePathsFor(rec, templateApi);
    if (!paths.models && !paths.chat && !paths.messages && !paths.mcp) {
      steps.push({ step: 'destination', ok: false, detail: 'no-probe-path (the credential admits no probeable route)' });
      return { verdict: 'not-routable', status: 0, detail: 'no-probe-path', steps, attempts };
    }
    const verdictOf = (status) => {
      if (status >= 200 && status < 300) return 'working';
      if (status === 401 || status === 403) return 'auth-rejected';
      if (status === 404) return 'reachable';
      return 'vendor-error';
    };
    const attempt = async (method, pathSuffix, bodyObj, extraHeaders = null, inspectModelErrors = false) => {
      const startedAt = Date.now();
      try {
      const probe = await fetch(`${ctx.proxyBaseUrl}${pathSuffix}`, {
        method,
        headers: { authorization: `Bearer ${rec.reference}`, 'x-cloak-probe': probeToken,
          ...(candidateId ? { 'x-cloak-candidate': candidateId } : {}),
          ...(protocol ? { 'x-cloak-protocol': protocol } : {}),
          ...(currentHistoryOperation()?.operationId ? { 'x-cloak-operation': currentHistoryOperation().operationId } : {}),
          ...(extraHeaders || {}), ...(bodyObj ? { 'content-type': 'application/json' } : {}) },
          ...(bodyObj ? { body: JSON.stringify(bodyObj) } : {}),
          signal: AbortSignal.timeout(20000),
        });
        const ms = Date.now() - startedAt;
        const entry = { method, path: pathSuffix, status: probe.status, ms };
        attempts.push(entry);
        const local = probe.headers.get('x-cloak-probe-source') === 'cloak';
        if (local && probe.status === 502) {
          const text = await readCappedBodyText(probe, 2048);
          let reason;
          try { reason = JSON.parse(text).error; } catch { /* unknown proxy error */ }
          if (reason === 'destination_unresolvable') {
            entry.error = 'destination-unresolved';
            return { error: entry.error, status: 0, ms };
          }
        }
        if (local && [401, 403].includes(probe.status)) {
          entry.error = 'cloak-probe-refused';
          return { error: entry.error, status: probe.status, ms };
        }
        if (inspectModelErrors && (probe.status === 400 || probe.status === 404)) {
          const bodyText = await readCappedBodyText(probe, 2048);
          entry.modelShaped400 = probe.status === 400 ? isModelShaped400(bodyText) : isModelShaped404(bodyText);
          return { status: probe.status, ms, modelShaped400: entry.modelShaped400 };
        }
        if (local && probe.ok) {
          entry.local = true;
          return { local: true, status: probe.status, ms };
        }
        return { status: probe.status, ms };
      } catch (e) {
        const code = e?.cause?.code || e?.name || 'network-error';
        attempts.push({ method, path: pathSuffix, error: code });
        return { error: code };
      }
    };
    // WP4 (finding 2, owner R1 2026-12-07): fixed fake model, anthropic-version header, Cloak's words only.
    const PROBE_MODEL = 'cloak-probe-model';
    const CHAT_BODY = { model: PROBE_MODEL, messages: [{ role: 'user', content: 'ping' }], max_tokens: 1 };
    const MESSAGES_BODY = { model: PROBE_MODEL, max_tokens: 1, messages: [{ role: 'user', content: 'ping' }] };
    const MESSAGES_HEADERS = { 'anthropic-version': '2023-06-01' };

    const MODEL_400_NOTICE = "vendor returned 400 for the test model; the key was accepted - check your provider's docs";
    const MODEL_404_NOTICE = "vendor returned 404 for the test model; the key was accepted - check your provider's docs";
    const MCP_INIT_BODY = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'cloak-probe', version: '1.0.0' } } };

    // WP4 (finding 2): one auth-proving leg, chat then Anthropic /messages on a route miss.
    const authLeg = async () => {
      const legs = [];
      if ((!protocol || protocol === 'openai') && paths.chat) legs.push({ path: paths.chat, label: 'chat/completions', short: 'chat', body: CHAT_BODY, headers: null });
      if ((!protocol || protocol === 'anthropic') && paths.messages) legs.push({ path: paths.messages, label: 'messages', short: 'messages', body: MESSAGES_BODY, headers: MESSAGES_HEADERS });
      if (protocol && rec.upstream && new URL(rec.upstream.baseUrl).pathname === '/') {
        for (const leg of [...legs]) {
          if (leg.path.startsWith('/v1/')) legs.push({ ...leg, path: leg.path.slice(3) });
        }
      }
      if (!legs.length) return { noLegs: true };
      let last = null;
      for (const leg of legs) {
        const decision = probeDecision('POST', leg.path);
        if (!decision.ok) continue;
        const r = await attempt('POST', leg.path, leg.body, leg.headers, true);
        if (r.local) return { refused: true };
        if (r.error) {
          steps.push({ step: 'vendor', ok: false, detail: `unreachable on ${leg.label} (${r.error})` });
          return { error: r.error, status: r.status, label: leg.label, short: leg.short };
        }
        steps.push({ step: 'vendor', ok: r.status >= 200 && r.status < 300, detail: `HTTP ${r.status} (${r.ms}ms) via ${leg.label}` });
        const out = { status: r.status, ms: r.ms, label: leg.label, short: leg.short };
        if (r.status >= 200 && r.status < 300) return { ...out, accepted: true };
        if (r.status === 401 || r.status === 403) return { ...out, rejected: true };
        if (r.status === 400 && r.modelShaped400) return { ...out, accepted: true, model400: true };
        if (r.status === 404 && r.modelShaped400) return { ...out, accepted: true, model404: true };
        if (r.status === 404 || r.status === 405) { last = { ...out, routeMissing: true }; continue; }
        return { ...out, inconclusive: true };
      }
      return last || { refused: true };
    };

    const legConclusion = (leg, modelsNote) => {
      if (leg.error === 'destination-unresolved') {
        return { verdict: 'unreachable', status: 0, detail: leg.error, steps, attempts };
      }
      if (leg.error === 'cloak-probe-refused') {
        return { verdict: 'not-routable', status: leg.status, detail: CLOAK_REFUSED_PROBE, steps, attempts };
      }
      if (leg.accepted) {
        const notice = leg.model400 ? MODEL_400_NOTICE : leg.model404 ? MODEL_404_NOTICE : null;
        steps.push({ step: 'auth', ok: true, detail: notice || `accepted via ${leg.label}` });
        return { verdict: 'working', status: leg.status, detail: notice || `${modelsNote}; working via ${leg.short} (HTTP ${leg.status})`, steps, attempts };
      }
      if (leg.rejected) {
        steps.push({ step: 'auth', ok: false, detail: `vendor rejected the key (HTTP ${leg.status})` });
        return { verdict: 'auth-rejected', status: leg.status, detail: `auth-rejected via ${leg.short} (HTTP ${leg.status}); ${modelsNote}`, steps, attempts };
      }
      return null;
    };

    if (protocol) {
      const leg = await authLeg();
      return legConclusion(leg, protocol) || { verdict: leg.error ? 'unreachable' : 'not-routable',
        status: leg.status || 0, detail: 'protocol-not-verified', steps, attempts };
    }
    // attempt 1: GET <prefix>/models, skipped when the credential has no models path.
    if (paths.models) {
      const decision = probeDecision('GET', paths.models);
      if (!decision.ok) {
        steps.push({ step: 'destination', ok: false, detail: decision.reason });
        return { verdict: 'not-routable', status: 0, detail: decision.reason, steps, attempts };
      }
      steps.push({ step: 'destination', ok: true, detail: decision.target.host });
      const first = await attempt('GET', paths.models, null);
      if (first.error === 'cloak-probe-refused') return legConclusion(first);
      if (first.error) {
        steps.push({ step: 'vendor', ok: false, detail: `unreachable (${first.error})` });
        return { verdict: 'unreachable', status: 0, detail: first.error, steps, attempts };
      }
      // The proxy can answer discovery locally even when DNS is down.
      if (first.local) {
        const leg = await authLeg();
        return legConclusion(leg, 'local discovery') || {
          verdict: leg.error ? 'unreachable' : leg.status ? 'vendor-error' : 'not-routable',
          status: leg.status || 0, detail: leg.error || 'auth not verified after local discovery', steps, attempts,
        };
      }
      if (first.status >= 200 && first.status < 300) {
        // audit fix 2026-11-20 (finding 12): a 2xx says reachable, not auth accepted.
        // WP4: a public /models proves nothing, one auth leg must pass.
        steps.push({ step: 'vendor', ok: true, detail: `reachable (HTTP ${first.status}, ${first.ms}ms)` }, { step: 'auth', ok: true, detail: 'reachable — no auth verdict (this route may be public)' });
        const leg = await authLeg();
        const decided = legConclusion(leg, `models answered ${first.status}`);
        if (decided) return decided;
        steps.push({ step: 'auth', ok: false, detail: leg.error ? `unreachable on ${leg.label} (${leg.error})` : (leg.refused ? `no probeable auth route (HTTP ${first.status})` : `no auth verdict via ${leg.label} (HTTP ${leg.status})`) });
        return { verdict: 'reachable', status: first.status, detail: `reachable (HTTP ${first.status}); auth verdict unproven`, steps, attempts };
      }
      steps.push({ step: 'vendor', ok: first.status !== 502 && first.status !== 504, detail: `HTTP ${first.status} (${first.ms}ms)` });
      // 401/403/404/410 says nothing about the key: attempt 2 runs the auth-proving legs.
      if ([401, 403, 404, 410].includes(first.status)) {
        const leg = await authLeg();
        const decided = legConclusion(leg, `models answered ${first.status}`);
        if (decided) return decided;
        if (leg.refused) {
          // policy refusal or transport failure: the models verdict stands.
          steps.push({ step: 'auth', ok: false, detail: `vendor rejected the key (HTTP ${first.status})` });
          return { verdict: verdictOf(first.status), status: first.status, detail: `HTTP ${first.status}`, steps, attempts };
        }
        if (leg.error) {

          const v1 = verdictOf(first.status);
          return { verdict: v1, status: first.status, detail: `${v1} via models (HTTP ${first.status}); ${leg.short} unreachable (${leg.error})`, steps, attempts };
        }
        // mcp fallback (audit 2026-11-08): one initialize via the proxy when /mcp is admitted.
        if (paths.mcp && [404, 405].includes(first.status) && (leg.routeMissing || leg.noLegs)) {
          const third = await attempt('POST', '/mcp', MCP_INIT_BODY);
          if (third.error === 'destination-unresolved') return legConclusion(third);
          if (third.error) {
            steps.push({ step: 'vendor', ok: false, detail: `unreachable on MCP initialize (${third.error})` });
          } else {
            steps.push({ step: 'vendor', ok: third.status >= 200 && third.status < 300, detail: `HTTP ${third.status} (${third.ms}ms) via MCP initialize` });
            if (third.status >= 200 && third.status < 300) {
              steps.push({ step: 'auth', ok: true, detail: 'accepted via MCP initialize' });
              return { verdict: 'working', status: third.status, detail: `models answered ${first.status}; working via MCP initialize (HTTP ${third.status})`, steps, attempts };
            }
            steps.push({ step: 'auth', ok: false, detail: `vendor rejected the key (HTTP ${third.status})` });
            return { verdict: verdictOf(third.status), status: third.status, detail: `models ${first.status}; ${leg.short} ${leg.status}; MCP ${third.status}`, steps, attempts };
          }
        }
        steps.push({ step: 'auth', ok: false, detail: `vendor rejected the key (HTTP ${leg.status})` });
        const v1 = verdictOf(first.status);
        const v2 = verdictOf(leg.status);
        return { verdict: v2, status: leg.status, detail: `${v1} via models (${first.status}); ${v2} via ${leg.short} (${leg.status})`, steps, attempts };
      }
      steps.push({ step: 'auth', ok: false, detail: `vendor returned HTTP ${first.status}` });
      return { verdict: 'vendor-error', status: first.status, detail: `HTTP ${first.status}`, steps, attempts };
    }
    const firstPath = paths.chat || paths.mcp;
    // WP8b (finding 10): dead ternary removed, the probe leg is POST.
    const decision = probeDecision('POST', firstPath);
    if (!decision.ok) {
      steps.push({ step: 'destination', ok: false, detail: decision.reason });
      return { verdict: 'not-routable', status: 0, detail: decision.reason, steps, attempts };
    }
    steps.push({ step: 'destination', ok: true, detail: decision.target.host });
    const first = await attempt('POST', firstPath, paths.chat ? CHAT_BODY : MCP_INIT_BODY);
    if (first.error === 'cloak-probe-refused') return legConclusion(first);
    if (first.error) {
      steps.push({ step: 'vendor', ok: false, detail: `unreachable (${first.error})` });
      return { verdict: 'unreachable', status: 0, detail: first.error, steps, attempts };
    }
    steps.push({ step: 'vendor', ok: first.status >= 200 && first.status < 300, detail: `HTTP ${first.status} (${first.ms}ms) via ${firstPath}` });
    if (first.status >= 200 && first.status < 300) {
      steps.push({ step: 'auth', ok: true, detail: `accepted via ${firstPath}` });
      return { verdict: 'working', status: first.status, detail: `HTTP ${first.status}`, steps, attempts };
    }
    // models-less credential: the mcp fallback still applies on a 404/405 chat answer.
    if (paths.chat && paths.mcp && [404, 405].includes(first.status)) {
      const second = await attempt('POST', '/mcp', MCP_INIT_BODY);
      if (second.error === 'destination-unresolved') return legConclusion(second);
      if (!second.error && second.status >= 200 && second.status < 300) {
        steps.push({ step: 'vendor', ok: true, detail: `HTTP ${second.status} (${second.ms}ms) via MCP initialize` });
        steps.push({ step: 'auth', ok: true, detail: 'accepted via MCP initialize' });
        return { verdict: 'working', status: second.status, detail: `chat answered ${first.status}; working via MCP initialize (HTTP ${second.status})`, steps, attempts };
      }
    }
    steps.push({ step: 'auth', ok: false, detail: `vendor rejected the key (HTTP ${first.status})` });
    return { verdict: verdictOf(first.status), status: first.status, detail: `HTTP ${first.status}`, steps, attempts };
  }

  // routing gate (incident 2026-11-06): rewriting a key in a config cloak cannot re-point sent
  // the raw reference straight to the vendor and every such app 401'd. needs a base-url override,
  // a vendor url that binds (strict https + public domain). anything else: keep the raw key, say why.
  // F04-1 (audit 2026-11-28): write scope is the app's own directory, not the profile root
  // (a junction could hop anywhere under it). cross-file apps get the nearest common dir.
  function writeScopeOf(k) {
    const files = [k.file, k.boundFile].filter((f) => typeof f === 'string' && f);
    try {
      let dir = path.dirname(files[0]);
      for (const f of files.slice(1)) {
        const other = path.dirname(f);
        while (dir && other !== dir && !other.startsWith(dir + path.sep)) {
          const up = path.dirname(dir);
          if (up === dir) break;
          dir = up;
        }
      }
      return dir;
    } catch {
      return null;
    }
  }

  function writeEncrypted(app, k, pair, url) {
    if (!k.baseUrl || k.overrideReason) return { ok: false, verified: false, error: k.overrideReason || 'missing-endpoint' };
    const result = encCloakWrite({
      file: k.file, key: resolveEncKey(encHomeOf(k.file)), appProcessName: app.name,
      reference: pair.to, matchValue: pair.from, refUrl: url,
      expectedUrl: k.baseUrl, expectedId: k.context,
    });
    return { ...result, verified: result.ok, replacements: result.ok ? 1 : 0 };
  }

  function computeRouting(app, k, suppliedBaseUrl) {
    if (app.providerLayout?.error) return { ok: false, reason: app.providerLayout.error, refUrl: null };
    if (app.resolvable === false) return { ok: false, reason: 'app-not-routable', refUrl: null };
    if (k.overrideReason) return { ok: false, reason: k.overrideReason, refUrl: null };
    if (k.endpointSource === 'catalogue' && !(k.overrideSupported && k.overrideFile && k.overridePlan)) {
      return { ok: false, reason: 'no-writable-endpoint-config', refUrl: null };
    }
    // raw-at-proxy repair (owner hit it live 2026-11-14): a config url that is already the
    // proxy is not a destination. the vendor url must come from a non-proxy source.
    const configUrlIsProxy = k.baseUrl ? isProxyUrl(k.baseUrl, ctx.proxyBaseUrl) : false;
    if (configUrlIsProxy) {
      const yamlVendor = (k.yamlBlockUrl && !isProxyUrl(k.yamlBlockUrl, ctx.proxyBaseUrl)) ? k.yamlBlockUrl : null;
      const saved = k.kind === 'raw' && k.credentialId && registry.get(k.credentialId);
      const known = k.kind === 'ref' ? registry.getByReference(k.reference)?.upstream?.baseUrl
        : saved?.status === 'active' && (k.source === 'service' || secretsById.get(saved.id) === k.value) && saved.upstream?.baseUrl;
      const inherited = known || inheritSlotUpstream(app, k);

      const source = suppliedBaseUrl || yamlVendor || inherited;
      if (!source) {
        return { ok: false, reason: 'no-vendor-destination-known: enter the original provider endpoint in Vault', refUrl: null };
      }
      const destinationSource = suppliedBaseUrl ? 'supplied' : (yamlVendor ? 'yaml-binding' : 'inherited-slot');
      const bind = resolveUpstreamBinding(source);
      if (!bind.ok) return { ok: false, reason: bind.error || 'invalid-base-url', refUrl: null };
      let destPath = '';
      try { destPath = new URL(bind.upstream.baseUrl).pathname || ''; } catch { destPath = ''; }
      return {
        ok: true,
        reason: null,
        refUrl: `${ctx.proxyBaseUrl}${destPath}`,
        urlTarget: `${ctx.proxyBaseUrl}${destPath}`,

        baseReplacement: k.baseUrl !== `${ctx.proxyBaseUrl}${destPath}`
          ? { from: k.baseUrl, to: `${ctx.proxyBaseUrl}${destPath}` } : null,
        yamlReplacement: yamlVendor ? { from: yamlVendor, to: `${ctx.proxyBaseUrl}${destPath}` } : null,
        upstream: bind.upstream,
        destinationSource,
      };
    }
    const baseUrl = k.baseUrl ?? suppliedBaseUrl; // the config always wins; the body only fills a gap
    if (!baseUrl && k.kind === 'ref' && k.reference) {
      const record = registry.getByReference(k.reference);
      if (!record || record.status !== 'active' || !record.upstream?.baseUrl || !matchesBinding(app, k, record)) {
        return { ok: false, reason: 'binding-changed', refUrl: null };
      }
      const bind = resolveUpstreamBinding(record.upstream.baseUrl);
      if (!bind.ok) return { ok: false, reason: bind.error || 'invalid-base-url', refUrl: null };
      let destPath = '';
      try { destPath = new URL(bind.upstream.baseUrl).pathname || ''; } catch { destPath = ''; }
      const refUrl = `${ctx.proxyBaseUrl}${destPath}`;
      if (k.refUrl && !sameUrlTarget(k.refUrl, refUrl)) return { ok: false, reason: 'binding-changed', refUrl: null };
      return {
        ok: true, reason: null, refUrl, urlTarget: refUrl,
        baseReplacement: { from: null, to: refUrl },
        upstream: bind.upstream, destinationSource: 'saved-reference',
      };
    }
    if (!baseUrl) return { ok: false, reason: 'no-base-url-in-config', refUrl: null };
    const bind = resolveUpstreamBinding(resolveProtocol({ url: baseUrl }).baseUrl || baseUrl);
    if (!bind.ok) return { ok: false, reason: bind.error || 'invalid-base-url', refUrl: null };
    // proxy origin + the bound destination path, so the app keeps its relative calls.
    let destPath = '';
    try { destPath = new URL(bind.upstream.baseUrl).pathname || ''; } catch { destPath = ''; }
    const varName = k.baseUrlLine ? String(k.baseUrlLine).split('=')[0].trim().replace(/^#\s*/, '') : null;
    return {
      ok: true,
      reason: null,
      refUrl: `${ctx.proxyBaseUrl}${destPath}`,
      urlTarget: `${ctx.proxyBaseUrl}${destPath}`,
      // in-file url pair only when the config declares the url. a commented override is
      // rewritten as a whole line; the fix Pair path has no url token to re-point.
      baseReplacement: k.baseUrl
        ? (k.baseUrlWeak && k.baseUrlLine && varName
          ? { from: k.baseUrlLine, to: `${varName}=${ctx.proxyBaseUrl}${destPath}` }
          : { from: k.baseUrl, to: `${ctx.proxyBaseUrl}${destPath}` })
        : null,
      yamlReplacement: (k.yamlBlockUrl && k.yamlBlockUrl !== `${ctx.proxyBaseUrl}${destPath}`)
        ? { from: k.yamlBlockUrl, to: `${ctx.proxyBaseUrl}${destPath}` }
        : null,
      upstream: bind.upstream,
      destinationSource: 'config-url',
    };
  }

  // --- Destination inheritance for the raw-at-proxy repair (owner case 2026-11-14) ---
  // sources for a swapped-in raw key: the slot recorded on the credential, or the key file's
  // .cloakbak backups. Never guess a destination.
  function inheritSlotUpstream(app, k) {
    if (k.context) {
      // registry.list() is a projection without the slot field: read raw records via get().
      const cands = registry.list()
        .map(r => registry.get(r.id))
        .filter(r => r && r.slot && r.slot.app === app.id && r.slot.context === k.context
          && (!r.slot.file || r.slot.file === k.file) && r.upstream && r.upstream.baseUrl);
      if (cands.length === 1) return cands[0].upstream.baseUrl;
      if (cands.length > 1) return null; // ambiguous: fail closed
    }
    return inheritFromBackup(app, k);
  }

  function escapeRegExp(s) { return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

  function referenceForValue(value) {
    for (const rec of registry.list()) {
      if (rec.shard || rec.decoy) continue;
      let v = null;
      try { v = store.get(rec.id); } catch { continue; }
      if (v === value) return rec.reference;
    }
    return null;
  }

  function inheritFromBackup(app, k) {
    if (!k.file || !k.context) return null;
    // the vendor url survives in backups: yaml blocks hold the real base_url, and the key
    // file's pre-cloak value maps back to the credential. all generations, newest first.
    const sources = [{ live: k.file, kind: 'key' }];
    if (k.boundFile && k.boundFile !== k.file) sources.push({ live: k.boundFile, kind: 'yaml' });
    for (const src of sources) {
      let backups;
      try {
        const dir = path.dirname(src.live);
        const base = path.basename(src.live);
        backups = fs.readdirSync(dir)
          .filter(f => f.startsWith(base) && f.includes('.cloakbak'))
          .map(f => ({ p: path.join(dir, f), t: fs.statSync(path.join(dir, f)).mtimeMs }))
          .sort((a, b) => b.t - a.t);
      } catch { continue; }
      for (const b of backups) {
        let text = null;
        try {
          const raw = fs.readFileSync(b.p, 'utf8');
          // A planted plaintext file with a *.cloakbak* name must never inherit a
          // destination: only service-written, authenticated backups carry a marker.
          if (!/^CLOAKBAK[12]:/.test(raw)) continue;
          text = unwrapBackup(raw, src.live);
        } catch { continue; } // undecryptable: skip
        if (!text) continue;
        if (src.kind === 'yaml') {
          for (const binding of extractYamlBindings(text)) {
            if (binding.envName === k.context && binding.baseUrl && !isProxyUrl(binding.baseUrl, ctx.proxyBaseUrl)) {
              return binding.baseUrl;
            }
          }
        } else {
          const re = new RegExp(`^\\s*#?\\s*${escapeRegExp(k.context)}\\s*=\\s*(\\S+)\\s*$`, 'm');
          const m = re.exec(text);
          if (!m) continue;
          const ref = referenceForValue(m[1]);
          const oldRec = ref ? registry.getByReference(ref) : null;
          if (oldRec && oldRec.upstream && oldRec.upstream.baseUrl) return oldRec.upstream.baseUrl;
        }
      }
    }
    return null;
  }

  // dual-url rule (2026-11-07): when .env and yaml both declare a url they must mean the same
  // vendor, otherwise nothing is rewritten. marks the entry skipped, answers true to bail.
  function urlConflictSkip(k, ctx, entry, appId) {
    if (!configUrlConflict(k, ctx.proxyBaseUrl)) return false;
    entry.status = 'skipped';
    entry.error = `url-conflict (env=${k.envFileUrl} yaml=${k.yamlBlockUrl})`;
    entry.steps.push({ step: 'destination', ok: false, detail: entry.error });
    logger.event('apps-cloak-skipped', { app: appId, reason: 'url-conflict' });
    return true;
  }

  // A local route check permits configuration only. It cannot prove upstream auth.
  function checkLlmRoute(rec, protocol, entry, templateApi) {
    const paths = probePathsFor(rec, templateApi);
    const pathSuffix = (protocol || rec.protocol) === 'anthropic' ? paths.messages : paths.chat;
    if (!pathSuffix || paths.mcp) return false;
    const decision = evaluateProxyRequest(protocol ? { ...rec, protocol } : rec, {
      method: 'POST', pathSuffix, runtimePort: providerPort,
      upstreamOverrides: ctx.upstreamOverrides, customByName: customProviders(),
    });
    entry.steps.push({ step: 'route', ok: decision.ok, detail: decision.ok ? 'local route verified' : 'not-routable' });
    if (!decision.ok) {
      entry.status = 'skipped';
      entry.error = 'not-routable';
    }
    return true;
  }

  async function cloakOneKey({ app, k, routing, changes, credentialId = k.credentialId, preferredReference = null }) {
    if (k.serviceDuplicate) return { status: 'skipped', verified: false, keyId: k.keyId, app: app.id, error: 'service-read-only' };
    const start = changes.length;
    const operation = currentHistoryOperation();
    if (operation?.targets) operation.targets.push({ appId: app.id, appName: app.name, keyId: k.keyId, credentialId: k.credentialId });
    if (operation?.appId === app.id) operation.appName = app.name;
    const entry = {
      keyId: k.keyId, app: app.id, file: k.file, mask: k.mask,
      status: 'failed', error: null, reference: null, verified: false,
      backupPath: null, refUrl: routing.refUrl, credentialId: null, steps: [],
    };
    if (!routing.ok) {
      entry.status = 'skipped';
      entry.error = routing.reason;
      entry.steps.push({ step: 'destination', ok: false, detail: routing.reason });
      logger.event('apps-cloak-skipped', { app: app.id, reason: routing.reason });
      return entry;
    }
    const { protocol, error } = consumerProtocol(app, k, routing.upstream?.baseUrl, routing.protocol);
    if (error) return { ...entry, status: 'skipped', error };
    if (urlConflictSkip(k, ctx, entry, app.id)) return entry;
    // M7 (audit 2026-11-12): the destination must resolve to a public address. a public
    // hostname can point at the LAN or the cloud metadata endpoint.
    let destUnresolved = false;
    if (routing.upstream) {
      const dest = await assertPublicDestination(routing.upstream.baseUrl);
      if (ctx.consumerLocks?.has(app.id)) return { ...entry, status: 'skipped', error: 'consumer_locked' };
      if (!dest.ok) {
        // WP5 (finding 7, owner 3A 2026-12-07): unresolved is missing, private stays a refusal (F03-5).
        const unresolvedOnly = dest.ok === false && dest.error === 'destination-unresolved';
        if (!unresolvedOnly) {
          entry.status = 'skipped';
          entry.error = dest.error;
          entry.steps.push({ step: 'destination', ok: false, detail: dest.error });
          logger.security('apps-cloak-destination-refused', { app: app.id, reason: dest.error });
          return entry;
        }
        destUnresolved = true;
        routing.upstream = { ...routing.upstream, verified: false, verifyError: dest.error };
        logger.event('apps-cloak-destination-unverified', { app: app.id, host: routing.upstream.host });
      }
    }
    try {
      if (k.source === 'service') {
        const restoring = k.status === 'mismatch-raw-proxy' && credentialId &&
          registry.get(credentialId)?.upstream?.baseUrl === routing.upstream?.baseUrl;
        if (destUnresolved || (!restoring && routing.upstream?.baseUrl !== k.baseUrl)) return { ...entry, status: 'skipped', error: 'destination-unresolved' };
        const active = await ctx.serviceWriter.read(app, k);
        if (credentialId && secretsById.get(credentialId) !== active.value.key) return { ...entry, status: 'skipped', error: 'service-changed' };
        k = { ...k, value: active.value.key, slot: k.slot };
      }
      // 1. vault: reuse the existing credential when the value is already stored
      if (!credentialId && k.value) {
        for (const [id, value] of secretsById) if (value === k.value) { credentialId = id; break; }
      }
      let reference = credentialId ? (registry.get(credentialId)?.reference ?? null) : null;
      if (!reference) {
        const created = storeDetectedSecret({
          registry, store, value: k.value,
          provider: 'generic',
          label: `cloak-all from ${app.name}`,
          upstream: routing.upstream || null,
        });
        secretsById.set(created.id, k.value);
        redactor.register(k.value, created.id);
        reference = created.reference;
        entry.credentialId = created.id;
        logger.event('apps-cloak-vaulted', { id: created.id.slice(0, 12), app: app.id, provider: k.provider });
      } else {
        entry.credentialId = credentialId;
        // reused credential: a never-used disagreeing binding is corrected (rebind, audited);
        // a used one stays immutable and the owner resolves the drift.
        const rec = registry.get(credentialId);
        if (routing.upstream && rec.upstream && sameEndpoint(rec.upstream.baseUrl, routing.upstream.baseUrl)) {
          routing.upstream = rec.upstream;
        } else if (routing.upstream && !rec.upstream) {
          const r = registry.setUpstream(rec.id, routing.upstream);
          if (!r || !r.ok) {
            entry.status = 'skipped';
            entry.error = 'bind-failed';
            entry.steps.push({ step: 'destination', ok: false, detail: 'bind-failed' });
            logger.event('apps-cloak-skipped', { app: app.id, reason: 'bind-failed' });
            return entry;
          }
          if (r.rebound) {
            historyStore.append({ kind: 'event', event: { action: 'rebind', subject: rec.id, verdict: 'success', reason: 'never-used binding corrected at cloak-all' } });
          }
          logger.event('apps-cloak-bound', { id: rec.id.slice(0, 12), host: routing.upstream.host });
        } else if (routing.upstream && rec.upstream && rec.upstream.baseUrl !== routing.upstream.baseUrl) {
          const r = registry.setUpstream(rec.id, routing.upstream);
          if (r && r.ok && r.rebound) {
            historyStore.append({ kind: 'event', event: { action: 'rebind', subject: rec.id, verdict: 'success', reason: 'never-used binding corrected at cloak-all (dest-mismatch)' } });
            logger.event('apps-cloak-rebound', { id: rec.id.slice(0, 12), host: routing.upstream.host });
          } else {
            entry.status = 'skipped';
            entry.error = 'dest-mismatch';
            entry.steps.push({ step: 'destination', ok: false, detail: 'dest-mismatch' });
            logger.event('apps-cloak-skipped', { app: app.id, reason: 'dest-mismatch' });
            return entry;
          }
        }
      }
      entry.reference = reference;
      entry.steps.push({ step: 'reference', ok: true, detail: reference });
      entry.steps.push(destUnresolved
        ? { step: 'destination', ok: false, detail: `${routing.upstream.host} (destination-unresolved: stored unverified)` }
        : { step: 'destination', ok: true, detail: routing.upstream.host });
      const probeRec = registry.getByReference(reference);
      let writeUnverified = false;
      if (probeRec && !destUnresolved && checkLlmRoute(probeRec, protocol, entry, k.overridePlan?.apiType)) {
        if (entry.error) return entry;
      } else if (k.source === 'service') {
        return { ...entry, status: 'skipped', error: 'not-routable' };
      } else {
        const probe = probeRec
          ? await probeCredential(probeRec, { rateLimited: false, protocol, templateApi: k.overridePlan?.apiType })
          : { verdict: 'not-routable', status: 0, detail: 'reference-missing' };
        // write gate (WP4 R1, WP5 3A, F3): accepted writes, an evaluated unresolved writes unverified.
        const accepted = probe.verdict === 'working' && probe.authVerdict === 'accepted';

        const authEvaluated = probe.authVerdict === 'accepted' || probe.authVerdict === 'unknown';
        writeUnverified = !k.overrideFile && k.format !== 'enc-chromium' && !accepted && destUnresolved && authEvaluated;
        if (!accepted && !writeUnverified) {
          entry.status = 'skipped';
          entry.error = probeFailure(probe);
          // owner ask 2026-12-09: a vendor refusal must be attributed to the vendor (see
          // VENDOR_REJECTED_HINT); every other skip reason stays as-is.
          if (probe.verdict === 'auth-rejected') entry.fixHint = VENDOR_REJECTED_HINT;
          else if (probe.detail === CLOAK_REFUSED_PROBE) entry.fixHint = CLOAK_REFUSED_PROBE;
          entry.steps.push({ step: 'probe', ok: false, detail: entry.error });
          logger.event('apps-cloak-skipped', { app: app.id, reason: entry.error });
          return entry;
        }
        entry.steps.push(accepted
          ? { step: 'probe', ok: true, detail: `working (${probe.detail})` }
          : { step: 'probe', ok: false, detail: `unverified write (destination-unresolved; probe ${probe.verdict})` });
        if (accepted) entry.acceptedProbe = { verdict: probe.verdict, status: probe.status };
      }
      // 3. rewrite: key + vendor url to the proxy, one atomic write per file. cross-file: key
      //    file first, then the yaml block; a failed url re-point rolls the key write back.
      const urlTarget = routing.urlTarget || null;
      const boundFile = k.overrideFile || k.boundFile || null;
      if (k.source === 'service') {
        if (ctx.consumerLocks?.has(app.id)) return { ...entry, status: 'skipped', error: 'consumer_locked' };
        const result = await ctx.serviceWriter.apply(app, k, entry.credentialId, routing.refUrl,
          routing.origin || k.origin || 'consumer', preferredReference);
        entry.steps.push({ step: 'verify', ok: result.ok, detail: result.error || 'Active key and endpoint verified' });
        if (!result.ok) return { ...entry, status: result.rolledBack || result.error === 'ROLLBACK INCOMPLETE' ? 'failed' : 'skipped',
          error: result.error, rolledBack: result.rolledBack };
        return { ...entry, status: 'cloaked', reference: result.reference, verified: true, connectionStatus: 'awaiting-connection' };
      }
      if (app.providerLayout?.desktop) {
        const changed = await ctx.checkDesktop(app, k.providerId, k);
        if (changed) return { ...entry, status: 'skipped', error: changed };
      }
      if (!confirmConfigVersions(k, entry)) return entry;
      const plan = integrationPlan(app, k, entry.credentialId, routing.upstream.baseUrl);
      plan.protocol = protocol;
      plan.templateApi = k.overridePlan?.apiType;
      plan.action = 'install';
      plan.origin = routing.origin || k.origin || 'consumer';
      plan.reference = preferredReference;
      if (ctx.consumerLocks?.has(app.id)) return { ...entry, status: 'skipped', error: 'consumer_locked' };
      const outcome = runGroup(ctx, plan, ref => {
        if (!confirmConfigVersions(k, entry)) return { ok: false, error: entry.error };
        reference = ref;
        entry.reference = ref;
        entry.steps.find(step => step.step === 'reference').detail = ref;
        const remember = descriptor => {
          plan.ownership = { file: boundFile, keyFile: k.file, context: k.context, descriptor };
          return true;
        };
        if (!boundFile || boundFile === k.file) {
          const urlPair = routing.baseReplacement ? { from: routing.baseReplacement.from, to: routing.baseReplacement.to } : null;
          const pair = { from: k.value, to: reference };
          const rw = k.overridePlan ? writeConsumerOverride(boundFile, k.overridePlan, urlTarget, false, pair, remember, k.overrideStamp)
            : k.format === 'enc-chromium' ? writeEncrypted(app, k, pair, urlTarget)
            : rewriteValueToFile(k.file, [pair, urlPair].filter(Boolean), undefined, { scopeRoot: writeScopeOf(k), requireUnique: k.format === 'json',
              binding: k.format === 'env' ? { format: k.format, context: k.context } : null });
          entry.verified = rw.verified;
          entry.backupPath = rw.backupPath;
          entry.error = rw.error;
          entry.status = rw.ok ? 'cloaked' : 'failed';
          entry.steps.push({ step: 'write', ok: rw.ok, detail: rw.ok ? 'verified by re-read' : rw.error });
          if (rw.ok) {
            updateConfigVersion(k, k.file);
            changes.push({ file: k.file, from: maskHistoryValue(k.value), to: maskHistoryValue(reference) });
            if (urlPair) changes.push({ file: k.file, from: routing.baseReplacement.from, to: urlPair.to });
            logger.event('apps-cloak-rewritten', { app: app.id, file: path.basename(k.file), replacements: rw.replacements });
          } else {
            logger.security('apps-cloak-rewrite-failed', { app: app.id, error: rw.error });
          }
        } else {
          // cross-file: key (+ a same-file env url) first.
          const keyPairs = [{ from: k.value, to: reference }];
          if (k.envFileUrl && routing.baseReplacement) keyPairs.push({ from: routing.baseReplacement.from, to: routing.baseReplacement.to });
          const keyOpts = { scopeRoot: writeScopeOf(k), requireUnique: !!k.overrideFile || k.format === 'json',
            binding: (k.overridePlan || (k.format === 'env')) &&
              { format: k.format, context: k.context, opencodeAuth: k.overridePlan?.kind === 'split-json' } };
          const keyRw = k.emptySlot ? fillEmptySlot(k, reference) : rewriteValueToFile(k.file, keyPairs, undefined, keyOpts);
          entry.backupPath = keyRw.backupPath;
          if (!keyRw.ok) {
            entry.verified = false;
            entry.error = keyRw.error;
            entry.status = 'failed';
            entry.steps.push({ step: 'write', ok: false, detail: keyRw.error });
            logger.security('apps-cloak-rewrite-failed', { app: app.id, error: keyRw.error });
          } else {
            // url re-point by source: a yaml table is block-scoped, a bridged json endpoint is a
            // plain token rewrite (the bridge fires only on a single occurrence).
            const urlRw = !configVersionsMatch(k, boundFile) ? { ok: false, error: 'config-changed' }
              : k.overridePlan ? writeConsumerOverride(boundFile, k.overridePlan, urlTarget, false, null, remember, k.overrideStamp)
              : routing.yamlReplacement && k.yamlBlockUrl
              ? rewriteYamlBlocks(boundFile, [{ envVar: k.context, fromUrl: routing.yamlReplacement.from, toUrl: routing.yamlReplacement.to }], { scopeRoot: writeScopeOf(k) })
              : (!k.yamlBlockUrl && routing.baseReplacement && k.baseUrl && !isProxyUrl(k.baseUrl, ctx.proxyBaseUrl))
                ? rewriteValueToFile(boundFile, [{ from: routing.baseReplacement.from, to: routing.baseReplacement.to }], undefined, { scopeRoot: writeScopeOf(k), requireUnique: true })
                : { ok: true, verified: true, backupPath: null, replacements: 0, error: null };
            entry.verified = keyRw.verified && urlRw.verified;
            if (urlRw.ok) {
              updateConfigVersion(k, k.file);
              updateConfigVersion(k, boundFile);
              entry.status = 'cloaked';
              entry.backupPath = urlRw.backupPath ? `${keyRw.backupPath}; ${urlRw.backupPath}` : keyRw.backupPath;
              entry.error = null;
              entry.steps.push({ step: 'write', ok: true, detail: 'verified by re-read (key file + endpoint file)' });
              changes.push({ file: k.file, from: maskHistoryValue(k.value), to: maskHistoryValue(reference) });
              if (k.envFileUrl && urlTarget) changes.push({ file: k.file, from: k.envFileUrl, to: urlTarget });
              if (routing.yamlReplacement && k.yamlBlockUrl) changes.push({ file: boundFile, from: routing.yamlReplacement.from, to: routing.yamlReplacement.to });
              else if (urlRw.replacements) changes.push({ file: boundFile, from: routing.baseReplacement.from, to: routing.baseReplacement.to });
              logger.event('apps-cloak-rewritten', { app: app.id, file: path.basename(k.file), replacements: keyRw.replacements + (urlRw.replacements || 0) });
            } else {
              entry.verified = false;
              entry.error = 'repoint-failed:' + (urlRw.error || 'url-rewrite-failed');
              entry.status = 'skipped';
              entry.steps.push({ step: 'write', ok: false, detail: entry.error });
            }
          }
        }
        return { ok: entry.status === 'cloaked' && entry.verified, error: entry.error };
      });
      if (outcome.undo) entry.undo = outcome.undo;
      if (!outcome.ok) {
        changes.length = start;
        entry.verified = false;
        entry.rolledBack = !!outcome.rolledBack;
        entry.error = outcome.error || 'write-failed';
        if (entry.rolledBack) entry.error += ' (rolled back)';
        if (entry.error === 'request-active') entry.status = 'skipped';
        else if (entry.status !== 'skipped' || entry.error.includes('INCOMPLETE')) entry.status = 'failed';
        entry.steps.push({ step: 'verify', ok: false, detail: entry.error });
      }
      if (writeUnverified && entry.status === 'cloaked') {

        entry.error = 'destination-unresolved (written unverified)';
      }
    } catch (e) {
      entry.error = k.source === 'service' ? 'service-changed' : String(e?.message || e).slice(0, 120);
      entry.steps.push({ step: 'write', ok: false, detail: entry.error });
      logger.security('apps-cloak-failed', { app: app.id, error: entry.error });
    }
    if (app.providerLayout?.desktop && entry.status === 'cloaked') await ctx.refreshDesktop(app, k.providerId, routing.refUrl);
    // slot record: a later swapped-in key for the same slot inherits this destination.
    if (entry.status === 'cloaked' && entry.credentialId && k.context) {
      try { registry.recordSlot(entry.credentialId, { app: app.id, context: k.context, file: k.file }); } catch { /* the slot is an optimization: never fail the cloak */ }
    }
    // a verified cloak un-deletes the key. every cloak route funnels
    // through here, so the clear cannot diverge.
    if (entry.status === 'cloaked' && k.value && instantForget && typeof instantForget.forget === 'function') {
      try { instantForget.forget({ file: k.file, context: k.context, value: k.value }); } catch { /* best effort */ }
    }
    if (entry.status === 'cloaked' && !entry.acceptedProbe) entry.connectionStatus = 'awaiting-connection';
    return entry;
  }

  // url repair for mismatch-ref-url (owner spec 2026-11-08): the config holds a live reference
  // but the url still points at the vendor. Keep the reference and the same
  // route, backup, re-read and rollback checks as cloakOneKey.
  async function repointUrlPairing({ app, k, changes }) {
    const entry = {
      keyId: k.keyId, app: app.id, file: k.file, mask: k.mask,
      status: 'failed', error: null, reference: null, verified: false,
      backupPath: null, refUrl: null, credentialId: null, steps: [],
    };
    const reference = k.reference || null;
    entry.reference = reference;
    const rec = reference ? registry.getByReference(reference) : null;
    if (!rec) {
      entry.error = 'missing reference: the vault no longer knows this key — cannot verify; restore the real key by hand or re-add it';
      entry.steps.push({ step: 'reference', ok: false, detail: entry.error });
      logger.event('apps-cloak-skipped', { app: app.id, reason: 'stale-ref' });
      return entry;
    }
    if (!matchesBinding(app, k, rec)) return { ...entry, status: 'skipped', error: 'binding-changed' };
    entry.credentialId = rec.id;
    entry.steps.push({ step: 'reference', ok: true, detail: reference });
    let routing;
    try { routing = computeRouting(app, k); } catch (e) { routing = { ok: false, reason: String(e?.message || e).slice(0, 80), refUrl: null }; }
    if (!routing.ok) {
      entry.status = 'skipped';
      entry.error = routing.reason;
      entry.steps.push({ step: 'destination', ok: false, detail: routing.reason });
      logger.event('apps-cloak-skipped', { app: app.id, reason: routing.reason });
      return entry;
    }
    entry.refUrl = routing.refUrl;
    if (urlConflictSkip(k, ctx, entry, app.id)) return entry;
    entry.steps.push({ step: 'destination', ok: true, detail: routing.upstream.host });
    if (checkLlmRoute(rec, k.apiProtocol, entry)) {
      if (entry.error) return entry;
    } else {
      const probe = await probeCredential(rec, { rateLimited: false });
      if (probe.verdict !== 'working' || probe.authVerdict !== 'accepted') {
        entry.status = 'skipped';
        entry.error = probeFailure(probe);
        entry.steps.push({ step: 'probe', ok: false, detail: entry.error });
        logger.event('apps-cloak-skipped', { app: app.id, reason: entry.error });
        return entry;
      }
      entry.steps.push({ step: 'probe', ok: true, detail: `working (${probe.detail})` });
      entry.acceptedProbe = { verdict: probe.verdict, status: probe.status };
    }
    // write: url pairs only, the key line already holds the reference.
    const urlTarget = k.refUrl || routing.baseReplacement?.to;
    if (k.source === 'service') {
      if (!k.refUrl || k.disconnected || !rec.bindingId || k.refUrl !== routing.refUrl ||
          rec.upstream?.baseUrl !== routing.upstream?.baseUrl) return { ...entry, status: 'skipped', error: 'destination-changed' };
      try {
        const result = await ctx.serviceWriter.apply(app, k, rec.id, k.refUrl, k.origin, reference);
        if (result.ok) changes.push({ file: k.file, from: k.baseUrl, to: k.refUrl });
        return { ...entry, ...result, verified: result.ok, status: result.ok ? 'cloaked' : 'failed' };
      } catch { return { ...entry, status: 'skipped', error: 'service-changed' }; }
    }
    if (k.overridePlan && k.overrideFile && urlTarget) {
      if (!confirmConfigVersions(k, entry)) return entry;
      const result = writeConsumerOverride(k.overrideFile, k.overridePlan, urlTarget, false, null, null, k.overrideStamp);
      if (result.ok) {
        changes.push({ file: k.overrideFile, from: k.baseUrl || null, to: urlTarget });
        entry.backupPath = result.backupPath || null;
      }
      return { ...entry, verified: result.verified, status: result.ok ? 'cloaked' : 'failed', error: result.error };
    }
    if (!urlTarget) {
      entry.status = 'skipped';
      entry.error = 'no-base-url-in-config';
      entry.steps.push({ step: 'write', ok: false, detail: entry.error });
      return entry;
    }
    const urlPair = { from: routing.baseReplacement?.from || k.baseUrl, to: urlTarget };
    const boundFile = k.boundFile || null;
    if (!confirmConfigVersions(k, entry)) return entry;
    if (!boundFile || boundFile === k.file) {
      const rw = k.format === 'enc-chromium' ? writeEncrypted(app, k, { from: rec.reference, to: rec.reference }, urlTarget)
        : rewriteValueToFile(k.file, [urlPair], undefined, { scopeRoot: writeScopeOf(k), requireUnique: true });
      entry.verified = rw.verified;
      entry.backupPath = rw.backupPath;
      entry.error = rw.error;
      entry.status = rw.ok ? 'cloaked' : 'failed';
      entry.steps.push({ step: 'write', ok: rw.ok, detail: rw.ok ? 'verified by re-read' : rw.error });
      if (rw.ok) {
        updateConfigVersion(k, k.file);
        changes.push({ file: k.file, from: urlPair.from, to: urlPair.to });
        logger.event('apps-cloak-rewritten', { app: app.id, file: path.basename(k.file), replacements: rw.replacements });
      } else {
        logger.security('apps-cloak-rewrite-failed', { app: app.id, error: rw.error });
      }
    } else {
      // cross-file: env url first, then the url file (yaml block-scoped, bridged json a token rewrite).
      const envPairs = [];
      if (k.envFileUrl && urlTarget) envPairs.push({ from: k.envFileUrl, to: urlTarget });
      let keyRw = { ok: true, verified: true, backupPath: null, replacements: 0, error: null };
      if (envPairs.length) keyRw = rewriteValueToFile(k.file, envPairs, undefined, { scopeRoot: writeScopeOf(k), requireUnique: true });
      entry.backupPath = keyRw.backupPath;
      if (!keyRw.ok) {
        entry.verified = false;
        entry.error = keyRw.error;
        entry.status = 'failed';
        entry.steps.push({ step: 'write', ok: false, detail: keyRw.error });
        logger.security('apps-cloak-rewrite-failed', { app: app.id, error: keyRw.error });
      } else {
        const urlRw = !configVersionsMatch(k, boundFile) ? { ok: false, error: 'config-changed' } : k.yamlBlockUrl
          ? rewriteYamlBlocks(boundFile, [{ envVar: k.context, fromUrl: k.yamlBlockUrl || k.baseUrl, toUrl: urlTarget }], { scopeRoot: writeScopeOf(k) })
          : rewriteValueToFile(boundFile, [urlPair], undefined, { scopeRoot: writeScopeOf(k), requireUnique: true });
        entry.verified = keyRw.verified && urlRw.verified;
        if (urlRw.ok) {
          if (envPairs.length) updateConfigVersion(k, k.file);
          updateConfigVersion(k, boundFile);
          entry.status = 'cloaked';
          entry.backupPath = keyRw.backupPath ? `${keyRw.backupPath}; ${urlRw.backupPath}` : urlRw.backupPath;
          entry.error = null;
          entry.steps.push({ step: 'write', ok: true, detail: 'verified by re-read (url re-point)' });
          if (k.envFileUrl && urlTarget) changes.push({ file: k.file, from: k.envFileUrl, to: urlTarget });
          changes.push({ file: boundFile, from: urlPair.from, to: urlTarget });
          logger.event('apps-cloak-rewritten', { app: app.id, file: path.basename(k.file), replacements: (keyRw.replacements || 0) + (urlRw.replacements || 0) });
        } else {
          const undo = keyRw.backupPath
            ? rollbackFile(keyRw.backupPath, k.file, envPairs.map(p => p.from))
            : true;
          entry.verified = false;
          entry.error = undo
            ? `repoint-failed:${urlRw.error || 'url-rewrite-failed'} (rolled back)`
            : `repoint-failed:${urlRw.error || 'url-rewrite-failed'} ROLLBACK INCOMPLETE - restore ${keyRw.backupPath} manually`;
          entry.status = undo ? 'skipped' : 'failed';
          entry.steps.push({ step: 'write', ok: false, detail: entry.error });
          logger.security('apps-cloak-rollback', { app: app.id, keyRestored: undo, error: urlRw.error });
        }
      }
    }
    return entry;
  }

  async function deleteAppKey(app, k) {
    if (k.serviceDuplicate || !k.slotId || !k.targetId || ctx.requestActive(k.slotId, k.credentialId)) {
      return { ok: false, error: 'request-active' };
    }
    if (k.source === 'service') {
      try { return await ctx.serviceWriter.apply(app, k, k.credentialId, k.refUrl, null, null, 'delete'); }
      catch { return { ok: false, error: 'service-changed' }; }
    }
    if (k.status === 'cloaked') {
      const result = await uncloakOneKey({ app, k, rawValue: '', erase: true, changes: [] });
      return { ok: result.status === 'raw' && result.verified, error: result.error };
    }
    const plan = integrationPlan(app, k, k.credentialId, k.baseUrl);
    const record = k.credentialId && registry.get(k.credentialId);
    const binding = record?.bindings?.find(b => b.id === plan.bindingId);
    if (binding) {
      if (k.kind === 'ref' && binding.reference !== k.reference) return { ok: false, error: 'binding-changed' };
      plan.action = 'remove';
      plan.source = { ...k, reference: binding.reference };
      plan.ownership = record.consumerOverrides?.find(o => o.context === k.context && o.keyFile === k.file);
    } else if (k.disconnected) plan.action = 'remember';
    return runGroup(ctx, plan, () => {
      if (!configVersionsMatch(k) || !k.value) return { ok: false, error: 'config-changed' };
      const pair = { from: k.value, to: '' };
      if (k.format === 'enc-chromium') return writeEncrypted(app, k, pair, k.baseUrl);
      return rewriteValueToFile(k.file, [pair], undefined, { scopeRoot: writeScopeOf(k), requireUnique: k.format !== 'env',
        binding: k.format === 'env' ? { format: k.format, context: k.context } : null });
    });
  }

  function uncloakOneKey(args) {
    const { app, k, changes } = args;
    if (ctx.consumerLocks?.has(app.id)) return { status: 'skipped', verified: false, error: 'consumer_locked' };
    if (k.serviceDuplicate) return { status: 'skipped', verified: false, error: 'service-read-only' };
    const rec = k.reference && registry.getByReference(k.reference);
    if (!matchesBinding(app, k, rec)) return { status: 'skipped', verified: false, error: 'binding-changed' };
    if (k.source === 'service') {
      if (!k.capabilities.restore) return { status: 'skipped', error: 'service-read-only' };
      return ctx.serviceWriter.apply(app, k, k.credentialId, k.refUrl, null, null, args.pause ? 'disconnect' : true)
        .then(result => ({ ...result, status: result.ok ? 'raw' : 'failed', verified: result.ok }))
        .catch(() => ({ status: 'skipped', error: 'service-changed' }));
    }
    const plan = integrationPlan(app, k, k.credentialId, k.baseUrl);
    plan.pause = args.pause;
    if (args.pause) plan.action = 'remember';
    if (rec?.bindingId) {
      plan.action = 'remove';
      plan.bindingId = rec.bindingId;
    }
    const start = changes.length;
    let entry;
    const result = runGroup(ctx, plan, () => {
      entry = restoreKey(args, plan);
      return { ok: entry.status === 'raw' && entry.verified, error: entry.error };
    });
    if (result.ok) return entry;
    changes.length = start;
    return { ...entry, status: result.rolledBack ? 'skipped' : 'failed', verified: false,
      error: result.error, rolledBack: !!result.rolledBack };
  }

  function restoreKey({ app, k, rawValue, changes, erase }, plan) {
    const entry = {
      keyId: k.keyId, app: app.id, file: k.file, mask: k.mask,
      status: 'failed', error: null, reference: k.reference || null, verified: false,
      backupPath: null, refUrl: null, credentialId: null, steps: [],
    };
    const rec = k.reference ? registry.getByReference(k.reference) : null;
    if (!rec) {
      entry.error = 'missing reference: the vault no longer knows this key — the real key cannot be restored from it';
      entry.steps.push({ step: 'reference', ok: false, detail: entry.error });
      return entry;
    }
    if (typeof rawValue !== 'string' || (!rawValue && !erase)) {
      entry.error = 'secret-unreadable: the vault holds no value for this reference';
      entry.steps.push({ step: 'reference', ok: false, detail: entry.error });
      return entry;
    }
    const vendorUrl = rec.upstream && rec.upstream.baseUrl;
    if (!vendorUrl) {
      entry.status = 'skipped';
      entry.error = 'no-vendor-destination-known: the credential has no bound vendor URL to restore';
      entry.steps.push({ step: 'destination', ok: false, detail: entry.error });
      return entry;
    }
    entry.credentialId = rec.id;
    entry.steps.push({ step: 'reference', ok: true, detail: rec.reference });
    const keyPair = { from: rec.reference, to: rawValue };
    const urlIsProxy = !!(k.baseUrl && isProxyUrl(k.baseUrl, ctx.proxyBaseUrl));
    const urlPair = urlIsProxy ? { from: k.baseUrl, to: vendorUrl } : null;
    const owned = rec.consumerOverrides?.find(item => item.context === k.context && (item.keyFile
      ? item.keyFile === k.file
      : item.descriptor.kind === app.id && path.dirname(item.file) === path.dirname(k.file)));
    if (owned && (!urlIsProxy || (k.boundFile || k.file) !== owned.file)) {
      entry.error = 'consumer-override-changed';
      return entry;
    }
    plan.ownership = owned;
    const forget = () => {
      if (owned && !rec.bindingId) {
        try { registry.recordConsumerOverride(rec.id, owned.file, k.context, null, k.file); }
        catch { logger.security('consumer-override-cleanup-failed', {}); }
      }
    };
    const generated = app.id === 'opencode' && rec.openCodeOverrides?.find(item => item.context === k.context
      && item.file === path.join(k.root, '.config', 'opencode', 'opencode.json'));
    if (generated && (!urlIsProxy || k.boundFile !== generated.file)) {
      entry.error = 'opencode-override-changed';
      return entry;
    }
    const boundFile = k.boundFile || null;
    if (!confirmConfigVersions(k, entry)) return entry;
    if (!boundFile || boundFile === k.file) {
      const rw = owned ? writeConsumerOverride(owned.file, owned.descriptor, k.baseUrl, true, keyPair)
        : k.format === 'enc-chromium' ? writeEncrypted(app, k, keyPair, vendorUrl)
        : rewriteValueToFile(k.file, [keyPair, ...(urlPair ? [urlPair] : [])], undefined, { scopeRoot: writeScopeOf(k), requireUnique: k.format === 'json',
          jsonContext: k.format === 'json' ? k.context : undefined,
          binding: k.format === 'env' ? { format: k.format, context: k.context } : null });
      entry.verified = rw.verified;
      entry.backupPath = rw.backupPath;
      entry.error = rw.error;
      entry.status = rw.ok ? 'raw' : 'failed';
      entry.steps.push({ step: 'write', ok: rw.ok, detail: rw.ok ? 'verified by re-read' : rw.error });
      if (rw.ok) {
        updateConfigVersion(k, k.file);
        forget();
        changes.push({ file: k.file, from: rec.reference, to: maskHistoryValue(rawValue) });
        if (urlPair) changes.push({ file: k.file, from: urlPair.from, to: urlPair.to });
        logger.event('apps-uncloak-rewritten', { app: app.id, file: path.basename(k.file), replacements: rw.replacements });
      } else {
        logger.security('apps-uncloak-rewrite-failed', { app: app.id, error: rw.error });
      }
      return entry;
    }
    // cross-file: key file first, then the url file. a failed url restore rolls the key back,
    // so the app never pairs a raw key with a proxy url.
    const envPairs = [];
    if (k.envFileUrl) envPairs.push({ from: k.envFileUrl, to: vendorUrl });
    const keyOpts = { scopeRoot: writeScopeOf(k), requireUnique: !!generated || !!owned || k.format === 'json',
      binding: (generated || owned || (k.format === 'env')) && { format: k.format, context: k.context,
        opencodeAuth: !!generated || owned?.descriptor.kind === 'split-json' } };
    const keyRw = rewriteValueToFile(k.file, [keyPair, ...envPairs], undefined, keyOpts);
    entry.backupPath = keyRw.backupPath;
    if (!keyRw.ok) {
      entry.verified = false;
      entry.error = keyRw.error;
      entry.status = 'failed';
      entry.steps.push({ step: 'write', ok: false, detail: keyRw.error });
      logger.security('apps-uncloak-rewrite-failed', { app: app.id, error: keyRw.error });
      return entry;
    }
    const urlRw = !configVersionsMatch(k, boundFile) ? { ok: false, error: 'config-changed' }
      : owned ? writeConsumerOverride(boundFile, owned.descriptor, k.baseUrl, true)
      : generated
      ? writeOpenCodeOverride(boundFile, k.context.slice(0, -4), k.baseUrl, generated)
      : k.yamlBlockUrl
      ? rewriteYamlBlocks(boundFile, [{ envVar: k.context, fromUrl: k.yamlBlockUrl || k.baseUrl, toUrl: vendorUrl }], { scopeRoot: writeScopeOf(k) })
      : rewriteValueToFile(boundFile, [{ from: k.baseUrl, to: vendorUrl }], undefined, { scopeRoot: writeScopeOf(k), requireUnique: true });
    entry.verified = keyRw.verified && urlRw.verified;
    if (urlRw.ok) {
      updateConfigVersion(k, k.file);
      updateConfigVersion(k, boundFile);
      entry.status = 'raw';
      forget();
      if (generated) {
        try { registry.recordOpenCodeOverride(rec.id, boundFile, k.context, null); }
        catch { logger.security('opencode-override-cleanup-failed', {}); }
      }
      entry.backupPath = keyRw.backupPath ? `${keyRw.backupPath}; ${urlRw.backupPath}` : urlRw.backupPath;
      entry.error = null;
      entry.steps.push({ step: 'write', ok: true, detail: 'verified by re-read' });
      if (k.envFileUrl) changes.push({ file: k.file, from: k.envFileUrl, to: vendorUrl });
      changes.push({ file: k.file, from: rec.reference, to: maskHistoryValue(rawValue) });
      changes.push({ file: boundFile, from: k.yamlBlockUrl || k.baseUrl, to: vendorUrl });
    } else {
      entry.verified = false;
      entry.error = 'uncloak-failed:' + (urlRw.error || 'url-rewrite-failed');
      entry.status = 'failed';
      entry.steps.push({ step: 'write', ok: false, detail: entry.error });
      logger.security('apps-uncloak-rollback', { app: app.id, error: urlRw.error });
    }
    return entry;
  }

  return {
    allowedPrefixesOf, probePathsFor, probeCredential, computeRouting, inheritSlotUpstream,
    referenceForValue, inheritFromBackup, urlConflictSkip, cloakOneKey, repointUrlPairing, deleteAppKey, uncloakOneKey,
  };
}

module.exports = { createAppCloak, configVersionsMatch, currentFileStamp, updateConfigVersion };

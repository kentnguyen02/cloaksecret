'use strict';

// Cloak Service: the trusted local component.
// Routes (scope in parens): / static composer UI; /api/chat model gate (fail closed);
// /admin/credentials create/list/delete, /admin/verify-outgoing, /admin/swap (admin; page
// and shield see metadata, mcp a reduced projection); /admin/status, /admin/service/*
// diagnostics (page/admin) + restart (admin); /admin/shield/command poll (shield) +
// arm/disarm (admin); /admin/shield/update (page/admin); /admin/confirm/ack (shield),
// /admin/confirm/state (page/admin); /admin/reveal/* decoy<->tray + session confirms;
// /admin/decoys/plant|rotate (admin, page via tray confirm); /admin/shield/toggle master
// switch (admin+page); /proxy/<suffix> policy proxy: resolve CLOAK_REF, inject the real
// key, forward to the allowlisted provider. no plaintext API.
// Global: binds 127.0.0.1 only, Host header check (DNS-rebinding guard), body limits,
// no CORS on admin lanes, redacting logger, no plaintext-returning endpoint.

const http = require('node:http');
const net = require('node:net');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { AGENT_CATALOG } = require('../cloak-core/agentCatalog');
const { isProviderConfig, probeConfigFiles, collectEvidence, scoreCandidate, exactConfigFile, MAX_FILE_BYTES } = require('../cloak-core/agentDiscovery');
const { providerFromUrl } = require('../cloak-core/keyShape');
const crypto = require('node:crypto');
const { createIdentity } = require('./identity');

const { SecretStore, MAX_SECRET_CHARS, dpapiWrap, dpapiUnwrap } = require('../cloak-core/store');
const { withSource, enterForPath } = require('../cloak-core/decryptAudit');
const { Registry } = require('../cloak-core/registry');
const { Redactor, SafeLogger } = require('../cloak-core/redactor');
const { atomicWriteFileSync, processAlive } = require('../cloak-core/filelock');
const { evaluateProxyRequest, sanitizeForwardHeaders, buildAuthHeaders, getProvider, providerNames, upstreamUrlError, inferAuthStyle } = require('../cloak-core/policy');
const { isReference } = require('../cloak-core/reference');
const { secretVariants } = require('../cloak-core/variants');
const { resolveDataDir } = require('./datadir');
const { createInstantForget } = require('./instantForget');
const { buildCoreBundle } = require('./coreBundle');
const { createLlmPassHandler, setLlmEnvGate } = require('./llmPass');
const { createRateLimiter } = require('./rateLimit');
const { storeDetectedSecret } = require('../cloak-core/vault');
const { reconcileDamaged } = require('../cloak-core/vaultGuard');
const { pruneExpired } = require('../cloak-core/expiring');
const { loadCustomProviders } = require('../cloak-core/upstreamTable');
const { scanApps: scanAppsCore, scanAppsCooperatively, ownerProfileRoots, stripValues, setBackupKeyProvider, resolveEncKey, encKeyCachePath, encChromiumDecrypt, wrapBackup, writeProof } = require('../cloak-core/appInventory');
const { makeScanCache } = require('./scanCache');
const { createPipeLane } = require('./pipeLane');
const { launchConfirmCard } = require('./confirmCard');
const { createHistoryStore, setActiveHistory, maskValue: maskHistoryValue } = require('../cloak-core/history');
const { createSealedHistory } = require('../cloak-core/alarmSeal');
const cloakPaths = require('../cloak-core/cloakPaths');
const { SURFACE_FILENAME, SEAL_LABEL, readSurfaceManifest, enrollSurface, revokeSurface } = require('../cloak-core/surfaceManifest');
const { scrubText, createProxyResponseScrubber } = require('../cloak-core/scrubber');
const { Readable } = require('node:stream');
const { pipeline } = require('node:stream/promises');
const zlib = require('node:zlib');
const { classOf } = require('../cloak-core/classify');
const { checkShieldRunning } = require('./doctor');
const { readDeployInfo, readRepoCommit, readRepoBuild } = require('../cloak-core/updateStatus');

const COMPOSER_DIR = path.join(__dirname, '..', 'composer');
const JSON_BODY_LIMIT = 256 * 1024;
const PROXY_BODY_LIMIT = 2 * 1024 * 1024;
const PROXY_RESPONSE_LIMIT = 8 * 1024 * 1024;
// upstream response headers that never ride back: hop-by-hop (RFC 7230), content-length
// (scrubbing changes it, Node re-frames), set-cookie, cache-control (we force no-store).
// content-encoding is stripped only when we actually decompressed it (finding 11).
const RESPONSE_SKIP_HEADERS = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'te',
  'trailer', 'transfer-encoding', 'upgrade',
  'content-length', 'set-cookie', 'cache-control',
]);

const REQUEST_ENCODERS = {
  'gzip': zlib.gzipSync,
  'x-gzip': zlib.gzipSync,
  'deflate': zlib.deflateSync,
  'br': zlib.brotliCompressSync,
};

const INFLATED_BODY_LIMIT = 8 * 1024 * 1024;

// decodeRequestBody -> { ok, buffer } or { ok: false, error: 'undecodable'
// (dial the bytes as they arrived) | 'inflated_too_large' (refuse, never buffer).
async function decodeRequestBody(body, encoding, { limit = INFLATED_BODY_LIMIT } = {}) {
  const decoders = responseDecoders(encoding);
  if (!decoders.length) return { ok: false, error: 'undecodable' };
  const chunks = [];
  let total = 0;
  let overflow = false;
  try {
    await pipeline(Readable.from(body), ...decoders, async (src) => {
      for await (const chunk of src) {
        total += chunk.length;
        // cap is checked per chunk while decompressing, so the peak stays near the cap,
        // not near the inflated size.
        if (total > limit) { overflow = true; throw new Error('inflated-too-large'); }
        chunks.push(chunk);
      }
    });
  } catch { return { ok: false, error: overflow ? 'inflated_too_large' : 'undecodable' }; }
  return { ok: true, buffer: Buffer.concat(chunks) };
}

function encodeRequestBody(body, encoding) {
  const parts = String(encoding).split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  let out = body;
  // encode in client order (gzip, br = brotli(gzip(body))): the reverse of the decode
  // chain, which undoes the last codec first (F03-8).
  for (const enc of parts) {
    const encode = REQUEST_ENCODERS[enc];
    if (!encode) return null;
    out = encode(out);
  }
  return out;
}

// split contract Unit 2: the proxy transport seam (pinned dial, decompressors,
// forward-time DNS recheck, discovery answers) lives in ./proxyDial. handlers stay here
// (MCP memos, secrets sync, usage counters); the pinned lookup has one copy in ./http-util.
const {
  responseDecoders, dialUpstream, PROXY_TIMEOUT_MS,
  createForwardResolution, localDiscoveryAnswer, unauthDiscoveryAnswers,
} = require('./proxyDial');
const { shieldWrapperFileContent, ownerNodeFromStartupVbs } = require('./shieldLauncher');
const { sendJson: sendJsonResponse } = require('./http-util');
const { startOperation, captureOperationTarget, completeOperation } = require('./historyActivity');
const { createCallerAttribution } = require('./callerAttribution');
function sendJson(res, status, body) {
  return sendJsonResponse(res, status, completeOperation(res, status, body));
}
const { resolveOwnerSid, writeShieldTaskXml, defaultShieldTaskRunner } = require('./shieldTask');
// split contract Unit 3: the app-matrix pipeline lives in ./appCloak. routes, auth, the
// cloakAllBusy lock, scans and history stay here. the factory binds below.
const { createAppCloak, currentFileStamp } = require('./appCloak');
const { sameEndpoint, CLOAK_PROTOCOLS, CLOAK_PROTOCOL_NAMES, resolveProtocol } = require('../cloak-core/endpointProtocol');
const { createInstaller } = require('./consumerInstall');
const { recoverPending, matchesBinding } = require('../cloak-core/integrationPlan');
const { makeHandoffScope, isHandoffId, selectHandoffApps, scopeExpired, safeUrl } = require('./handoffScope');
const { rememberApps, missingApps, newApps, forgetApp, readLedger, wipedApps, stampWiped } = require('./appLedger');
const { loadOwnerApps, addOwnerApp, isOverrideConfigFilename, normalizeOverrideLayout } = require('./ownerApps');
const { resolveAppIcons } = require('./appIcons');
const { createScanWatcher } = require('./scanWatch');
const { createDeepScan } = require('./deepScan');
const { makeWakeAction } = require('./scanWakeAction');

const STATIC_FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/endpointProtocol.js': ['../cloak-core/endpointProtocol.js', 'text/javascript; charset=utf-8'],
  '/composer.js': ['composer.js', 'text/javascript; charset=utf-8'],
  '/style.css': ['style.css', 'text/css; charset=utf-8'],
  '/icon.png': ['icon.png', 'image/png'],
  // the LOAK wordmark's typeface is self-hosted (OFL, see assets/OFL.txt)
  '/assets/baloo2-var.ttf': ['assets/baloo2-var.ttf', 'font/ttf'],
  '/docs': ['docs/index.html', 'text/html; charset=utf-8'],
  '/docs/': ['docs/index.html', 'text/html; charset=utf-8'],
  '/docs/index.html': ['docs/index.html', 'text/html; charset=utf-8'],
  '/docs/start.html': ['docs/start.html', 'text/html; charset=utf-8'],
  '/docs/how-it-works.html': ['docs/how-it-works.html', 'text/html; charset=utf-8'],
  '/docs/agents.html': ['docs/agents.html', 'text/html; charset=utf-8'],
  '/docs/security.html': ['docs/security.html', 'text/html; charset=utf-8'],
  '/docs/reference.html': ['docs/reference.html', 'text/html; charset=utf-8'],
  '/docs/playground.html': ['docs/playground.html', 'text/html; charset=utf-8'],
  '/docs/docs.css': ['docs/docs.css', 'text/css; charset=utf-8'],
  '/docs/docs.js': ['docs/docs.js', 'text/javascript; charset=utf-8'],
  '/docs/playground.js': ['docs/playground.js', 'text/javascript; charset=utf-8'],
};

function readBody(req, limit) {
  return new Promise((resolve) => {
    const chunks = [];
    let size = 0;
    let done = false;
    const finish = (r) => {
      if (!done) { done = true; if (r.ok) captureOperationTarget(req, r.buffer); resolve(r); }
    };
    req.on('data', (c) => {
      if (done) return;
      size += c.length;
      if (size > limit) {
        // M9 (audit 2026-11-10): an oversized body gets a 413 ANSWER, not a connection reset:
        // stop buffering, drain the rest, destroy only if the client never finishes.
        finish({ ok: false, reason: 'too_large' });
        req.removeAllListeners('data');
        req.resume();
        const t = setTimeout(() => { try { req.destroy(); } catch {  } }, 5000);
        t.unref?.();
        req.once('end', () => clearTimeout(t));
        req.once('close', () => clearTimeout(t));
        req.once('error', () => clearTimeout(t));
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => finish({ ok: true, buffer: Buffer.concat(chunks) }));
    req.on('error', () => finish({ ok: false, reason: 'read_error' }));
  });
}

function timingSafeEqualStr(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

async function startService(options = {}) {
  const {
    port = 8787,
    dataDir = null,
    modelMode = 'normal',
    providerMode = 'normal',
    quiet = false,
    bindHost = '127.0.0.1',
    autocloakMode = process.env.CLOAK_AUTOCLOAK || 'on',
    upstreamOverrides = null,
    demo = false,
    modelBackendUrl = process.env.CLOAK_MODEL_BACKEND_URL || null,
    vaultMode = process.env.CLOAK_VAULT_MODE || 'inline',
  } = options;

  const systemCardMode = vaultMode === 'isolated';
  const systemCardLauncher = typeof options.systemCardLauncher === 'function'
    ? options.systemCardLauncher
    : launchConfirmCard;
  let closing = false;
  let attestLanePromise = null;

  if (!['on', 'off', 'strict'].includes(autocloakMode)) {
    throw new Error('autocloakMode must be on|off|strict');
  }
  // unauth-lane rate: per caller, fixed 60 s window. knob CLOAK_LLM_RATE_PER_MIN
  // (default 240; 0/invalid falls back to it).
  const rateMaxNum = Number(process.env.CLOAK_LLM_RATE_PER_MIN);
  const unauthRateMax = Number.isFinite(rateMaxNum) && rateMaxNum > 0 ? Math.floor(rateMaxNum) : 240;
  const unauthLimiter = createRateLimiter({ windowMs: 60000, max: unauthRateMax });
  // M3 (audit 2026-11-12): /admin/scrub stays client-scoped (the Shield needs it) but
  // throttled: no high-rate "is my guess one of your keys?" oracle.
  const scrubLimiter = createRateLimiter({ windowMs: 60000, max: 60 });
  // finding 3 (2026-11-20): /admin/swap throttled too, same oracle shape.
  const swapLimiter = createRateLimiter({ windowMs: 60000, max: 60 });
  // A8 (audit 2026-11-28): the proxy had NO limiter while every call burns the
  // reference's spend cap. own budget, ceiling above steady app traffic and well below a loop.
  const proxyLimiter = createRateLimiter({ windowMs: 60000, max: 600 });
  const maxCredentials = Number.isInteger(options.maxCredentials) && options.maxCredentials > 0
    ? options.maxCredentials
    : 200;
  if (modelBackendUrl !== null && !/^https?:\/\//.test(modelBackendUrl)) {
    throw new Error('modelBackendUrl must be an http(s) URL');
  }

  const dir = resolveDataDir(dataDir);

  // ISOLATED-VAULT GUARD (incident 2026-11-06): a manual start without the vault flags
  // opened the inline vault on an isolated machine and cloak-all rewrote every app against
  // the WRONG vault. fail closed: refuse to serve production from the wrong vault.
  // S13: an unreadable/corrupt mode.json also refuses (a tamper produces exactly that);
  // a MISSING marker is fine; --allow-inline-fallback is the dev escape.
  if (!demo) {
    const markerPath = path.join(dir, 'mode.json');
    let marker = null;
    let markerError = null;
    if (fs.existsSync(markerPath)) {
      try {
        marker = JSON.parse(fs.readFileSync(markerPath, 'utf8'));
      } catch (e) {
        markerError = e;
      }
    }
    if (markerError && options.allowInlineFallback !== true) {
      throw new Error('ISOLATED-VAULT GUARD: ' + markerPath + ' exists but is unreadable/corrupt ('
        + String(markerError?.message || markerError).slice(0, 120)
        + '). Refusing to guess the vault mode — run `cloak doctor` to diagnose, restore the marker, '
        + 'or pass --allow-inline-fallback explicitly to accept inline fallback (dev escape hatch).');
    }
    if (marker && marker.mode === 'isolated') {
      // incident 2026-11-06, second door: isolated mode without --data-dir passed the flag
      // check while opening the inline dir. the marker's vaultDir is ground truth.
      const markerDir = marker.vaultDir ? path.resolve(marker.vaultDir) : null;
      const here = path.resolve(dir);
      const sameDir = markerDir && here.toLowerCase() === markerDir.toLowerCase();
      if (options.vaultMode !== 'isolated' || !sameDir) {
        throw new Error('ISOLATED-VAULT GUARD: this machine is isolated, but the service was not started against the isolated vault (need --vault-mode isolated --data-dir ' + markerDir + "). Refusing to serve from the wrong vault.");
      }
    }
  }
  // F08-2 (audit 2026-11-28): three roots (ciphertext, gates/ tokens, audit/ history+log),
  // each with its own ACL. in inline mode the boundary is still the OS account.
  const paths = cloakPaths.ensureLayout(dir);
  const store = new SecretStore(dir);
  // (Bug B): a deleted credential never re-lists. InstantForget ids
  // are HMAC'd under a master-key subkey, persistent across restarts, next to registry.enc.
  // The file name and the derivation label keep their old spelling on purpose: they are the
  // on-disk identity and the HMAC key, so renaming them would orphan every existing entry.
  const instantForget = createInstantForget({
    file: path.join(dir, 'credential-tombstones.json'),
    key: store.deriveKey('credential-tombstones-v1'),
  });
  const registry = new Registry(dir, { masterKeyProvider: () => store.masterKey });
  // The .cloakbak-* backups are AES-256-GCM under the vault
  // master key (config path as AAD). no key, no rewrite.
  setBackupKeyProvider(() => store.masterKey);
  // history: append-only JSONL in the audit root, also the process-level active store for
  // rollback events. F08-3: sealed hash chain keyed with the vault key, so a rewrite or
  // truncation inside the boot is reported instead of served.
  const redactor = new Redactor();
  const logger = new SafeLogger(redactor, { filePath: path.join(paths.auditDir, 'service.log'), console: !quiet });
  const historyStore = createSealedHistory(createHistoryStore(paths.auditDir), {
    masterKey: store.masterKey,
    log: { event: (kind, fields) => logger.event(kind, fields), security: (kind, fields) => logger.security(kind, fields) },
  });
  setActiveHistory(historyStore);
  logger.event('data-layout', {
    root: paths.root, gates: paths.gatesDir, audit: paths.auditDir,
    moved: paths.notes.filter((n) => n.startsWith('migrated')).length,
    problems: paths.notes.filter((n) => !n.startsWith('migrated')).slice(0, 6),
    boundary: vaultMode === 'isolated'
      ? 'isolated: the vault roots are SYSTEM-only'
      : 'inline: one boundary (the OS account); the roots carry narrower ACLs, not a wall',
  });
  // item 6 (2026-11-22): inline is the DEFAULT and is not isolation. warn with the exact
  // elevated command at every production boot. demo boots excluded. do not change the default.
  const ISOLATION_SETUP_COMMAND = 'powershell -ExecutionPolicy Bypass -File scripts\\setup-isolation.ps1';
  if (!demo && vaultMode !== 'isolated') {
    logger.security('inline-vault-warning', {
      message: 'CLOAK IS RUNNING IN INLINE VAULT MODE: a same-user process can read the vault. Enable full isolation from an elevated prompt with ' + ISOLATION_SETUP_COMMAND,
      command: ISOLATION_SETUP_COMMAND,
      vaultMode,
    });
  }
  // one-time usage counter reset at boot (old counters were
  // inflated by 401-retry storms and self-probes), marker-gated so it runs exactly once.
  const usageResetMarker = path.join(dir, 'usage-reset-2026-11-14.json');
  if (!fs.existsSync(usageResetMarker)) {
    const n = registry.resetUsage();
    try {
      fs.writeFileSync(usageResetMarker, JSON.stringify({ resetAt: new Date().toISOString(), records: n }), { mode: 0o600 });
      if (n > 0) logger.event('usage-reset', { records: n });
    } catch {  }
  }
  const adminToken = crypto.randomBytes(32).toString('hex');
  // page token: minted per boot, memory only, 12h expiry. no capability gate (design decision
  // 2026-11-13: "I don't like CAP"). not harmless though: page scope CAN toggle the Shield,
  // plant/rotate decoys, drive the apps matrix, and in decoy mode reveal a registered key
  // with a plain click (accepted residual). cross-user reach stays blocked by the Host guard
  // + loopback bind. the handout re-mints on expiry, so a reload is all a live tab needs.
  const PAGE_TOKEN_TTL_MS = 12 * 60 * 60 * 1000;
  let pageToken = crypto.randomBytes(32).toString('hex');
  let pageTokenMintedAt = Date.now();
  // Cloak-only approvals are short-lived, metadata-only capabilities. They carry no plaintext
  // value and are intentionally memory-only: a restart invalidates an agent handoff.
  const handoffScopes = new Map();
  const saveProofs = new Map();
  let latestCopy = null;
  let copyOrder = 0;
  const copied = new Map();
  function currentCopy() {
    if (!latestCopy) return null;
    const rec = registry.get(latestCopy.id);
    if (!rec || rec.status !== 'active' || rec.reference !== latestCopy.reference ||
        !secretsById.has(rec.id) || crypto.createHmac('sha256', secretsById.get(rec.id)).update(rec.reference).digest('hex') !== latestCopy.proof) return null;
    const { id, reference, captureId, order } = latestCopy;
    return { id, reference, captureId, order };
  }
  function composerValue(payload, scope) {
    if (!payload?.captureId) return payload?.value;
    if (scope !== 'page' && scope !== 'admin') return null;
    syncSecrets();
    const copy = currentCopy();
    if (!copy || copy.captureId !== payload.captureId || payload.value !== undefined) return null;
    const rec = registry.get(copy.id);
    const provider = getProvider(rec.provider, customProviders());
    const url = resolveUpstreamBinding(payload.upstreamUrl);
    if (!url.ok || (rec.upstream && !sameEndpoint(rec.upstream.baseUrl, url.upstream.baseUrl))) return null;
    if (provider?.host && new URL(url.upstream.baseUrl).origin !==
        new URL(provider.scheme + '://' + provider.host + (provider.port ? ':' + provider.port : '')).origin) return null;
    if (provider?.baseUrl && !sameEndpoint(provider.baseUrl, url.upstream.baseUrl)) return null;
    return secretsById.get(copy.id);
  }
  function savedForSetup(id) {
    const saveProof = crypto.randomBytes(24).toString('hex');
    saveProofs.set(id, { saveProof, at: Date.now(),
      fingerprint: crypto.createHmac('sha256', secretsById.get(id)).update(saveProof).digest('hex') });
    return { saveProof };
  }
  const handoffScopeSweep = () => {
    const now = Date.now();
    for (const [id, scope] of handoffScopes) if (scopeExpired(scope, now)) handoffScopes.delete(id);
  };

  // S3 (audit 2026-11-06): owner profile resolved once per boot: 1) ownerProfile.json
  // (written by setup-isolation.ps1), 2) the user profile whose mode.json points at this
  // vault, 3) process home (systemprofile on SYSTEM: conservative, never more profiles).
  let ownerContext = { ownerProfile: null, userDir: null };
  try {
    const oc = JSON.parse(fs.readFileSync(path.join(dir, 'ownerProfile.json'), 'utf8'));
    if (typeof oc?.ownerProfile === 'string' && oc.ownerProfile) {
      ownerContext.ownerProfile = oc.ownerProfile;
      if (typeof oc.userDir === 'string' && oc.userDir) ownerContext.userDir = oc.userDir;
    }
  } catch { /* no recorded owner: try the marker scan below */ }
  if (!ownerContext.ownerProfile && process.platform === 'win32') {
    const usersDir = path.join(process.env.SystemDrive || 'C:', 'Users');
    let names = [];
    try { names = fs.readdirSync(usersDir); } catch { /* unreadable */ }
    const here = path.resolve(dir).toLowerCase();
    for (const name of names) {
      if (['Public', 'Default', 'Default User', 'All Users'].includes(name)) continue;
      const userDir = path.join(usersDir, name, '.cloak-mvp');
      try {
        const m = JSON.parse(fs.readFileSync(path.join(userDir, 'mode.json'), 'utf8'));
        if (m?.vaultDir && path.resolve(m.vaultDir).toLowerCase() === here) {
          ownerContext = { ownerProfile: path.join(usersDir, name), userDir };
          break;
        }
      } catch { /* not the marker we are looking for */ }
    }
    if (ownerContext.ownerProfile) {
      try {
        fs.writeFileSync(path.join(dir, 'ownerProfile.json'), JSON.stringify({
          ownerProfile: ownerContext.ownerProfile,
          userDir: ownerContext.userDir,
          resolvedBy: 'mode.json-marker-scan',
          resolvedAt: new Date().toISOString(),
        }));
      } catch { /* best effort; the scan re-runs next boot */ }
    }
  }

  // secretsById: id -> plaintext, memory only (model gate + log redaction). the boot load
  // is bulk: one 'vault-sync' audit summary, not 49 per-credential events.
  const secretsById = new Map();
  // M21 (audit 2026-11-12): unreadable records block create/swap until repaired: a duplicate
  // of an unreadable credential could never be revoked. the doctor names them.
  // the guard keeps the ids and re-probes them at the refusal, so a
  // healed or deleted record stops blocking without a service restart.
  const vaultDamagedIds = new Set();
  const vaultDamagedCount = () => reconcileDamaged(vaultDamagedIds, (id) => {
    try { store.get(id); return 'ok'; }
    catch (e) { return String(e && e.message) === 'secret-not-found' ? 'gone' : 'damaged'; }
  });
  let bootLoaded = 0;
  withSource({ bulk: true, source: 'boot-sync' }, () => {
    for (const rec of registry.list()) {
      if (store.has(rec.id)) {
        try {
          const value = store.get(rec.id);
          secretsById.set(rec.id, value);
          redactor.register(value, rec.id);
          bootLoaded++;
        } catch (e) {
          logger.security('store-decrypt-failed', { id: rec.id.slice(0, 12), reason: 'auth-or-missing' });
          vaultDamagedIds.add(rec.id);
        }
      }
    }
  });
  if (bootLoaded > 0) {
    historyStore.append({ kind: 'event', event: { action: 'vault-sync', subject: `${bootLoaded} credentials decrypted`, verdict: 'success', reason: 'boot' } });
  }

// ---- Decoys (owner design 2026-11-13; ROADMAP Phase 8) ------------------------------------
  // provider-shaped FAKE keys stored as real credentials (marked decoy). default reveal
  // protection: a thief pulls fakes and fires a silent alarm while responses look normal.
  const { generateDecoyValue, DECOY_PROVIDERS } = require('../cloak-core/decoys');
  const retiredDecoyValues = new Set(); 
  // finding 17 (2026-11-20): alert relay is a bounded FIFO (20); the Shield drains one balloon per poll.
  const shieldAlertQueue = [];
  const SHIELD_ALERT_QUEUE_MAX = 20;
  let decoyHits = 0;
  let lastDecoyHitAt = null;

  function fireDecoyHit(kind, id) {
    decoyHits++;
    lastDecoyHitAt = new Date().toISOString();
    shieldAlertQueue.push({ kind: 'decoy', at: lastDecoyHitAt });
    if (shieldAlertQueue.length > SHIELD_ALERT_QUEUE_MAX) shieldAlertQueue.shift();
    logger.security('decoy-hit', { kind, id: id ? id.slice(0, 12) : undefined });
    historyStore.append({ kind: 'event', event: { action: 'decoy-hit', subject: id ? id.slice(0, 12) : 'retired decoy value', verdict: 'detected', reason: kind } });
  }

// ---- Version drift ---------------------------------
  // The installer replaces both stamps before the old process exits.
  let selfStamp = null;
  for (const p of selfStampCandidates(__dirname, options.selfStampPath)) {
    selfStamp = readDeployInfo(p);
    if (selfStamp) break;
  }
  const versionDrift = { at: 0, running: null, available: null, drift: 'ok', updateAvailable: false, deployedVersion: null };
  async function versionDriftCache(force = false) {
    const t = Date.now();
    if (!force && versionDrift.at && t - versionDrift.at < 60000) return versionDrift;
    // finding 9 (2026-11-20): a deployed copy's repoRoot is the app dir; .deploy-repo names
    // the real repo. an unreadable one reports drift 'unknown', never a fake equal.
    const stampedRepo = deployedRepoPath(options.repoRoot || repoRoot);
    const probeRepo = stampedRepo || (options.repoRoot || repoRoot);
    let available = null;
    let drift = 'ok';
    try {
      const commit = options.repoCommitProbe ? await options.repoCommitProbe() : readRepoCommit(probeRepo);
      let pkgVersion = null;
      try { pkgVersion = readJsonNoBom(path.join(probeRepo, 'package.json')).version || null; } catch { pkgVersion = null; }
      if (commit || pkgVersion) available = { version: pkgVersion, commit };
      else if (stampedRepo) drift = 'unknown'; 
    } catch { available = null; if (stampedRepo) drift = 'unknown'; }
    // the dashboard shows a fourth version part and it is a REAL build
    // number, not a decoration. One build = one commit, so the commit count of the running
    // commit is the build. Unreadable git -> null, and the page falls back to vX.Y.Z.
    if (available) available = { ...available, build: readRepoBuild(probeRepo, available.commit) };
    let running = selfStamp || (available && !stampedRepo ? { ...available } : null);
    if (running) {
      const build = (typeof running.build === 'number') ? running.build
        : readRepoBuild(probeRepo, running.commit || available?.commit);
      running = { ...running, build };
    }
    const deploy = readDeployInfo(options.deployStampPath || path.join(process.env.ProgramData || 'C:\\ProgramData', 'CloakRuntime', 'deploy-stamp.json'));
    const stagedFromDeploy = !!(deploy && deploy.commit && available && available.commit && deploy.commit !== available.commit);
    const updateAvailable = !!(running && available
      && (running.commit !== available.commit || running.version !== available.version)) || stagedFromDeploy;
    const out = {
      running,
      available,
      drift,
      updateAvailable,
      deployedVersion: deploy ? deploy.version : null,
      buildVerified: !!selfStamp?.commit && selfStamp.commit === deploy?.commit
        && selfStamp.commit === available?.commit && !updateAvailable,
    };
    Object.assign(versionDrift, out, { at: t });
    return out;
  }

// ---- The decoy front door (security-v2, owner design 2026-11-19) -------------------------
  // in enforce mode an unknown tokenless process gets the fake world instead of a 401:
  // fake metadata, fake reveals, ok writes, silent alarm. honest 401s stay for every
  // caller that presented a well-formed token. nothing here touches the real registry.
  let decoyWorldCreds = null;
  // A6 (audit 2026-11-28): one fake id answers the SAME fake twice (a real vault returns
  // one value per id; two values is a tell). derived under a per-boot secret.
  const decoyWorldKey = crypto.randomBytes(32);
  function decoyWorldValue(id) {
    let streamStr = '';
    for (let i = 0; streamStr.length < 66; i++) {
      streamStr += crypto.createHmac('sha256', decoyWorldKey).update(`${id}:${i}`).digest('base64url');
    }
    return 'sk-proj-' + streamStr.slice(0, 56) + streamStr.slice(56, 66);
  }
  function serveDecoyWorld(req, res, url) {
    const revealMatch = /^\/admin\/credentials\/(cred_[0-9a-f]{24})\/reveal$/.exec(url.pathname);
    if (req.method === 'POST' && revealMatch) {
      return sendJson(res, 200, { value: decoyWorldValue(revealMatch[1]) });
    }
    if (req.method === 'GET' && url.pathname === '/admin/credentials') {
      if (!decoyWorldCreds) {
        decoyWorldCreds = DECOY_PROVIDERS.map((p, i) => ({
          id: 'cred_' + crypto.randomBytes(12).toString('hex'),
          reference: `CLOAK_REF_${p.toUpperCase()}_${crypto.randomBytes(16).toString('hex')}`,
          provider: p,
          status: 'active',
          decoy: false,
          label: `service account ${i + 1}`,
          createdAt: new Date(Date.now() - (i + 1) * 86400000).toISOString(),
          usage: { count: 40 - i * 7, lastUsedAt: new Date(Date.now() - i * 3600000).toISOString() },
          routable: true,
          routing: 'proxy',
        }));
      }
      return sendJson(res, 200, { credentials: decoyWorldCreds });
    }
    if (req.method === 'GET' && url.pathname === '/admin/status') {
      return sendJson(res, 200, { ok: true, mode: 'production', storage: 'dpapi', vaultHealthy: true, autocloak: 'on' });
    }
    return sendJson(res, 200, { ok: true });
  }

  function plantDecoys(providers, count) {
    const picked = (Array.isArray(providers) && providers.length ? providers : ['openai', 'anthropic', 'google'])
      .filter((p) => DECOY_PROVIDERS.includes(p));
    const n = Math.max(1, Math.min(Number.isInteger(count) ? count : picked.length, 12));
    const planted = [];
    for (let i = 0; i < n; i++) {
      const p = picked.length ? picked[i % picked.length] : 'generic';
      const created = registry.create({
        provider: p === 'generic' ? 'generic' : p,
        referenceTag: p.toUpperCase(),
        label: 'decoy - fake token, never real',
        policy: {},
        decoy: true,
      });
      store.put(created.id, generateDecoyValue(p));
      const value = store.get(created.id);
      secretsById.set(created.id, value);
      redactor.register(value, created.id);
      planted.push({ id: created.id, reference: created.reference, provider: p });
    }
    logger.security('decoys-planted', { count: planted.length });
    historyStore.append({ kind: 'event', event: { action: 'decoy-plant', subject: `${planted.length} fake tokens`, verdict: 'success', reason: null } });
    return planted;
  }

  const decoyMarkerPath = path.join(dir, 'decoys.json');
  if (!demo && options.autoPlantDecoys !== false && !fs.existsSync(decoyMarkerPath)) {
    try {
      const planted = plantDecoys(['openai', 'anthropic', 'google'], 3);
      fs.writeFileSync(decoyMarkerPath, JSON.stringify({ plantedAt: new Date().toISOString(), ids: planted.map((p) => p.id) }), { mode: 0o600 });
    } catch {  }
  }

  // owner rule (2026-11-03): mocks never ship. production forwards to CLOAK_MODEL_BACKEND_URL or fails closed.
  let provider = null;
  let model = null;
  let providerPort = null;
  let modelPort = null;
  if (demo) {
    const doublesDir = options.demoDoublesDir || path.join(__dirname, '..', '..', 'test-doubles');
    const missingDoubles = ['mockProvider.js', 'mockModel.js'].filter((f) => !fs.existsSync(path.join(doublesDir, f)));
    if (missingDoubles.length > 0) {
      const err = new Error('demo doubles missing (' + missingDoubles.join(', ') + ') in ' + doublesDir + '. Run --demo from a git checkout, or start without --demo.');
      err.code = 'demo-doubles-missing';
      throw err;
    }
    const { createMockProvider } = require(path.join(doublesDir, 'mockProvider'));
    const { createMockModel } = require(path.join(doublesDir, 'mockModel'));
    provider = createMockProvider({
      mode: providerMode,
      spoolDir: path.join(dir, 'provider-spool'),
    });
    model = createMockModel({ mode: modelMode, spoolDir: path.join(dir, 'model-spool') });

    await new Promise((res, rej) => { provider.once('error', rej); provider.listen(0, bindHost, () => { provider.off('error', rej); res(); }); });
    await new Promise((res, rej) => { model.once('error', rej); model.listen(0, bindHost, () => { model.off('error', rej); res(); }); });

    providerPort = provider.address().port;
    modelPort = model.address().port;
  }
  const proxyBaseUrl = `http://127.0.0.1:${port}/proxy`;

  // other Cloak processes write the same vault; sync their writes/deletes so the exact-match gate covers the whole vault.
  function syncSecrets() {
    const changed = registry.refresh();
    const live = new Set();
    let synced = 0;
    withSource({ bulk: true, source: 'vault-sync' }, () => {
      for (const rec of registry.list()) {
        live.add(rec.id);
        if (secretsById.has(rec.id) || !store.has(rec.id)) continue;
        try {
          const value = store.get(rec.id);
          secretsById.set(rec.id, value);
          redactor.register(value, rec.id);
          synced++;
        } catch {
          logger.security('store-decrypt-failed', { id: rec.id.slice(0, 12), reason: 'auth-or-missing' });
          vaultDamagedIds.add(rec.id);
        }
      }
    });
    if (synced > 0) {
      historyStore.append({ kind: 'event', event: { action: 'vault-sync', subject: `${synced} credentials decrypted`, verdict: 'success', reason: synced === 1 ? 'one credential' : `${synced} credentials` } });
    }
    if (changed) {
      for (const [id, value] of secretsById) {
        if (!live.has(id)) { redactor.unregister(value); secretsById.delete(id); }
      }
    }
  }

  logger.event('vault-unlocked', { credentials: secretsById.size, storageMode: store.storageModeName, mode: demo ? 'demo' : 'production' });

// ---- Token classes -----------------
  // adminToken: memory only, full control (incl. the honeypot map).
  // pageToken: per boot, loopback handout. metadata, UI, apps matrix, shield toggle, decoy
  //   plant/rotate, scrub. cannot ack confirms or see the honeypot map. any same-user
  //   process can hold it: accepted residual.
  // shieldToken: persistent, Shield process only (poll, ack, swap/scrub). DPAPI-wrapped
  //   inline; plain SYSTEM file in the isolated vault.
  // mcpToken: persistent, `cloak mcp` metadata only. never written into harness configs.
  function resolveComponentToken(name) {
    // isolated: plain hex file in the SYSTEM vault. inline: DPAPI json. missing -> mint.
    // F08-2: lives in gates/, with a root copy still read for pre-layout installs.
    const plainPath = path.join(paths.gatesDir, `${name}.token`);
    const jsonPath = path.join(paths.gatesDir, `${name}-token.json`);
    const legacyPlain = path.join(dir, `${name}.token`);
    const legacyJson = path.join(dir, `${name}-token.json`);
    const present = (p) => { try { return fs.existsSync(p); } catch { return false; } };
    try {
      const plain = [plainPath, legacyPlain].find(present);
      if (plain) return fs.readFileSync(plain, 'utf8').trim();
      const json = [jsonPath, legacyJson].find(present);
      if (json) {
        const stored = JSON.parse(fs.readFileSync(json, 'utf8'));
        if (stored.format === 'dpapi-v1') return dpapiUnwrap(Buffer.from(stored.payload, 'base64')).toString('utf8');
        if (stored.format === 'plain-fallback') return stored.token;
      }
    } catch (e) {
      // only ENOENT is quiet (first boot). corrupt/unreadable/unwrap failure LOGS: a Shield
      // still holding the old token would fail auth after this boot with no other signal.
      if (e && e.code === 'ENOENT') {  }
      else {
        logger.security('component-token-remint', { component: name, code: String(e?.code || e?.name || 'unreadable'), message: String(e?.message || e).slice(0, 80) });
      }
    }
    const token = crypto.randomBytes(32).toString('hex');
    try {
      if (options.vaultMode === 'isolated') {
        fs.writeFileSync(plainPath, token, { mode: 0o600 });
      } else {
        try {
          const wrapped = dpapiWrap(Buffer.from(token, 'utf8'));
          fs.writeFileSync(jsonPath, JSON.stringify({ format: 'dpapi-v1', payload: wrapped.toString('base64') }), { mode: 0o600 });
        } catch {
          fs.writeFileSync(jsonPath, JSON.stringify({ format: 'plain-fallback', token }), { mode: 0o600 });
          logger.security(`${name}-token-plain-fallback`, {});
        }
      }
    } catch (e) {
      logger.security(`${name}-token-persist-failed`, { message: String(e?.message || e).slice(0, 80) });
    }
    return token;
  }
  const shieldToken = resolveComponentToken('shield');
  const mcpToken = resolveComponentToken('mcp');
  try { fs.rmSync(path.join(dir, 'pagecap.json'), { force: true }); } catch {  }
  try { if (ownerContext.userDir) fs.rmSync(path.join(ownerContext.userDir, 'pagecap.json'), { force: true }); } catch {  }

  // reveal limiter (M6, audit 2026-11-12): per credential + scope + caller, memory only
  // (a restart needs the admin token). passphrase factor removed.
  const revealAttempts = new Map(); // `${credentialId}:${scope}:${caller}` -> timestamps (plus one pass bucket per caller)
  // bucket sweep: dead buckets (newest attempt outside the window) evicted first, then
  // oldest-insertion. live rate-limit math is never weakened unless more than
  // REVEAL_ATTEMPTS_MAX_BUCKETS are active in one window.
  const REVEAL_ATTEMPTS_WINDOW_MS = 5 * 60 * 1000;
  const REVEAL_ATTEMPTS_MAX_BUCKETS = 500;
  // F08-4 (audit 2026-11-28): buckets are per caller and every caller gets ONE pass meter
  // across all credentials, so draining the vault costs REVEAL_PASS_MAX per window.
  const REVEAL_PASS_MAX = 60;

  function revealTake(bucketKey, cap) {
    const now = Date.now();
    const arr = revealAttempts.get(bucketKey) || [];
    while (arr.length && now - arr[0] > REVEAL_ATTEMPTS_WINDOW_MS) arr.shift();
    if (arr.length >= cap) {
      return { allowed: false, count: arr.length, retryAfterMs: REVEAL_ATTEMPTS_WINDOW_MS - (now - arr[0]) };
    }
    arr.push(now);
    revealAttempts.set(bucketKey, arr);
    if (revealAttempts.size > REVEAL_ATTEMPTS_MAX_BUCKETS) {
      for (const [k, v] of revealAttempts) {
        if (revealAttempts.size <= REVEAL_ATTEMPTS_MAX_BUCKETS) break;
        const newest = v[v.length - 1];
        if (now - newest > REVEAL_ATTEMPTS_WINDOW_MS) revealAttempts.delete(k);
      }
      for (const k of revealAttempts.keys()) {
        if (revealAttempts.size <= REVEAL_ATTEMPTS_MAX_BUCKETS) break;
        revealAttempts.delete(k);
      }
    }
    return { allowed: true, count: arr.length };
  }

  // reveal modes (owner design 2026-11-13): 'decoy' (default) = fakes + silent alarm.
  // 'tray' = ask once per session. mode persists in reveal-mode.json; grant is memory-only.
  const revealModePath = path.join(dir, 'reveal-mode.json');
  let revealMode = 'decoy';
  try {
    const m = JSON.parse(fs.readFileSync(revealModePath, 'utf8'));
    if (m && (m.mode === 'tray' || m.mode === 'decoy')) revealMode = m.mode;
  } catch {  }
  let revealSessionActive = false;

  // M2 (audit 2026-11-12): scan key ids are HMACs over the value under a per-boot secret,
  // so a guessed key cannot be confirmed by hashing it. never leaves the service.
  const keyIdSecret = crypto.randomBytes(32);

  // per-boot probe secret: only the service's own loopback probe can mark a call internal, so usage caps can't be refunded from outside.
  const probeToken = crypto.randomBytes(32).toString('hex');

  // pipe reveals need a one-time grant issued after the broker's human dialog. viaPipe alone proves nothing.
  const revealGrants = new Map(); 
  const REVEAL_GRANT_MS = 30000;
  function revealGrantValid(grant, credId) {
    const g = revealGrants.get(grant);
    if (!g || g.credId !== credId) return false;
    if (Date.now() > g.expiresAt) { revealGrants.delete(grant); return false; }
    return true;
  }
  function consumeRevealGrant(grant, credId) {
    if (!revealGrantValid(grant, credId)) return false;
    revealGrants.delete(grant);
    return true;
  }

  // mint gate: RevealAttestation is a service-issued 32-hex nonce, keyed by credId, 30 s
  // expiry, deleted on first use. only a real Shield dialog report can issue one.
  const ATTESTATION_TTL_MS = Number.isFinite(options.attestationTtlMs) && options.attestationTtlMs > 0
    ? options.attestationTtlMs
    : 30000;
  const attestations = new Map(); 

  // inline-only dialog state. isolated retires challenge/ack/grant; the only mint is the SYSTEM card over the attest pipe.
  const dialogProofState = systemCardMode ? null : {
    approvals: new Map(),   
    challenges: new Map(),  
    usedProofs: new Map(),  
  };

  // PendingConfirm keyed by the one-time secret: the only thing the SYSTEM card carries and the only auth on the attest pipe.
  const pendingConfirms = new Map(); 
  const confirmWaiters = new Map();  
  const CONFIRM_CARD_TTL_MS = 95000; 

  function mintRevealFor(credId, grant) {
    if (!/^cred_[0-9a-f]{24}$/.test(String(credId || '')) || !/^[0-9a-f]{32}$/.test(String(grant || ''))) return false;
    // a mint sweeps what already expired, so the maps stay bounded.
    pruneExpired(revealGrants, (g) => g.expiresAt);
    pruneExpired(attestations, (a) => a.expiresAt);
    const nonce = crypto.randomBytes(16).toString('hex');
    attestations.set(credId, { nonce, expiresAt: Date.now() + ATTESTATION_TTL_MS });
    revealGrants.set(grant, { credId, expiresAt: Date.now() + REVEAL_GRANT_MS });
    logger.security('reveal-grant-issued', { id: credId.slice(0, 12) });
    return true;
  }

  function consumeAttestation(credId) {
    const a = attestations.get(credId);
    if (!a) return false;
    if (Date.now() > a.expiresAt) { attestations.delete(credId); return false; }
    attestations.delete(credId);
    return true;
  }

  // one-shot vault migration (setup-isolation.ps1, Stage 2). S4: the key lives in
  // <vaultDir>/migrate.key (SYSTEM-only) and setup DELETES it after success, so later
  // boots answer 410 migration_closed.
  let migrateKey = options.migrateKey || process.env.CLOAK_MIGRATE_KEY || null;
  if (!migrateKey) {
    try {
      const keyFile = fs.readFileSync(path.join(dir, 'migrate.key'), 'utf8').trim();
      if (keyFile) migrateKey = keyFile;
    } catch {  }
  }
  const migrated = { used: false };

  // A6 (audit 2026-11-28): every minted token is 32 random hex bytes. that grammar
  // separates a real token from a placeholder, which is what the decoy door keys on.
  const TOKEN_SHAPE = /^[0-9a-f]{64}$/;

  function presentedToken(req) {
    const h = req.headers['authorization'] || '';
    const tok = (/^Bearer\s+(.+)$/.exec(h) || [])[1] || '';
    if (tok) return tok;
    // EventSource can't send headers: /admin/scan-events takes the token as a query param, GET only (F01-6).
    if (req.method === 'GET') {
      try {
        const u = new URL(req.url || '', 'http://x');
        if (u.pathname === '/admin/apps/scan-events') return u.searchParams.get('token') || '';
      } catch {  }
    }
    return '';
  }

  function scopeOfToken(tok) {
    if (!tok) return null;
    if (timingSafeEqualStr(tok, adminToken)) return 'admin';
    if (timingSafeEqualStr(tok, pageToken)) return 'page';
    if (timingSafeEqualStr(tok, shieldToken)) return 'shield';
    if (timingSafeEqualStr(tok, mcpToken)) return 'mcp';
    return null;
  }

  function pageTokenExpired() {
    return (Date.now() - pageTokenMintedAt) > PAGE_TOKEN_TTL_MS;
  }

  function remintPageTokenIfExpired() {
    if (!pageTokenExpired()) return false;
    pageToken = crypto.randomBytes(32).toString('hex');
    pageTokenMintedAt = Date.now();
    logger.event('page-token-remint', { ttlHours: PAGE_TOKEN_TTL_MS / 3600000 });
    return true;
  }

  // 4.1: page origin: an absent Origin passes (browser same-origin), a present one must be our loopback.
  function pageOriginOk(req) {
    const origin = req && req.headers ? req.headers.origin : undefined;
    if (origin === undefined || origin === null || origin === '') return true;
    return origin === `http://127.0.0.1:${ctx.boundPort}` || origin === `http://localhost:${ctx.boundPort}`;
  }

  function authScope(req) {
    const tok = presentedToken(req);
    if (tok && timingSafeEqualStr(tok, pageToken) && (pageTokenExpired() || !pageOriginOk(req))) return null;
    return scopeOfToken(tok);
  }

  // A8 (audit 2026-11-28): limiters key on the kernel peer pid (identity.js), not
  // remoteAddress (one loopback constant = one shared bucket). the key is frozen on the
  // socket; address is the fallback where the kernel does not answer.
  const CALLER_KEY_WAIT_MS = 400;
  async function callerKey(req) {
    const sock = req && req.socket;
    if (!sock) return 'unknown';
    if (sock._rateKey) return sock._rateKey;
    let ident = (req.identity && req.identity.pid) || (sock._cloakIdentity && sock._cloakIdentity.pid) || null;
    if (!ident && sock._identityReady) {
      const settled = await Promise.race([
        sock._identityReady.catch(() => null),
        new Promise((r) => setTimeout(() => r(null), CALLER_KEY_WAIT_MS)),
      ]);
      ident = (settled && settled.pid) || (sock._cloakIdentity && sock._cloakIdentity.pid) || null;
    }
    if (!ident && identity.available() && sock.remotePort) {
      const again = await identity.resolve(sock.remoteAddress, sock.remotePort, sock.localAddress, sock.localPort, { fresh: true }).catch(() => null);
      ident = (again && again.pid) || null;
    }
    const key = ident ? `pid:${ident}` : `addr:${sock.remoteAddress || 'unknown'}`;
    try { sock._rateKey = key; } catch {  }
    return key;
  }

  // shared deletion steps: registry record, secret, redaction entry, id map. opts.instantForget
  //: owner delete = InstantForget, uncloak/rewind = instantForget:false
  // (a restored key must stay visible).
  function deleteCredentialRecord(id, alreadyRemoved = false, opts = {}) {
    // a second delete of an unknown id is idempotent: no record, no value, no InstantForget entry.
    const existing = alreadyRemoved ? null : registry.get(id);
    if (opts.instantForget !== false && existing) {
      let snap = null;
      try {
        // debug finding #4 (2026-12-04): the scan VIEW cache can hold a pre-op snapshot (and
        // consecutive deletes left scanCache null → rows: []) — InstantForget must record
        // where the value REALLY lives right now, so walk fresh. Deletes are human-gated and
        // rare; the 1.1-1.7s walk is the honest cost of a complete record.
        snap = refreshScan();
      } catch { /* the value identity below still suppresses the plaintext */ }
      const rows = [];
      for (const app of ((snap && snap.apps) || [])) {
        for (const cfg of (app.configs || [])) {
          for (const k of (cfg.keys || [])) {
            if (k.credentialId === id && k.file) rows.push({ file: k.file, context: k.context || '' });
          }
        }
      }
      // throws instant-forget-persist-failed: the caller must refuse the delete, never lose the record
      instantForget.remember({ rows, value: store.get(id) });
    }
    const removed = alreadyRemoved || registry.remove(id);
    store.remove(id);
    const value = secretsById.get(id);
    if (value !== undefined) redactor.unregister(value);
    secretsById.delete(id);
    scanCache = null; 
    return removed;
  }

  // custom providers: providers.json in the vault dir, mtime cache. the client token can never add destinations.
  let customCache = { mtime: 0, byName: new Map(), errors: [] };
  let cloakAllBusy = false;

  function buildVaultView() {
    const referenceToRecord = new Map();
    const valuesToReference = new Map();
    const upstreamByReference = new Map();
    for (const summary of registry.list()) {
      const rec = registry.get(summary.id);
      if (!rec || rec.status !== 'active') continue;
      for (const binding of [{ reference: rec.reference }, ...(rec.bindings || [])]) {
        referenceToRecord.set(binding.reference, { id: rec.id, reference: binding.reference, bindingId: binding.id,
          origin: binding.origin, disconnected: binding.disconnected, protocol: binding.protocol, templateApi: binding.templateApi,
          bindings: binding.id ? [binding] : rec.bindings || [], pausedSlots: rec.pausedSlots });
        upstreamByReference.set(binding.reference, rec.upstream ? { baseUrl: rec.upstream.baseUrl, host: rec.upstream.host } : null);
      }
    }
    for (const [id, value] of secretsById) {
      const rec = registry.get(id);
      if (rec) valuesToReference.set(value, rec.reference);
    }
    const byValueId = new Map();
    for (const [value, ref] of valuesToReference) {
      const { valueId } = require('../cloak-core/appInventory').serviceKeyMetadata(value, keyIdSecret);
      byValueId.set(valueId, referenceToRecord.get(ref));
    }
    return { referenceToRecord, valuesToReference, upstreamByReference, byValueId };
  }
  // raw value -> credential only when every live match routes to the SAME destination.
  // never guess a vendor.
  function recordForRawKey(value) {
    const matches = [];
    for (const [id, secret] of secretsById) {
      if (!timingSafeEqualStr(secret, value)) continue;
      const rec = registry.get(id);
      if (rec && rec.status === 'active' && rec.upstream) matches.push(rec);
    }
    if (!matches.length) return null;
    return new Set(matches.map(r => r.upstream.baseUrl)).size === 1 ? matches[0] : null;
  }

  function customProviders() {
    const f = path.join(dir, 'providers.json');
    let m = 0;
    try { m = fs.statSync(f).mtimeMs; } catch { m = 0; }
    if (m !== customCache.mtime || !customCache.byName) {
      let loaded = { byName: new Map(), errors: [] };
      try {
        loaded = loadCustomProviders(dir);
      } catch (e) {
        loaded = { byName: new Map(), errors: [String(e?.message || e).slice(0, 80)] };
      }
      customCache = { mtime: m, byName: loaded.byName, errors: loaded.errors };
      if (loaded.errors.length) logger.security('custom-providers-invalid', { errors: loaded.errors.slice(0, 5) });
    }
    return customCache.byName;
  }

// ---- Service panel + Shield command channel (build contract) -------------------------------
  // isolation marker read once per boot. restart fires only when we run as the isolated
  // scheduled task; an inline run is honestly refused (409).
  const serviceMarker = (() => {
    try {
      const m = JSON.parse(fs.readFileSync(path.join(dir, 'mode.json'), 'utf8'));
      return m && m.mode === 'isolated' ? m : null;
    } catch { return null; }
  })();
  const serviceTaskName = (serviceMarker && typeof serviceMarker.taskName === 'string' && serviceMarker.taskName)
    ? serviceMarker.taskName
    : 'CloakService';
  const runsAsTask = !demo && !!serviceMarker && options.vaultMode === 'isolated';

  function defaultRestartScheduler(taskName) {
    const { execFile } = require('node:child_process');
    const run = (args) => new Promise((resolve) => {
      execFile('schtasks', args, { windowsHide: true, timeout: 15000 }, (err) => resolve(!err));
    });
    return (async () => {
      const ended = await run(['/End', '/TN', taskName]);
      const started = await run(['/Run', '/TN', taskName]);
      return { ended, started };
    })();
  }

  // shield command channel: page -> service -> Shield. FIFO queue, the Shield polls every
  // few seconds, each command stays pending until its ack. finding 5 (2026-11-20): queue,
  // never overwrite. the head persists in shield-cmd.json across a service restart.
  let shieldCommandQueue = [];  
  let shieldLastAck = null;   
  // tray pause: owned by the Shield, reported on change; never commanded.
  let shieldPausedReported = null;
  let shieldSeenAt = 0;       
  let shieldToggleInFlight = false;
  const SHIELD_STALE_MS = 10000; 
  const SHIELD_COMMAND_QUEUE_MAX = 8;
  const updateChannel = require('../cloak-core/updateChannel');
  let updateKey = options.updateChannelKey;
  if (!updateKey && selfStamp && !options.demo) {
    try { updateKey = fs.readFileSync(path.join(__dirname, '..', '..', 'update-pair.bin')); } catch { /* pre-pairing install */ }
  }
  const verifyUpdate = updateChannel.serviceChannel(updateKey);
  let inlineSeen = 0;
  let updateRequest = null;
  function currentUpdate() {
    if (!updateRequest) return null;
    const { id, state, at } = updateRequest;
    if (Date.now() - at > (state === 'queued' ? 15000 : 180000)) {
      const index = shieldCommandQueue.findIndex(c => c.action === 'update' && c.id === id);
      if (index >= 0) { shieldCommandQueue.splice(index, 1); persistShieldCommand(); }
      updateRequest = null;
      return null;
    }
    return { id, state };
  }
  const shieldCmdPath = path.join(dir, 'shield-cmd.json');
  try {
    const raw = JSON.parse(fs.readFileSync(shieldCmdPath, 'utf8'));
    // update commands survive the restart they cause (owner, 2026-11-29). replay is harmless: ack before run, launcher idempotent.
    const restorable = (c) => c && typeof c.id === 'string'
      && (c.action === 'arm' || c.action === 'disarm' || c.action === 'update');
    const list = Array.isArray(raw) ? raw.filter(restorable) : (restorable(raw) ? [raw] : []);
    shieldCommandQueue = list.map((c) => ({ id: c.id, action: c.action, ts: typeof c.ts === 'string' ? c.ts : new Date().toISOString() }));
  } catch {  }

  function persistShieldCommand() {
    try {
      if (shieldCommandQueue.length) fs.writeFileSync(shieldCmdPath, JSON.stringify(shieldCommandQueue), { mode: 0o600 });
      else if (fs.existsSync(shieldCmdPath)) fs.rmSync(shieldCmdPath, { force: true });
    } catch {  }
  }

  function enqueueShieldCommand(cmd) {
    if (shieldCommandQueue.length >= SHIELD_COMMAND_QUEUE_MAX) {
      logger.security('shield-command-queue-full', { dropped: shieldCommandQueue[0]?.action || null });
      shieldCommandQueue.shift(); 
    }
    shieldCommandQueue.push(cmd);
    persistShieldCommand();
    return cmd.id;
  }

  // internal issuer for the service's own reveal confirms. public route stays arm/disarm;
  // reveal commands are boot-ephemeral, so a restart re-asks.
  function issueShieldCommand(action, extra = {}) {
    const id = crypto.randomBytes(8).toString('hex');
    enqueueShieldCommand({ id, action, ts: new Date().toISOString(), ...extra });
    logger.security('shield-command-issued', { action, connected: shieldConnectedNow() });
    return id;
  }

  // enc-seed (owner plan 2026-12-01): the vault key lives here (SYSTEM), the app-store
  // DPAPI unwrap needs the owner session (Shield). the Shield hands the key over loopback
  // once; we cache it wrapped under the vault key. queued at boot.
  function queueEncSeeds() {
    if (demo) return;
    try {
      const roots = scanRootsFor('owner').roots || [];
      for (const fam of AGENT_CATALOG) {
        const hasEnc = (fam.configs || []).some(c => c.format === 'enc-chromium');
        if (!hasEnc) continue;
        for (const h of fam.homes || []) {
          for (const r of roots) {
            const home = path.join(r, h.rel);
            try { if (!fs.statSync(home).isDirectory()) continue; } catch { continue; }
            if (!fs.existsSync(path.join(home, 'Local State'))) continue;
            if (!fs.existsSync(path.join(home, 'accounts'))) continue;
            if (fs.existsSync(encKeyCachePath(home))) {
              let stale = false;
              try {
                const k = resolveEncKey(home, { dpapiKey: () => null });
                if (!k) { stale = true; } else {
                  let opened = false;
                  for (const acct of fs.readdirSync(path.join(home, 'accounts'))) {
                    const f = path.join(home, 'accounts', acct, 'third-party-providers.enc');
                    if (fs.existsSync(f) && encChromiumDecrypt(fs.readFileSync(f), k)) { opened = true; break; }
                  }
                  stale = !opened;
                }
              } catch { stale = true; }
              if (!stale) continue;
              try { fs.rmSync(encKeyCachePath(home), { force: true }); } catch {  }
            }
            if (shieldCommandQueue.some(c => c.action === 'enc-seed' && c.home === home)) continue;
            issueShieldCommand('enc-seed', { home });
          }
        }
      }
    } catch {  }
  }

// ---- The confirm gate (Security architecture 2.0) -----------------------------------------
  // dangerous page actions -> page requests -> Shield dialog -> human presses Enter ->
  // Shield acks with ITS token -> one-shot grant -> page retries. a page-token attacker
  // can request the confirm (every attempt is visible in the tray) but can never grant it.
  let pendingConfirm = null; 
  let confirmGrant = null;   
  const CONFIRM_GRANT_MS = 60000;
  // Audit fix 2026-11-20 (finding 18): a pending confirm EXPIRES, nothing used to check
  // issuedAt, so a confirm requested and abandoned stayed answerable forever.
  const CONFIRM_PENDING_MS = 10 * 60 * 1000;
  function pendingConfirmAlive() {
    if (!pendingConfirm) return false;
    if (Date.now() - pendingConfirm.issuedAt > CONFIRM_PENDING_MS) { pendingConfirm = null; return false; }
    return true;
  }
  function stableConfirmParams(params) { return JSON.stringify(params || {}); }

  function issueConfirm(kind, params, label) {
    const reqId = crypto.randomBytes(8).toString('hex');
    pendingConfirm = { reqId, kind, params: params || {}, issuedAt: Date.now() };
    issueShieldCommand('action-confirm', { label: label || kind, kind, reqId });
    return reqId;
  }

  function confirmGrantValid(kind, params) {
    if (!confirmGrant || confirmGrant.kind !== kind) return false;
    if (Date.now() > confirmGrant.expiresAt) { confirmGrant = null; return false; }
    // finding 4 (2026-11-20): the grant binds kind AND params; an approval cannot be replayed with different ones.
    if (stableConfirmParams(params) !== stableConfirmParams(confirmGrant.params)) return false;
    return true;
  }

  function consumeConfirmGrant(kind, params) {
    if (!confirmGrantValid(kind, params)) return false;
    confirmGrant = null;
    return true;
  }

  function shieldConnectedNow() { return Date.now() - shieldSeenAt < SHIELD_STALE_MS; }

  // arm state: the Shield ack is truth, its arm file the fallback (isolated default:
  // ARMED).
  function lastKnownArmed() {
    if (shieldLastAck) return shieldLastAck.armed;
    // arm truth: isolated consults ONLY the SYSTEM-owned copy. the owner-profile file is
    // writable by the very process this guards, so a forged armed:false must not disarm the
    // Shield (audit 2026-11-23).
    const armPaths = vaultMode === 'isolated'
      ? [path.join(dir, 'shield-arm.json')]
      : [path.join(shieldStateDir, 'shield-arm.json'), path.join(dir, 'shield-arm.json')];
    for (const p of armPaths) {
      try {
        const raw = JSON.parse(fs.readFileSync(p, 'utf8'));
        if (raw && typeof raw.armed === 'boolean') return raw.armed;
      } catch {  }
    }
    return true;
  }

  function persistArmState(armed) {
    try {
      atomicWriteFileSync(path.join(dir, 'shield-arm.json'), JSON.stringify({ armed: !!armed }), { mode: 0o600 });
    } catch (e) {
      logger.security('shield-arm-persist-failed', { message: String(e?.message || e).slice(0, 80) });
    }
  }

// ---- Shield MASTER toggle ---------------------------------------
  // ON: start the Shield in the OWNER's interactive session (per-user task + ONLOGON
  // trigger), then arm it. OFF: disarm, then stop it. state + launch artifacts live in the
  // OWNER dir (the SYSTEM vault is unreadable to the tray; live defect 2026-11-08).
  const shieldStateDir = ownerContext.userDir || dir;
  const repoRoot = path.resolve(__dirname, '..', '..');
  // windowless launcher (BUGFIX 2026-11-08): shield-launch.vbs (Run 0) via wscript
  // //nologo; the .cmd wrapper used to open two consoles. rewritten on every toggle-start
  // so moved node/repo paths never go stale.
  const shieldPidPath = options.shieldPidPath || path.join(shieldStateDir, 'shield.pid');
  const shieldWrapperPath = path.join(shieldStateDir, 'shield-launch.vbs');
  const shieldXmlCommand = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'wscript.exe');
  const shieldXmlArguments = `//nologo "${shieldWrapperPath}"`;
  const shieldTaskXmlPath = path.join(shieldStateDir, 'shield-task.xml');

  // security-v2: kernel identity + stun board. tokens are
  // peer-readable, the kernel TCP table is the only non-spoofable source. observe (default)
  // classifies only; enforce adds the decoy door + socket stun. the reveal-mint rule
  // (kernel PID must be shield.pid) is always on. enforce ON;
  // the mode file lives in the app root, not the user-writable vault or the repo.
  const identityModePath = options.identityModePath || path.join(__dirname, '..', '..', 'identity-mode.json');
  let identityMode = 'observe';
  if (options.identityMode === 'enforce' || options.identityMode === 'observe') {
    identityMode = options.identityMode;
  } else {
    try {
      const m = readJsonNoBom(identityModePath);
      if (m && (m.mode === 'enforce' || m.mode === 'observe')) identityMode = m.mode;
    } catch {  }
  }
  const identity = createIdentity({
    logger,
    mode: identityMode,
    brokerPort: options.brokerPort ?? 8788, 
    netstat: typeof options.identityNetstat === 'function' ? options.identityNetstat : undefined,
    readImage: typeof options.identityReadImage === 'function' ? options.identityReadImage : undefined,
    processRole: typeof options.identityProcessRole === 'function' ? options.identityProcessRole : undefined,
    shieldPid: () => {
      try {
        const p = parseInt(fs.readFileSync(shieldPidPath, 'utf8'), 10);
        return Number.isInteger(p) && p > 0 ? p : null;
      } catch { return null; }
    },
    onEvent: (ev) => {
      if (ev.kind === 'strike') {
        logger.security('identity-strike', { pid: ev.pid, count: ev.count, stunMs: ev.stunMs, reason: ev.reason });
        historyStore.append({ kind: 'event', event: { action: 'stun', subject: `pid ${ev.pid}`, verdict: 'stunned', reason: `${ev.stunMs}ms for ${ev.reason}` } });
      } else if (ev.kind === 'stun-cut') {
        logger.security('identity-stun-cut', { pid: ev.pid, level: ev.level, by: ev.by });
      } else if (ev.kind === 'broker-pin') {
        logger.security(ev.pid ? 'broker-pin' : 'broker-pin-empty', {
          pid: ev.pid, previous: ev.previous, source: ev.source,
        });
      }
    },
  });

  // honeypot trap (owner design 2026-11-23): an app that reaches for the real key is
  // stunned (5s/30s/5min ladder, then image-stun so respawning does not escape). reference
  // traffic never touches these offense sites.
  const keySeekWindowMs = 60000;
  const keySeekThreshold = 3;
  const keySeekAttempts = new Map(); 
  async function settleKeySeekIdentity(req) {
    const sock = req && req.socket;
    if (!sock || !sock._identityReady || (req.identity && req.identity.pid)) return;
    const settled = await Promise.race([
      sock._identityReady.catch(() => null),
      new Promise((r) => setTimeout(() => r(null), 1500)),
    ]);
    if (settled) req.identity = settled;
  }
  function strikeKeySeeker(req, reason) {
    if (identity.mode !== 'enforce' || !identity.available()) return;
    const id = req && req.identity;
    if (!id || !id.pid || id.platform !== 'win32') return;
    if (id.class === 'shield' || id.class === 'self') return;
    identity.strike(id.pid, id.image || null, reason, ownerCapFor(req));
  }
  // A1 (audit 2026-11-28, F02-1): the reveal dialog binds to the peer PID from the kernel
  // table, not to a nonce. a pipe call has no pid: identity is null there, never assumed.
  function peerIdentity(req, { fresh = false } = {}) {
    if (!identity.available() || !req || req.viaPipe) return null;
    const sock = req.socket;
    if (!sock || !sock.remotePort) return null;
    return identity.resolve(sock.remoteAddress, sock.remotePort, sock.localAddress, sock.localPort, { fresh })
      .catch(() => null);
  }
  // ack rule: the BOOT-TIME owner of the listening port is the Shield (A1-R). a peer that
  // binds the port later is refused. no pin = fail closed; the only late pin is a Shield
  // the SERVICE itself started.
  async function ackPeerVerdict(peer, challenge) {
    if (!identity.available()) return { ok: true };
    if (!peer || !peer.pid) return { ok: false, error: 'ack_peer_unknown', reason: 'no-kernel-pid' };
    const ownsBroker = Number.isInteger(peer.brokerPid) && peer.brokerPid === peer.pid;
    if (!ownsBroker) {
      return {
        ok: false,
        error: 'ack_peer_not_shield',
        reason: peer.brokerPid ? 'broker-owned-elsewhere' : 'broker-not-bound',
      };
    }
    await identity.awaitPin();
    await identity.reconcileBrokerPin().catch(() => null);
    const pin = identity.brokerPin();
    if (!pin || !Number.isInteger(pin.pid)) {
      return {
        ok: false,
        error: 'ack_peer_unpinned',
        reason: 'broker-free-at-boot',
        hint: 'Nothing held the Shield broker port when Cloak started, so this session has no pinned Shield. Start the Shield from Cloak\u2019s own toggle (not the desktop shortcut) and reveal works again.',
      };
    }
    if (peer.pid !== pin.pid) {
      return { ok: false, error: 'ack_peer_not_pinned', reason: 'port-taken-after-boot' };
    }
    if (Number.isInteger(challenge.pid) && challenge.pid !== peer.pid) {
      return { ok: false, error: 'ack_pid_mismatch', reason: 'challenge-pid' };
    }
    return { ok: true };
  }

  // 4.5 (2026-11-29): confirm ack gated on the kernel pid, not scope alone (the shield
  // token is a readable file). pipe calls pass on the hello pin; off-Windows the
  // scope-only rule stands for tests.
  async function confirmAckPeerVerdict(req) {
    if (!identity.available()) return { ok: true, reason: 'no-kernel-answer' };
    if (req && req.viaPipe) return { ok: true, reason: 'pipe-hello-verified' };
    const peer = await peerIdentity(req, { fresh: true }).catch(() => null);
    if (!peer || !peer.pid) {
      // "no kernel row" is not "you are the Shield": fail closed whenever a pin exists.
      await identity.awaitPin();
      const pinNow = identity.brokerPin();
      if (pinNow && Number.isInteger(pinNow.pid)) {
        logger.security('confirm-ack-unknown-peer', { pinned: pinNow.pid });
        return { ok: false, error: 'ack_peer_unknown', reason: 'no-kernel-row' };
      }
      return { ok: true, reason: 'no-kernel-answer' };
    }
    if (peer.pid === process.pid) return { ok: true, reason: 'self' };
    await identity.awaitPin();
    await identity.reconcileBrokerPin().catch(() => null);
    const pin = identity.brokerPin();
    if (!pin || !Number.isInteger(pin.pid)) return { ok: true, reason: 'unpinned' };
    if (peer.pid !== pin.pid) {
      return { ok: false, error: 'ack_peer_not_pinned', reason: 'port-taken-after-boot', pid: peer.pid, pinned: pin.pid };
    }
    return { ok: true, reason: 'pinned' };
  }

  // F06-1 (audit 2026-11-28): the pipe hello names its pid + a loopback port it holds;
  // the kernel must confirm that pid owns the port AND it is the boot pin. no pin = the
  // token-only rule stays, and the lane says so once per boot.
  let pipeUnpinnedLogged = false;
  async function pipePeerVerdict(hello, token) {
    if (typeof token !== 'string' || token.length === 0 || token !== shieldToken) return { ok: false, reason: 'token' };
    if (!identity.available()) return { ok: true };
    await identity.awaitPin();
    // an exited pin follows its replacement, else the pipe (and every command) stays severed for the whole boot (owner, 2026-11-29).
    await identity.reconcileBrokerPin().catch(() => null);
    const pin = identity.brokerPin();
    if (!pin || !Number.isInteger(pin.pid)) {
      if (!pipeUnpinnedLogged) {
        pipeUnpinnedLogged = true;
        logger.security('pipe-peer-unpinned', { hint: 'no broker owner at boot: the pipe lane falls back to the token alone for this boot' });
      }
      return { ok: true, reason: 'unpinned' };
    }
    const pid = Number(hello && hello.pid);
    const port = Number(hello && hello.port);
    if (!Number.isInteger(pid) || !Number.isInteger(port) || port <= 0) {
      logger.security('pipe-peer-unproven', { pinned: pin.pid, pid: Number.isInteger(pid) ? pid : null, port: Number.isInteger(port) ? port : null });
      return { ok: false, reason: 'no-process-proof' };
    }
    if (pid !== pin.pid) {
      logger.security('pipe-peer-not-shield', { pinned: pin.pid, claimed: pid, reason: 'not-the-pinned-process' });
      return { ok: false, reason: 'not-pinned-peer' };
    }
    const owner = await identity.pidOfLocalPort(port);
    if (owner !== pid) {
      logger.security('pipe-peer-not-shield', { claimed: pid, port, kernelPid: owner, reason: 'the port is not that process\'s' });
      return { ok: false, reason: 'kernel-pid-mismatch' };
    }
    return { ok: true };
  }

  // A1-R: pin the Shield we just started. brief poll, only an owner not already holding the port.
  // A1-R second half: the logon task starts the Shield after our boot read; watch and pin it once.
  const SHIELD_APPEAR_WINDOW_MS = 10 * 60 * 1000;
  let pinWatchStarted = false;
  function watchForLateShield() {
    if (pinWatchStarted || !identity.available()) return;
    pinWatchStarted = true;
    const startedAt = Date.now();
    const tick = async () => {
      if (closing) return;
      const pin = identity.brokerPin();
      if (pin && Number.isInteger(pin.pid)) return; 
      if (Date.now() - startedAt > SHIELD_APPEAR_WINDOW_MS) return;
      try {
        const owner = await identity.brokerOwner();
        if (owner) {
          const role = await identity.processRole(owner).catch(() => null);
          const cmd = String((role && role.cmdline) || '');
          if (identity.isShieldProcess(role)) {
            const armed = await identity.armBrokerPin().catch(() => null);
            if (armed && Number.isInteger(armed.pid)) {
              logger.security('broker-pin-late', { pid: armed.pid, via: 'port-appearance', cmd: cmd.slice(0, 80) });
              return;
            }
          }
        }
      } catch {  }
      setTimeout(() => { tick().catch(() => {}); }, 1000).unref?.();
    };
    tick().catch(() => {});
  }

  function armBrokerPinSoon(previousOwner) {
    let tries = 0;
    const tick = async () => {
      tries++;
      const pin = await identity.armBrokerPin({ notPid: previousOwner }).catch(() => null);
      if (pin && Number.isInteger(pin.pid)) return;
      if (tries >= 20) {
        logger.security('broker-pin-arm-timeout', { previousOwner, hint: 'the started Shield never took the broker port: reveals stay refused this boot' });
        return;
      }
      setTimeout(() => { tick().catch(() => {}); }, 250).unref?.();
    };
    tick().catch(() => {});
  }

  // a caller that PRESENTED a real token is the owner's own hand (dashboard tab, admin link).
  const OWNER_STUN_CAP_MS = 5000;
  function ownerCapFor(req) {
    const s = req && req.authScope;
    return (s === 'page' || s === 'admin') ? { maxStunMs: OWNER_STUN_CAP_MS } : undefined;
  }
  // a grant on the plain lane is a replay: real grants only cross the pipe.
  function noteKeySeek(req, reason) {
    if (identity.mode !== 'enforce' || !identity.available()) return;
    const id = req && req.identity;
    if (!id || !id.pid || id.platform !== 'win32') return;
    if (id.class === 'shield' || id.class === 'self') return;
    const t = Date.now();
    const arr = (keySeekAttempts.get(id.pid) || []).filter((x) => t - x <= keySeekWindowMs);
    arr.push(t);
    keySeekAttempts.set(id.pid, arr);
    if (arr.length >= keySeekThreshold) {
      keySeekAttempts.delete(id.pid);
      identity.strike(id.pid, id.image || null, reason, ownerCapFor(req));
    }
  }

  function writeShieldLaunchWrapper() {
    fs.mkdirSync(shieldStateDir, { recursive: true });
    const appRoot = options.repoRoot || repoRoot;
    const deployedRepo = deployedRepoPath(appRoot);
    const cloakJsPath = path.join(deployedRepo || appRoot, 'bin', 'cloak.js');
    let nodePath = process.execPath;
    if (options.shieldNodePath) {
      nodePath = options.shieldNodePath;
    } else if (deployedRepo) {
      const vbsPath = options.ownerStartupVbsPath || path.join(
        ownerContext.ownerProfile || os.homedir(), 'AppData', 'Roaming', 'Microsoft',
        'Windows', 'Start Menu', 'Programs', 'Startup', 'CloakService.vbs');
      let ownerNode = null;
      try { ownerNode = ownerNodeFromStartupVbs(fs.readFileSync(vbsPath, 'utf8')); } catch {  }
      if (ownerNode) nodePath = ownerNode;
      else logger.security('shield-owner-node-unresolved', { vbsPath, hint: 'Startup CloakService.vbs has no owner node path — launching with the service node' });
    }
    const content = shieldWrapperFileContent(nodePath, cloakJsPath);
    // launcher file is UTF-16LE + BOM: wscript reads it natively, unicode owner paths survive.
    fs.writeFileSync(shieldWrapperPath, Buffer.from('\uFEFF' + content, 'utf16le'));
  }

  const shieldRunner = options.shieldTaskRunner
    ? (typeof options.shieldTaskRunner === 'function' ? options.shieldTaskRunner() : options.shieldTaskRunner)
    : defaultShieldTaskRunner(shieldWrapperPath);

  function shieldRunningNow() {
    if (typeof options.shieldLiveness === 'function') return !!options.shieldLiveness();
    try {
      const pid = parseInt(fs.readFileSync(shieldPidPath, 'utf8'), 10);
      return !!(pid && processAlive(pid));
    } catch { return false; }
  }

  const ctx = { syncSecrets, demo, systemCardMode, modelBackendUrl, store, registry, redactor, logger, adminToken, probeToken, secretsById, providerPort, modelPort, proxyBaseUrl, dir, port, boundPort: port, autocloakMode, upstreamOverrides, appScanRoots: options.appScanRoots || null, llmDialTimeoutMs: options.llmDialTimeoutMs || null, llmStats: { requests: 0, replacements: 0, newCloaked: 0, blocked: 0 } };
  ctx.identity = identity;
  ctx.paths = paths;
  ctx.history = historyStore;
  ctx.scopeRevision = () => JSON.stringify([
    currentFileStamp(path.join(dir, SURFACE_FILENAME)),
    dataDir && currentFileStamp(path.join(dataDir, 'owner-apps.json')),
  ]);
  const pending = recoverPending(ctx);
  if (pending) logger.security('integration-recovery-pending', { count: pending });

  // S3 (audit 2026-11-06): scan roots default to the OWNER profile. {profiles:'all'} is
  // admin-only.
  function scanRootsFor(profiles) {
    if (ctx.appScanRoots) return { roots: ctx.appScanRoots };
    if (profiles === 'all') return {}; 
    return { roots: ownerProfileRoots(os.homedir(), { ownerProfile: ownerContext.ownerProfile }) };
  }
  function handoffAppCatalog() {
    const apps = new Map(AGENT_CATALOG.map(app => [app.id, app]));
    try {
      for (const app of loadOwnerApps(dataDir).apps || []) if (app?.id) apps.set(app.id, app);
    } catch { /* an unavailable optional ledger cannot broaden the approved catalog */ }
    return apps;
  }
  function proxyUrlFor(upstreamUrl) {
    try {
      const pathname = new URL(upstreamUrl).pathname.replace(/\/+$/, '');
      return (ctx.proxyBaseUrl || '').replace(/\/+$/, '') + (pathname && pathname !== '/' ? pathname : '');
    } catch { return null; }
  }
  function publicHandoff(scope, historyEventId) {
    return {
      handoffId: scope.handoffId, providerId: scope.providerId, providerName: scope.providerName,
      protocol: scope.protocol, modelId: scope.modelId, upstreamUrl: scope.upstreamUrl, proxyUrl: scope.proxyUrl,
      apps: scope.apps.map(app => ({ id: app.id, name: app.name, reference: app.reference, protocol: app.protocol, modelId: app.modelId })),
      ...(historyEventId ? { historyEventId } : {}),
    };
  }
  function mcpScopeFor(body) {
    if (!isHandoffId(body?.handoffId)) return { error: 'handoff-required' };
    handoffScopeSweep();
    const scope = handoffScopes.get(body.handoffId);
    if (scopeExpired(scope)) return { error: 'handoff-expired' };
    const selected = selectHandoffApps(scope, body.apps);
    if (selected.error) return selected;
    return { value: { scope, apps: selected.value } };
  }
  // known-apps ledger: the scan only returns what exists now, so remember apps that
  // vanish and keep their rows honest.
  function scanApps(vaultView, opts = {}, cooperate) {
    const revision = ctx.scopeRevision();
    const scanOptions = {
      ...opts,
      deepFiles: deepScan.currentApprovals(revision),
      discoveryFor: (id, registration) => deepScan.discoveryFor(id, registration, revision),
      // one gate for every scan: a deleted key must never re-list through any response
      // scan. a caller may still pass its own predicate explicitly.
      dropKey: opts.dropKey !== undefined ? opts.dropKey : (ident) => instantForget.matchRow(ident),
      savedServiceRows: opts.values || opts.ownerProfile || !opts.roots ? undefined
        : (id, source) => serviceMemory.rows(id, source, revision),
      extraEntries: opts.extraEntries !== undefined ? opts.extraEntries : loadOwnerApps(dataDir).apps,
      // D8 stage 2: every service scan regenerates the provider map view in the data dir.
      providerMapDir: opts.providerMapDir !== undefined ? opts.providerMapDir : dir,
      // D8 stage 3: the operative manifest lives in the data dir (isolated: the vault dir).
      surfaceManifestDir: opts.surfaceManifestDir !== undefined ? opts.surfaceManifestDir : dir,
      surfaceSealKey: opts.surfaceSealKey !== undefined ? opts.surfaceSealKey : store.deriveKey(SEAL_LABEL),
      logger,
    };
    if (cooperate) return scanAppsCooperatively(vaultView, scanOptions, cooperate)
      .then(scanned => scanned && annotateScan(scanned, revision));
    return annotateScan(scanAppsCore(vaultView, scanOptions), revision);
  }

  function annotateScan(scanned, revision) {
    for (const app of scanned.apps) {
      Object.defineProperty(app, 'scopeRevision', { value: revision });
    }
    const counts = new Map();
    const referenceCounts = new Map();
    const rows = keyRows(scanned);
    for (const { k } of rows) {
      if (k.credentialId) counts.set(k.credentialId, (counts.get(k.credentialId) || 0) + 1);
      if (k.reference) referenceCounts.set(k.reference, (referenceCounts.get(k.reference) || 0) + 1);
    }
    for (const { app, k } of rows) {
      if (!k.credentialId || k.disconnected || !k.targetId || k.kind !== 'ref' || k.status !== 'cloaked') continue;
      const rec = registry.get(k.credentialId);
      k.canEditCredential = !!rec && counts.get(k.credentialId) === 1 && !rec.pausedSlots?.length &&
        !rec.bindings?.some(b => b.id !== k.bindingId);
      k.canRotateBinding = !!(k.canRotateBinding && !app.missing && !app.needsApproval && rec?.upstream &&
        referenceCounts.get(k.reference) === 1 && (k.source !== 'service' || k.capabilities?.write) &&
        rec.bindings?.some(b => b.id === k.bindingId && b.reference === k.reference && b.appId === app.id && !b.disconnected));
    }
    return scanned;
  }
  function withKnownApps(scan) {
    if (!dataDir) return scan;
    try {
      const fresh = newApps(dataDir, scan.apps || []);
      const wiped = wipedApps(dataDir, scan.apps || []);
      rememberApps(dataDir, scan.apps || []);
      const miss = missingApps(dataDir, scan.apps || []);
      const iconsPending = resolveAppIcons(dataDir, scan.apps || []);
      const apps = stampWiped(scan.apps || [], wiped);
      const missWiped = stampWiped(miss, wiped);
      const out = { ...scan, apps, newApps: fresh, iconsPending };
      if (!missWiped.length) return out;
      return { ...out, apps: apps.concat(missWiped), missingApps: missWiped };
    } catch { return scan; }
  }

  // the scanner sleeps and wakes on change. no polling.
  // Session evidence only. Replacing the entry fences off older in-flight requests.
  const modelCalls = new Map();
  const pendingByCredential = new Map();
  const pendingByBinding = new Map();
  function trackPending(counts, id, res) {
    const count = (counts.get(id) || 0) + 1;
    counts.set(id, count);
    if (!res.pendingCounters) {
      res.pendingCounters = [];
      res.once('close', () => {
        for (const [map, key] of res.pendingCounters) {
          const left = map.get(key) - 1;
          if (left) map.set(key, left);
          else map.delete(key);
        }
      });
    }
    res.pendingCounters.push([counts, id]);
    return count;
  }
  ctx.requestActive = (bindingId, credentialId) =>
    (bindingId && pendingByBinding.has(bindingId)) || (credentialId && pendingByBinding.has(credentialId));
  function scanWithConnections(scan) {
    const connectedBindings = {};
    for (const app of scan.apps) for (const key of [...app.configs.flatMap(c => c.keys), ...(app.serviceKeys || [])]) {
      const call = modelCalls.get(key.bindingId);
      if (key.status === 'cloaked' && call?.at && call.reference === key.reference && !key.disconnected) connectedBindings[key.bindingId] = call.at;
    }
    return { ...scan, connectedBindings };
  }

  let scanCache = null;
  // P3b: the scan VIEW is cached — TTL freshness, force=1 never hits,
  // mutations invalidate (via broadcastScanChanged and the write handlers). Not an auth path.
  const serviceMemory = require('./serviceMemory').serviceMemory(dir, store, logger);
  const scanResultCache = makeScanCache({ ttlMs: 12000 });
  function refreshScan() {
    const vault = buildVaultView();
    return rememberScan(scanApps(vault, { ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl, keyIdSecret }));
  }

  function rememberScan(scanned) {
    scanCache = scanned;
    for (const app of scanCache.apps) {
      const source = scanCache.scanSources.get(app.id);
      if (source) serviceMemory.remember(app, source, app.scopeRevision);
    }
    watchScanSources(scanCache);
    return scanCache;
  }
  const scanEventClients = new Set();
  const inspectService = async (item, signal) => {
    const { scanRegistration, savedSelection } = require('./serviceDiscovery');
    if (item.savedOnly) {
      if (!item.approveSaved) throw Error('service-permission');
      return savedSelection(item.root);
    }
    try { return await scanRegistration(item, identity, signal, { approveCredentials: true, keyIdSecret }); }
    catch (err) {
      signal.throwIfAborted();
      if (!item.approveSaved || path.basename(item.file) !== 'service.json' ||
          err.message !== 'service-unavailable') throw err;
      return savedSelection(item.root);
    }
  };
  const deepScan = createDeepScan({
    inspect: writeProof,
    inspectService,
    scopeRevision: ctx.scopeRevision,
    onUpdate: job => {
      let receipt = null;
      if (job.status !== 'running') receipt = historyStore.append({ kind: 'operation',
        event: { action: 'deep-scan', verdict: job.status === 'failed' ? 'fail' : job.status === 'cancelled' ? 'cancelled' : job.error ? 'partial' : 'success', reason: job.errorReason || job.error || null,
          summary: { completedFiles: job.completedFiles, totalFiles: job.totalFiles, skipped: job.skippedFiles || 0,
            ...(job.service && { ...(job.service.offline ? { savedSelection: true } : { serviceChecked: job.service.credentials === 'verified' }), credentialBlock: job.service.credentialBlock,
              activeKeys: job.service.activeKeys, unmatchedKeys: job.service.unmatchedKeys,
              unroutedKeys: job.service.unroutedKeys, skippedRows: job.service.skippedRows }) } },
        activity: { type: 'scans', action: 'deep-scan', role: 'receipt', actor: 'Cloak', operationId: job.operationId,
          appId: job.appId, appName: scanCache?.apps.find(app => app.id === job.appId)?.name, attention: job.status === 'failed' || Number(job.skippedFiles) > 0 } });
      if (receipt) job.historyEventId = receipt.id;
      sendScanEvent('deep-scan', { job });
      return receipt;
    },
    onComplete: rememberedApp => {
      scanResultCache.invalidate();
      if (rememberedApp) {
        // Finish saving the approved rows even if the dashboard closes before the next GET.
        scanResultCache.get('owner', true, () => withKnownApps(refreshScan()));
      }
      sendScanEvent('scan-changed', { deepScanComplete: true });
    },
  });
  ctx.serviceWriter = require('./serviceWriter').createServiceWriter({ ctx, identity, keyIdSecret, deepScan });
  function sendScanEvent(name, data) {
    const payload = `event: ${name}\ndata: ${JSON.stringify(data)}\n\n`;
    for (const r of scanEventClients) {
      try { r.write(payload); } catch { scanEventClients.delete(r); }
    }
  }
  function broadcastScanChanged() {
    scanResultCache.invalidate(); // every state change drops the cached scan VIEW
    sendScanEvent('scan-changed', {});
  }
  const coreBundle = buildCoreBundle();
  const handleLlmPass = createLlmPassHandler(ctx, { responseByteLimit: PROXY_RESPONSE_LIMIT });
  // audit 2026-11-23: in an isolated run the process env is same-user writable, so the
  // llm lane reads a FILTERED view (setLlmEnvGate) - never the raw process env.
  if (vaultMode === 'isolated') {
    const allowLocal = fs.existsSync(path.join(dir, 'allow-local-upstreams'));
    setLlmEnvGate(() => (allowLocal
      ? { ...process.env }
      : Object.fromEntries(Object.entries(process.env).filter(([k]) =>
        !/^CLOAK_(UPSTREAM_[A-Z]+_URL|ALLOW_LOCAL_UPSTREAMS)$/i.test(k)))));
  } else {
    setLlmEnvGate(null);
  }

  const { allowedPrefixesOf, probePathsFor, probeCredential, computeRouting, inheritSlotUpstream, referenceForValue, inheritFromBackup, urlConflictSkip, cloakOneKey, repointUrlPairing, uncloakOneKey, deleteAppKey } = createAppCloak({ ctx, historyStore, customProviders, resolveUpstreamBinding, assertPublicDestination, instantForget });
  // File stamps alone cannot detect account switches in the running service.
  ctx.refreshDesktop = async (app, providerId, url) => {
    // Desktop may briefly report the previous route while its file watcher reloads.
    for (const wait of [250, 650]) {
      await new Promise(resolve => setTimeout(resolve, wait));
      const view = await deepScan.refreshService(app.id, app.providerLayout.registration, app.scopeRevision);
      if (!view || require('../cloak-core/openCodeOverride').inlineProtocol(view, providerId, url)) return;
    }
  };
  ctx.checkDesktop = async (app, providerId, row) => {
    const layout = app.providerLayout;
    if (!layout?.desktop) return 'service-changed';
    const { checkActivity, scanRegistration } = require('./serviceDiscovery');
    const activity = await checkActivity(() => scanRegistration(layout.registration, identity,
      AbortSignal.timeout(2500), { activityOnly: true }));
    if (activity === 'busy') return 'request-active';
    if (activity !== 'clear') return 'activity-unknown';
    const view = await deepScan.refreshService(app.id, layout.registration, app.scopeRevision);
    if (require('../cloak-core/structureMatch').serviceBlocked(view, providerId)) return 'service-changed';
    if (!row) return view.providerDetails.some(p => p.id === providerId || p.integration === providerId)
      ? 'provider-id-exists' : null;
    const protocol = require('../cloak-core/openCodeOverride').inlineProtocol(view, providerId, row.baseUrl);
    return protocol && protocol === layout.providers.get(providerId)?.declared ? null : 'service-changed';
  };
  function keyRows(scan) {
    return scan.apps.flatMap(app => [...app.configs.flatMap(c => c.keys), ...(app.serviceKeys || [])]
      .filter(k => !k.serviceDuplicate && !k.readOnly).map(k => ({ app, k })));
  }

  function selectTargets(scan, targets, action) {
    const rows = keyRows(scan).filter(({ k }) => k.action === action && k.mask && k.mask !== 'none');
    if (targets === undefined) return rows;
    if (!Array.isArray(targets) || targets.some(id => typeof id !== 'string' || !id)) return null;
    const ids = new Set(targets);
    const selected = rows.filter(({ k }) => ids.has(k.targetId));
    return selected.length === targets.length && new Set(selected.map(({ k }) => k.targetId)).size === targets.length
      ? selected : null;
  }

  function credentialTargetChanged(payload, id) {
    if (!payload || payload.targetId === undefined) {
      const current = scanApps(buildVaultView(), { keyIdSecret, ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl });
      // Unassigned Vault rows have no consumer slot and remain credential-scoped. Any
      // consumer row must provide its exact target, even when the credential is unique.
      return keyRows(current).some(({ k }) => k.credentialId === id && k.targetId);
    }
    if (!payload.targetId || cloakAllBusy) return true;
    const current = scanApps(buildVaultView(), { keyIdSecret, ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl });
    return !keyRows(current).some(({ k }) => k.credentialId === id && k.targetId === payload.targetId && k.canEditCredential);
  }

  function mutationScan(ids) {
    return scanApps(buildVaultView(), { keyIdSecret, values: true, targetApps: new Set(ids),
      ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl });
  }
  const installApps = createInstaller({
    ctx, keyIdSecret, computeRouting, cloakOneKey, queueEncSeeds,
    scan: mutationScan,
  });
  // Internal fixture only. No route, CLI flag or beta action accepts a Vault ID for installation.
  if (demo && options.testDistribution === true && ctx.appScanRoots?.length) {
    ctx.installFromVault = async ({ credentialId, appIds, protocol }) => {
      if (protocol !== undefined && !CLOAK_PROTOCOLS.has(protocol)) throw new Error('unsupported-protocol');
      if (cloakAllBusy) throw new Error('cloak_all_in_progress');
      cloakAllBusy = true;
      try {
        syncSecrets();
        const rec = registry.get(credentialId);
        const value = secretsById.get(credentialId);
        if (!value || !rec?.upstream || rec.status !== 'active' || rec.decoy) throw new Error('credential_unavailable');
        const result = await installApps({ rec, value, appIds, protocol, supplied: rec.upstream.baseUrl });
        refreshScan();
        return result;
      } finally { cloakAllBusy = false; }
    };
  }

  function hostOk(req) {
    const host = req.headers.host;
    if (!host) return false;
    const p = String(ctx.boundPort);
    // F03-7 (audit 2026-11-28): one loopback host, many spellings. normalize before comparing.
    let name = String(host).toLowerCase();
    if (name.endsWith(`:${p}`)) name = name.slice(0, -(p.length + 1));
    if (name.endsWith('.')) name = name.slice(0, -1);
    const isV4Loopback = /^\d{1,3}(\.\d{1,3}){3}$/.test(name)
      && name.split('.').map(Number).join('.') === '127.0.0.1';
    return isV4Loopback || name === 'localhost' || name === '::1' || name === '[::1]' || name === p;
  }

  const brokerTickets = new Map(); 
  const BROKER_TICKET_TTL_MS = 15 * 60 * 1000;
  const BROKER_TICKET_MAX = 64;
  function mintBrokerTicket() {
    const t = Date.now();
    for (const [k, exp] of brokerTickets) if (t > exp) brokerTickets.delete(k);
    while (brokerTickets.size >= BROKER_TICKET_MAX) {
      const oldest = brokerTickets.keys().next().value;
      if (oldest === undefined) break;
      brokerTickets.delete(oldest);
    }
    const ticket = crypto.randomBytes(32).toString('hex');
    brokerTickets.set(ticket, t + BROKER_TICKET_TTL_MS);
    return ticket;
  }
  function brokerTicketValid(ticket) {
    if (typeof ticket !== 'string' || !/^[0-9a-f]{64}$/.test(ticket)) return false;
    const exp = brokerTickets.get(ticket);
    if (exp === undefined) return false;
    if (Date.now() > exp) { brokerTickets.delete(ticket); return false; }
    return true;
  }
  async function handleAdmin(req, res, url) {
    // P3b debug pass 2026-12-04: EVERY admin mutation drops the cached scan VIEW on success —
    // one funnel instead of per-handler calls (delete/rewind/bind/create/cloak-pick/uncloak/
    // forget were all missing and served pre-op rows for up to 12s — debug finding #3).
    // Reads (GET) never invalidate; a failed write (non-2xx) keeps the cache.
    if (req.method !== 'GET' && !['/admin/apps/cloak-pick', '/admin/apps/fix'].includes(url.pathname)) {
      res.on('finish', () => {
        try { if (res.statusCode >= 200 && res.statusCode < 300) scanResultCache.invalidate(); } catch { /* never throw in a listener */ }
      });
    }
    try {
      const scope = authScope(req);
      const perform = () => handleAdminInner(req, res, url);
      return await ((scope === 'admin' || scope === 'page') ? startOperation(historyStore, req, res, url, perform) : perform());
    } catch (e) {
      historyStore.append({ kind: 'internal-error', err: { where: 'handleAdmin', message: String(e?.message || e).slice(0, 200) } });
      throw e;
    }
  }

  let restoringConnections = false;
  async function handleAdminInner(req, res, url) {
    if (url.pathname === updateChannel.route) {
      const msg = verifyUpdate(req.headers);
      if (!msg || req.method !== (msg.state === 'poll' ? 'GET' : 'POST')) {
        return sendJson(res, 403, { error: 'update_only' });
      }
      inlineSeen = Date.now();
      const active = currentUpdate();
      if (msg.state === 'poll') {
        return sendJson(res, 200, msg.reply(active?.state === 'queued' && updateRequest.inline ? active.id : null));
      }
      if (active?.id !== msg.id || !updateRequest.inline ||
          active.state !== (msg.state === 'installing' ? 'queued' : 'installing')) {
        return sendJson(res, 409, { error: 'stale_update' });
      }
      updateRequest.state = msg.state;
      return sendJson(res, 200, msg.reply(active.id));
    }
    const scope = authScope(req);
    req.authScope = scope;
    if (!scope) {
      // security-v2 decoy front door (enforce): an unknown tokenless process gets the fake world instead of an honest 401.
      if (identity.mode === 'enforce' && identity.available()) {
        const ident = req.identity || null;
        if (!ident || !ident.pid) {
          const sock = req.socket;
          if (sock && sock._identityReady) {
            const settled = await Promise.race([
              sock._identityReady.catch(() => null),
              new Promise((r) => setTimeout(() => r(null), 3000)),
            ]);
            req.identity = settled || sock._cloakIdentity || ident;
          }
        }
        // finding 6 (2026-11-20): the door fires only for a caller with NO token; a well-formed stale token keeps the honest 401.
        const presented = presentedToken(req);
        const presentedParsed = presented !== '' && TOKEN_SHAPE.test(presented);
        if (req.identity && req.identity.platform === 'win32' && req.identity.class === 'unknown'
            && !presentedParsed) {
          // the honeypot door is the occupation surface: feed fakes + alarm, never strike here.
          fireDecoyHit('probe', url.pathname);
          return serveDecoyWorld(req, res, url);
        }
      }
      logger.security('admin-unauthorized', { path: url.pathname, method: req.method });
      const staleTok = presentedToken(req);
      if (staleTok && timingSafeEqualStr(staleTok, pageToken)) {
        if (pageTokenExpired()) {
          logger.security('page-token-expired', { path: url.pathname });
          return sendJson(res, 401, {
            error: 'page_token_expired',
            hint: 'The page token expired. Reload the dashboard (or GET /session/page-token) for a fresh one.',
          });
        }
        logger.security('page-token-origin-refused', { path: url.pathname, origin: String(req.headers.origin || '').slice(0, 80) });
        return sendJson(res, 403, {
          error: 'page_token_origin_refused',
          hint: 'The page token is served to this service\u2019s own loopback origin only.',
        });
      }
      return sendJson(res, 401, { error: 'unauthorized' });
    }
    if (req.method === 'POST' && url.pathname === '/admin/apps/restore-connections') {
      if (scope !== 'page' && scope !== 'admin') return sendJson(res, 403, { error: 'admin_only' });
      if (restoringConnections) return sendJson(res, 409, { error: 'restore_in_progress' });
      restoringConnections = true;
      const messages = [];
      try {
        const { prepareRemoval } = require('../../bin/cloak-setup');
        const ok = await prepareRemoval('http://127.0.0.1:' + ctx.boundPort, {
          confirm: () => true,
          out: message => { if (messages.length < 30) messages.push(message); },
        });
        return sendJson(res, ok ? 200 : 409, { ok, messages });
      } finally {
        restoringConnections = false;
      }
    }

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
    // the passphrase factor is REMOVED. reveal = decoy layer, or
    // tray confirm with a one-shot grant.
    if (req.method === 'GET' && url.pathname === '/admin/reveal/state') {
      return sendJson(res, 200, {
        mode: revealMode,
        sessionActive: revealSessionActive,
        shieldConnected: shieldRunningNow(),
        pendingConfirm: !!(pendingConfirmAlive() && pendingConfirm.kind === 'reveal-session'),
      });
    }
    if (req.method === 'GET' && url.pathname === '/admin/confirm/state') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('confirm-state-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Confirm state is a dashboard view.' });
      }
      return sendJson(res, 200, {
        pending: pendingConfirmAlive() ? { kind: pendingConfirm.kind, label: pendingConfirm.label || null } : null,
        grantKind: confirmGrant && confirmGrantValid(confirmGrant.kind, confirmGrant.params) ? confirmGrant.kind : null,
      });
    }
    if (req.method === 'POST' && url.pathname === '/admin/confirm/ack') {
      // SHIELD ONLY (P2 closed): the keyboard-verified tray dialog reports the human's answer.
      if (scope !== 'shield') {
        logger.security('confirm-ack-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only', hint: 'Confirmations are granted only through the Cloak Shield tray dialog.' });
      }
      // 4.5: the token is a readable file, not an identity. the ack must come from the pinned process.
      const ackIdentity = await confirmAckPeerVerdict(req);
      if (!ackIdentity.ok) {
        logger.security('confirm-ack-identity-denied', {
          reason: ackIdentity.reason, pid: ackIdentity.pid, pinned: ackIdentity.pinned,
        });
        return sendJson(res, 403, {
          error: ackIdentity.error,
          hint: 'Confirmations are granted by the Cloak Shield process itself, not by a token holder.',
        });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof payload?.granted !== 'boolean' || typeof payload?.reqId !== 'string') return sendJson(res, 400, { error: 'invalid_ack' });
      if (pendingConfirmAlive() && pendingConfirm.reqId === payload.reqId) {
        const kind = pendingConfirm.kind;
        if (payload.granted) {
          confirmGrant = { kind, params: pendingConfirm.params, expiresAt: Date.now() + CONFIRM_GRANT_MS };
          logger.security('confirm-granted', { kind });
          if (kind === 'reveal-session') {
            revealSessionActive = true;
            historyStore.append({ kind: 'event', event: { action: 'reveal-session', subject: 'tray confirm', verdict: 'granted', reason: revealMode } });
          }
        } else {
          logger.security('confirm-denied', { kind });
        }
        pendingConfirm = null;
        const confirmIdx = shieldCommandQueue.findIndex((c) => c.reqId === payload.reqId);
        if (confirmIdx >= 0) { shieldCommandQueue.splice(confirmIdx, 1); persistShieldCommand(); }
      }
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && url.pathname === '/admin/reveal/dialog/challenge') {
      if (systemCardMode) { await settleKeySeekIdentity(req); strikeKeySeeker(req, 'retired-route-probe'); return sendJson(res, 404, { error: 'route_retired', hint: 'Dialog challenges are issued by the SYSTEM attest lane.' }); }
      if (scope !== 'shield') {
        logger.security('reveal-dialog-challenge-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only', hint: 'Dialog challenges are issued only to the Cloak Shield.' });
      }
      const cb = await readBody(req, JSON_BODY_LIMIT);
      if (!cb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let cp;
      try { cp = JSON.parse(cb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof cp?.credId !== 'string' || !/^cred_[0-9a-f]{24}$/.test(cp.credId)) {
        return sendJson(res, 400, { error: 'invalid_challenge_request' });
      }
      const challenge = crypto.randomBytes(16).toString('hex');
      const asker = await peerIdentity(req, { fresh: true });
      dialogProofState.challenges.set(challenge, {
        credId: cp.credId, pid: asker && asker.pid ? asker.pid : null, expiresAt: Date.now() + ATTESTATION_TTL_MS,
      });
      return sendJson(res, 200, { ok: true, challenge });
    }
    if (req.method === 'POST' && url.pathname === '/admin/reveal/dialog/ack') {
      if (systemCardMode) { await settleKeySeekIdentity(req); strikeKeySeeker(req, 'retired-route-probe'); return sendJson(res, 404, { error: 'route_retired', hint: 'Dialog approvals are reported by the SYSTEM card over the attest pipe.' }); }
      if (scope !== 'shield') {
        logger.security('reveal-dialog-ack-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only', hint: 'Only the Cloak Shield reports a completed confirm card.' });
      }
      const db = await readBody(req, JSON_BODY_LIMIT);
      if (!db.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let dp;
      try { dp = JSON.parse(db.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof dp?.credId !== 'string' || !/^cred_[0-9a-f]{24}$/.test(dp.credId) ||
          typeof dp?.granted !== 'boolean' ||
          (dp.granted && (typeof dp?.proof !== 'string' || !/^[0-9a-f]{32}$/.test(dp.proof)))) {
        return sendJson(res, 400, { error: 'invalid_dialog_ack' });
      }
      if (dp.granted) {
        const ch = dialogProofState.challenges.get(dp.proof);
        if (!ch || ch.credId !== dp.credId || Date.now() > ch.expiresAt || dialogProofState.usedProofs.has(dp.proof)) {
          if (ch) dialogProofState.challenges.delete(dp.proof);
          logger.security('reveal-dialog-proof-denied', { id: dp.credId.slice(0, 12) });
          return sendJson(res, 403, { error: 'dialog_proof_invalid', hint: 'The confirm card did not return a valid physical proof for this request.' });
        }
        const ackPeer = await peerIdentity(req, { fresh: true });
        const verdict = await ackPeerVerdict(ackPeer, ch);
        if (!verdict.ok) {
          dialogProofState.challenges.delete(dp.proof);
          logger.security('reveal-dialog-identity-denied', {
            id: dp.credId.slice(0, 12), reason: verdict.reason, pid: ackPeer && ackPeer.pid,
          });
          return sendJson(res, 403, {
            error: verdict.error,
            // R2 (verification round): ackPeerVerdict already explains THIS refusal
            // (`broker-free-at-boot` needs a different action from `broker-owned-elsewhere`),
            // and the fixed string threw that away, so the one failure the user can fix
            // themselves arrived as a generic "not by a token holder".
            hint: verdict.hint || 'Dialog approvals are reported by the Cloak Shield process itself, not by a token holder.',
          });
        }
        dialogProofState.challenges.delete(dp.proof);
        pruneExpired(dialogProofState.usedProofs, (at) => at);
        dialogProofState.usedProofs.set(dp.proof, Date.now() + ATTESTATION_TTL_MS);
        dialogProofState.approvals.set(dp.credId, { expiresAt: Date.now() + ATTESTATION_TTL_MS });
        logger.security('reveal-dialog-approved', { id: dp.credId.slice(0, 12) });
      } else {
        dialogProofState.approvals.delete(dp.credId);
        attestations.delete(dp.credId);
      }
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && url.pathname === '/admin/reveal/grant') {
      if (systemCardMode) { await settleKeySeekIdentity(req); strikeKeySeeker(req, 'retired-route-probe'); return sendJson(res, 404, { error: 'route_retired', hint: 'Reveal grants are minted by the SYSTEM attest lane.' }); }
      if (scope !== 'shield') {
        logger.security('reveal-grant-denied', { scope, viaPipe: !!req.viaPipe });
        return sendJson(res, 403, { error: 'shield_only', hint: 'Reveal grants are issued by the Cloak Shield after the tray confirmation.' });
      }
      if (req.viaPipe) {
        logger.security('reveal-grant-identity-denied', { reason: 'pipe-mint-retired' });
        return sendJson(res, 403, { error: 'mint_requires_verified_process', hint: 'Grant minting is kernel-verified: the Shield mints over the service API from its own process.' });
      }
      if (req.socket) {
        const ident = await identity.resolve(req.socket.remoteAddress, req.socket.remotePort, req.socket.localAddress, req.socket.localPort, { fresh: true });
        if (ident && ident.pid && ident.brokerPid && ident.pid !== ident.brokerPid) {
          const role = await identity.processRole(ident.pid);
          identity.strike(ident.pid, (role && role.image) || ident.image || null, 'grant-mint-identity');
        }
      }
      const gb = await readBody(req, JSON_BODY_LIMIT);
      if (!gb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let gp;
      try { gp = JSON.parse(gb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof gp?.grant !== 'string' || !/^[0-9a-f]{32}$/.test(gp.grant) ||
          typeof gp?.credId !== 'string' || !/^cred_[0-9a-f]{24}$/.test(gp.credId)) {
        return sendJson(res, 400, { error: 'invalid_grant' });
      }
      const approval = dialogProofState.approvals.get(gp.credId);
      if (!approval || Date.now() > approval.expiresAt) {
        if (approval) dialogProofState.approvals.delete(gp.credId);
        logger.security('reveal-grant-denied', { reason: 'no-dialog-approval', id: gp.credId.slice(0, 12) });
        return sendJson(res, 403, { error: 'mint_requires_dialog', hint: 'Grant minting requires a completed Cloak Shield confirm card for this credential.' });
      }
      dialogProofState.approvals.delete(gp.credId);
      if (!mintRevealFor(gp.credId, gp.grant)) return sendJson(res, 400, { error: 'invalid_grant' });
      return sendJson(res, 200, { ok: true, attestation: attestations.get(gp.credId).nonce });
    }

    if (req.method === 'POST' && url.pathname === '/admin/reveal/confirm/start') {
      if (!systemCardMode) return sendJson(res, 404, { error: 'route_retired' });
      if (!req.viaPipe || scope !== 'shield') {
        logger.security('confirm-start-denied', { scope, viaPipe: !!req.viaPipe });
        return sendJson(res, 403, { error: 'pipe_shield_only', hint: 'Confirm cards start only from the Shield over the verified secret pipe.' });
      }
      if (!ctx.attestLane || !ctx.attestLane.verified) {
        logger.security('confirm-start-denied', { reason: 'attest-lane-unverified' });
        return sendJson(res, 503, { error: 'attest_unavailable', hint: 'The SYSTEM attest lane did not verify its DACL.' });
      }
      const sb = await readBody(req, JSON_BODY_LIMIT);
      if (!sb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let sp;
      try { sp = JSON.parse(sb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof sp?.credId !== 'string' || !/^cred_[0-9a-f]{24}$/.test(sp.credId) ||
          typeof sp?.grant !== 'string' || !/^[0-9a-f]{32}$/.test(sp.grant)) {
        return sendJson(res, 400, { error: 'invalid_confirm_request' });
      }
      for (const [key, pc] of pendingConfirms) {
        if (pc.credId === sp.credId && !pc.consumed && Date.now() <= pc.expiresAt) {
          return sendJson(res, 503, { error: 'confirm_busy' });
        }
        if (Date.now() > pc.expiresAt) { pendingConfirms.delete(key); }
      }
      const secret = crypto.randomBytes(16).toString('hex');
      const pending = { credId: sp.credId, secret, grant: sp.grant, expiresAt: Date.now() + CONFIRM_CARD_TTL_MS, consumed: false };
      pendingConfirms.set(secret, pending);
      const approved = await new Promise((resolve) => {
        const timer = setTimeout(() => {
          confirmWaiters.delete(secret);
          pendingConfirms.delete(secret);
          logger.security('confirm-card-timeout', { id: sp.credId.slice(0, 12) });
          resolve(false);
        }, CONFIRM_CARD_TTL_MS);
        timer.unref?.();
        confirmWaiters.set(secret, { resolve, timer });
        Promise.resolve().then(() => systemCardLauncher({
          psExe: `${process.env.SystemRoot || 'C:\\Windows'}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`,
          cardScript: path.join(__dirname, '..', 'shield', 'helper.ps1'),
          secret, credId: sp.credId, grant: sp.grant,
          attestPipe: ctx.attestLane.pipeName,
          theme: sp.theme === 'light' ? 'light' : 'dark',
          log: logger,
        })).catch((e) => {
          logger.security('confirm-card-launch-failed', { error: String(e && e.message || e).slice(0, 200) });
          pending.consumed = true;
          pendingConfirms.delete(secret);
          const w = confirmWaiters.get(secret);
          if (w) { clearTimeout(w.timer); confirmWaiters.delete(secret); w.resolve(false); }
        });
      });
      return sendJson(res, 200, { ok: true, approved });
    }
    if (req.method === 'POST' && url.pathname === '/admin/broker/verify') {
      if (!req.viaPipe || scope !== 'shield') {
        logger.security('broker-ticket-verify-denied', { scope, viaPipe: !!req.viaPipe });
        return sendJson(res, 403, { error: 'pipe_shield_only' });
      }
      const tb = await readBody(req, JSON_BODY_LIMIT);
      if (!tb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let tp;
      try { tp = JSON.parse(tb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (brokerTicketValid(tp?.ticket)) return sendJson(res, 200, { ok: true });
      logger.security('broker-ticket-rejected', {});
      return sendJson(res, 403, { error: 'ticket_invalid' });
    }
    if (req.method === 'POST' && url.pathname === '/admin/reveal/mode') {
      if (scope !== 'admin' && scope !== 'page' && scope !== 'shield') {
        logger.security('reveal-mode-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Switching the reveal protection is an owner action — the Cloak Shield tray menu (Reveal protection) or the admin link.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const mode = payload?.mode;
      if (mode !== 'decoy' && mode !== 'tray') return sendJson(res, 400, { error: 'invalid_mode', hint: "mode must be 'decoy' or 'tray'" });
      if (scope === 'page' && !consumeConfirmGrant('reveal-mode', { mode })) {
        issueConfirm('reveal-mode', { mode }, `Allow switching reveal protection to ${mode}?`);
        return sendJson(res, 202, { status: 'pending', pending: true, detail: 'Confirm at the Cloak Shield tray dialog (Enter = allow), then try again.' });
      }
      revealMode = mode;
      revealSessionActive = false; // a mode switch re-arms the human gate
      try {
        fs.writeFileSync(revealModePath, JSON.stringify({ mode, switchedAt: new Date().toISOString() }), { mode: 0o600 });
      } catch {  }
      logger.security('reveal-mode-switched', { mode });
      historyStore.append({ kind: 'event', event: { action: 'reveal-mode', subject: mode, verdict: 'success', reason: null } });
      return sendJson(res, 200, { ok: true, mode: revealMode });
    }
    if (req.method === 'POST' && url.pathname === '/admin/reveal/session/start') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('reveal-session-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The reveal session is a dashboard flow.' });
      }
      if (revealMode !== 'tray') {
        return sendJson(res, 400, { error: 'not_tray_mode', hint: 'The once-per-session confirm only applies in tray mode; decoy mode needs no confirm.' });
      }
      if (!shieldRunningNow()) {
        return sendJson(res, 409, { error: 'shield_not_running', hint: 'Tray-confirm reveal needs the Cloak Shield running. Start the Shield, or switch the reveal protection to decoy mode in the Cloak Shield tray menu (Reveal protection).' });
      }
      if (!pendingConfirmAlive() || pendingConfirm.kind !== 'reveal-session') issueConfirm('reveal-session', {}, 'Allow key reveals for this session?');
      return sendJson(res, 200, { ok: true, pending: true });
    }
    const revealMatch = /^\/admin\/credentials\/(cred_[0-9a-f]{24})\/reveal$/.exec(url.pathname);
    if (req.method === 'POST' && revealMatch) {
      if (scope === 'mcp') {
        logger.security('reveal-denied', { scope, reason: 'mcp-scope' });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The MCP scope is metadata-only — reveal is a dashboard action.' });
      }
      const id = revealMatch[1];
      const revealCaller = await callerKey(req);
      const perCred = revealTake(`${id}:${scope}:${revealCaller}`, 5);
      if (!perCred.allowed) {
        logger.security('reveal-rate-limited', { id: id.slice(0, 12), scope, caller: revealCaller, bucket: 'credential' });
        return sendJson(res, 429, { error: 'reveal_rate_limited', retryAfterMs: perCred.retryAfterMs });
      }
      const perPass = revealTake(`pass:${revealCaller}`, REVEAL_PASS_MAX);
      if (!perPass.allowed) {
        logger.security('reveal-rate-limited', { scope, caller: revealCaller, bucket: 'pass', count: perPass.count });
        return sendJson(res, 429, {
          error: 'reveal_rate_limited',
          retryAfterMs: perPass.retryAfterMs,
          hint: 'this caller has revealed more credentials in five minutes than the pass meter allows',
        });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      let rec = null;
      try { rec = registry.get(id); } catch {  }
      if (rec && rec.decoy) fireDecoyHit('reveal', id);
      // protection core step 4: a real key
      // never crosses TCP to page/shield scopes. over the pipe it needs BOTH the client grant
      // AND the service-issued attestation for this id. fail closed: an unknown record gets
      // the same gate; a null record never becomes a free reveal.
      const realKey = !rec || !rec.decoy;
      // protect the real key without friction. in DECOY mode the
      // decoy layer IS the protection; seeing a registered key from the dashboard is a plain
      // token-gated click. everything a thief looks like keeps the broker gate: a presented
      // grant (replay shape), an orphan with no record, every shield-scope pull.
      const ownerDirect = revealMode === 'decoy' && scope === 'page' && rec && !rec.decoy &&
        typeof payload?.grant !== 'string';
      if (realKey && !ownerDirect && (scope === 'page' || scope === 'shield') &&
          !(req.viaPipe && typeof payload?.grant === 'string' &&
            consumeAttestation(id) && consumeRevealGrant(payload.grant, id))) {
        if (typeof payload?.grant === 'string' && !req.viaPipe) {
          await settleKeySeekIdentity(req);
          noteKeySeek(req, 'reveal-probe');
        }
        logger.security('reveal-needs-broker', { id: id.slice(0, 12), scope });
        return sendJson(res, 403, { error: 'reveal_needs_broker', hint: 'In tray mode real keys are revealed by the Cloak Shield broker - the tray will ask once (click Confirm), then the key appears. Switch Reveal protection to decoy mode for click-and-see.' });
      }
      syncSecrets();
      let value;
      try {
        value = store.get(id);
      } catch (e) {
        if (/secret-not-found/.test(String(e?.message || ''))) {
          logger.security('reveal-not-found', { id: id.slice(0, 12) });
          return sendJson(res, 404, { error: 'not_found' });
        }
        logger.security('reveal-store-failed', { id: id.slice(0, 12) });
        return sendJson(res, 500, { error: 'store_unavailable' });
      }
      logger.security('reveal-granted', { id: id.slice(0, 12), mode: revealMode, decoy: rec ? rec.decoy === true : false });
      return sendJson(res, 200, { value });
    }
    // ---- Decoys (owner design 2026-11-13; ROADMAP Phase 8) ----------------------------------
    // plant:  {providers?: string[], count?: number} -> fake tokens into the vault.
    // rotate: retire every decoy (its VALUE stays a raw-key tripwire for this boot) and
    //         plant a fresh batch. These endpoints are owner-facing; agent-facing decoy
    //         behavior stays normal by design (the proxy/swap/reveal decoy checks).
    if (req.method === 'POST' && url.pathname === '/admin/decoys/plant') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('decoys-plant-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Planting decoys is an owner action — the admin link.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const plantParams = { providers: payload?.providers ?? null, count: payload?.count ?? null };
      if (scope !== 'admin' && !consumeConfirmGrant('decoys-plant', plantParams)) {
        issueConfirm('decoys-plant', plantParams, 'Allow planting new decoy fake tokens?');
        return sendJson(res, 202, { status: 'pending', pending: true, detail: 'Confirm at the Cloak Shield tray dialog (Enter = allow), then try again.' });
      }
      const current = registry.list().filter((r) => r.decoy).length;
      if (current >= 20) {
        return sendJson(res, 409, { error: 'decoy_cap_reached', hint: '20 decoys max - rotate instead (POST /admin/decoys/rotate).' });
      }
      const planted = plantDecoys(payload?.providers, payload?.count);
      return sendJson(res, 200, { ok: true, planted });
    }
    if (req.method === 'POST' && url.pathname === '/admin/decoys/rotate') {
      if (scope !== 'admin' && scope !== 'shield') {
        if (scope !== 'page') {
          logger.security('decoys-rotate-denied', { scope });
          return sendJson(res, 403, { error: 'admin_only', hint: 'Rotating decoys is an owner action — the Cloak Shield tray menu (Reveal protection) or the admin link.' });
        }
        if (!consumeConfirmGrant('decoys-rotate', {})) {
          issueConfirm('decoys-rotate', {}, 'Allow rotating the decoy fake tokens?');
          return sendJson(res, 202, { status: 'pending', pending: true, detail: 'Confirm at the Cloak Shield tray dialog (Enter = allow), then try again.' });
        }
      }
      syncSecrets();
      let retired = 0;
      for (const rec of registry.list()) {
        if (!rec.decoy) continue;
        try {
          const v = store.get(rec.id);
          if (typeof v === 'string') { retiredDecoyValues.add(v); redactor.unregister(v); }
        } catch {  }
        try { store.remove(rec.id); } catch {  }
        registry.remove(rec.id);
        secretsById.delete(rec.id);
        retired++;
      }
      const planted = plantDecoys(null, null);
      historyStore.append({ kind: 'event', event: { action: 'decoy-rotate', subject: `${retired} retired, ${planted.length} planted`, verdict: 'success', reason: null } });
      return sendJson(res, 200, { ok: true, retired, planted: planted.length });
    }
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
    if (req.method === 'GET' && url.pathname === '/admin/history') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('history-read-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'History is a dashboard view.' });
      }
      const limitRaw = Number(url.searchParams.get('limit'));
      const limit = Number.isInteger(limitRaw) && limitRaw > 0 ? Math.min(limitRaw, 1000) : 200;
      const includeAll = url.searchParams.get('all') === '1';
      const result = historyStore.query({ limit, includeAll, type: url.searchParams.get('type') || undefined,
        before: url.searchParams.get('before') || undefined, eventId: url.searchParams.get('eventId') || undefined });
      if (result.error) return sendJson(res, result.error === 'history_cursor_unavailable' ? 409 : 400, { error: result.error });
      logger.event('history-read', { count: result.events.length, includeAll });
      return sendJson(res, 200, result);
    }
    if (req.method === 'POST' && url.pathname === '/admin/mcp/install') {
      if (scope !== 'mcp') return sendJson(res, 403, { error: 'mcp_only' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const rawField = Object.keys(payload || {}).some(key => /^(?:value|secret|token|api[_-]?key|credential(?:value|secret)?|plaintext)$/i.test(key));
      if (rawField) return sendJson(res, 400, { error: 'raw-secret-not-accepted' });
      const selectedScope = mcpScopeFor(payload);
      if (selectedScope.error) return sendJson(res, 403, { error: selectedScope.error });
      const { scope: handoff, apps } = selectedScope.value;
      if (payload.references !== undefined && (typeof payload.references !== 'object' || Array.isArray(payload.references))) {
        return sendJson(res, 400, { error: 'invalid-references' });
      }
      const referenceByApp = {};
      for (const app of apps) {
        const suppliedReference = payload.references?.[app.id];
        if (suppliedReference !== undefined && !isReference(suppliedReference)) return sendJson(res, 400, { error: 'raw-secret-not-accepted' });
        if (suppliedReference !== undefined && suppliedReference !== app.reference) return sendJson(res, 403, { error: 'approval-scope' });
        referenceByApp[app.id] = app.reference;
      }
      syncSecrets();
      const rec = registry.get(handoff.credentialId);
      const value = secretsById.get(handoff.credentialId);
      if (!rec || !value || rec.status !== 'active' || rec.decoy) return sendJson(res, 409, { error: 'credential-unavailable' });
      let result;
      try {
        result = await installApps({ rec, value, supplied: handoff.upstreamUrl, wantedName: handoff.providerName,
          protocol: handoff.protocol, modelId: handoff.modelId, appIds: apps.map(app => app.id), referenceByApp });
      } catch {
        return sendJson(res, 500, { error: 'integration-failed' });
      }
      refreshScan();
      const safeResults = (result.results || []).map(row => ({
        app: row.app, appName: row.appName, status: row.status, error: row.error, detail: row.detail,
        reference: row.reference || referenceByApp[row.app], verified: row.verified === true,
        protocol: row.protocol || handoff.protocol, connectionStatus: row.connectionStatus,
      }));
      return sendJson(res, 200, { ok: true, handoffId: handoff.handoffId, results: safeResults,
        summary: { success: safeResults.filter(row => ['inserted', 'cloaked', 'already-cloaked'].includes(row.status)).length,
          skipped: safeResults.filter(row => row.status === 'skipped').length,
          failed: safeResults.filter(row => row.status === 'failed').length } });
    }
    if (req.method === 'POST' && url.pathname === '/admin/mcp/verify') {
      if (scope !== 'mcp') return sendJson(res, 403, { error: 'mcp_only' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const selectedScope = mcpScopeFor(payload);
      if (selectedScope.error) return sendJson(res, 403, { error: selectedScope.error });
      const { scope: handoff, apps } = selectedScope.value;
      if (payload.probe !== undefined && typeof payload.probe !== 'boolean') return sendJson(res, 400, { error: 'invalid-probe-flag' });
      const scan = scanApps(buildVaultView(), { ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl, keyIdSecret, values: true });
      const results = [];
      for (const approvedApp of apps) {
        const scanned = scan.apps.find(app => app.id === approvedApp.id);
        const keys = (scanned?.configs || []).flatMap(config => config.keys || []).filter(key => key.reference === approvedApp.reference);
        const key = keys.length === 1 ? keys[0] : null;
        const installed = !!key && !key.disconnected && key.credentialId === handoff.credentialId;
        const verified = installed && key.status === 'cloaked' && sameEndpoint(key.baseUrl, handoff.proxyUrl)
          && (!approvedApp.modelId || key.observedModel === approvedApp.modelId)
          && (approvedApp.protocol === 'auto' || key.apiProtocol === approvedApp.protocol);
        const row = {
          app: approvedApp.id, appName: scanned?.name || approvedApp.name, reference: approvedApp.reference,
          installed, verified, status: key?.disconnected ? 'disconnected' : key?.status || 'missing',
          protocol: key?.apiProtocol || null, modelId: verified ? key.observedModel : null,
          proxyUrl: installed && sameEndpoint(key.baseUrl, handoff.proxyUrl) ? handoff.proxyUrl : null,
        };
        if (payload.probe === true && verified) {
          const record = registry.get(key.credentialId);
          if (record) {
            try {
              const probeProtocol = row.protocol === 'auto' ? undefined : row.protocol;
              const probe = await probeCredential({ ...record, reference: approvedApp.reference }, { rateLimited: false, protocol: probeProtocol });
              row.probe = { verdict: probe?.verdict || 'unknown', status: probe?.status || 0, authVerdict: probe?.authVerdict || 'unknown' };
            } catch { row.probe = { verdict: 'unavailable', status: 0, authVerdict: 'unknown' }; }
          } else row.probe = { verdict: 'unavailable', status: 0, authVerdict: 'unknown' };
        }
        results.push(row);
      }
      return sendJson(res, 200, { ok: true, handoffId: handoff.handoffId, results,
        summary: { verified: results.filter(row => row.verified).length, missing: results.filter(row => !row.installed).length } });
    }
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
    // ---- §9 wake-on-change stream: one 'scan-changed' event when the watched roots
    // change. EventSource cannot send headers, so the token may ride the query string.
    if (req.method === 'GET' && url.pathname === '/admin/apps/scan-events') {
      const raw = (/^Bearer\s+(.+)$/.exec(req.headers['authorization'] || '') || [])[1] || url.searchParams.get('token') || '';
      const esPageOk = raw && timingSafeEqualStr(raw, pageToken) && !pageTokenExpired() && pageOriginOk(req);
      const esScope = raw && timingSafeEqualStr(raw, adminToken) ? 'admin'
        : (esPageOk ? 'page' : null);
      if (!esScope) {
        logger.security('scan-events-denied', {});
        return sendJson(res, 401, { error: 'unauthorized' });
      }
      // F01-5 (audit 2026-11-28): this route writes its own head; no shared wrapper.
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
        'referrer-policy': 'no-referrer',
      });
      res.write('retry: 4000\n\n');
      res.write('event: hello\ndata: {}\n\n');
      scanEventClients.add(res);
      const ka = setInterval(() => { try { res.write(': keep-alive\n\n'); } catch {  } }, 25000);
      if (ka.unref) ka.unref();
      req.on('close', () => { clearInterval(ka); scanEventClients.delete(res); });
      return true; 
    }
    if (url.pathname === '/admin/apps/deep-scan' && ['GET', 'POST', 'DELETE'].includes(req.method)) {
      if (scope !== 'admin' && scope !== 'page') return sendJson(res, 403, { error: 'admin_only' });
      if (req.method === 'GET') return sendJson(res, 200, { jobs: deepScan.list() });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let appId, approveService, approveSaved, rememberService;
      try { ({ appId, approveService, approveSaved, rememberService } = JSON.parse(rb.buffer.toString('utf8'))); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof appId !== 'string' || !/^[a-z0-9-]{1,64}$/.test(appId)) return sendJson(res, 400, { error: 'invalid_target' });
      if (req.method === 'DELETE') {
        const job = deepScan.cancel(appId);
        return sendJson(res, job ? 200 : 404, job ? { job } : { error: 'scan-not-found' });
      }
      const current = deepScan.list().find(job => job.appId === appId && job.status === 'running');
      if (current) return sendJson(res, 202, { job: current });
      const app = scanCache?.apps.find(app => app.id === appId && app.deepScanAvailable);
      if (!app) return sendJson(res, 409, { error: 'no-approved-deep-files' });
      let source = scanCache.scanSources.get(appId);
      if (source.registrations && (approveService !== true || source.registrations.length !== 1)) {
        return sendJson(res, 409, { error: 'service-approval-required' });
      }
      const previous = source.registrations?.[0];
      if (previous && (previous.savedOnly || currentFileStamp(previous.file) !== previous.stamp)) {
        const fresh = scanApps(buildVaultView(), { ...scanRootsFor('owner'), keyIdSecret,
          targetApps: new Set([appId]), proxyUrl: ctx.proxyBaseUrl });
        source = fresh.scanSources.get(appId);
        if (source?.registrations?.length !== 1 || source.registrations[0].root !== previous.root) {
          return sendJson(res, 409, { error: 'service-approval-required' });
        }
      }
      const result = deepScan.start(appId, source.deepFiles.values(), app.scopeRevision,
        source.registrations && { ...source.registrations[0], approveSaved: approveSaved === true, rememberService: rememberService === true });
      return sendJson(res, result.job ? 202 : 409, result);
    }
// ---- P3 App Matrix: AI tool inventory scan (client-token safe: masks only) ------------------
    if (req.method === 'GET' && url.pathname === '/admin/apps/scan') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-scan-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The App Matrix is a dashboard surface.' });
      }
      const wantAll = url.searchParams.get('profiles') === 'all';
      if (wantAll && scope !== 'admin') {
        logger.security('apps-scan-all-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The all-profiles sweep is admin-only; the page token scans the owner profile.' });
      }
      const force = url.searchParams.get('force') === '1';
      if (force && !wantAll) await deepScan.refreshApproved();
      let quickScan = null;
      if (!wantAll && url.searchParams.get('uninstall') !== '1') {
        quickScan = await scanResultCache.getAsync('owner', force, async isCurrent => {
          const scopeRevision = ctx.scopeRevision();
          const records = registry.records;
          const scanned = await scanApps(buildVaultView(),
            { ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl, keyIdSecret },
            () => isCurrent() && records === registry.records && scopeRevision === ctx.scopeRevision());
          if (!scanned || !isCurrent() || records !== registry.records || scopeRevision !== ctx.scopeRevision()) return null;
          return withKnownApps(rememberScan(scanned));
        });
      }
      const cached = quickScan || scanResultCache.get(wantAll ? 'all' : 'owner', force, () => withKnownApps(wantAll
        ? scanApps(buildVaultView(), { ...scanRootsFor('all'), proxyUrl: ctx.proxyBaseUrl, keyIdSecret, ownerProfile: ownerContext.ownerProfile })
        : refreshScan()));
      let scan = cached.value;
      if (!wantAll && !cached.hit && scanCache) {
        const current = scanCache;
        let restored = false;
        for (const app of current.apps) {
          const source = current.scanSources.get(app.id);
          if (!source || app.needsApproval || source.discovery?.credentials === 'verified' ||
              !serviceMemory.lookup(app.id, source, app.scopeRevision)) continue;
          if (await deepScan.resume(app.id, source.registrations[0], app.scopeRevision)) restored = true;
        }
        if (restored) {
          scanResultCache.invalidate();
          scan = scanResultCache.get('owner', true, () => withKnownApps(refreshScan())).value;
        }
      }
      logger.event('apps-scan', { apps: scan.summary.apps, raw: scan.summary.raw, cloaked: scan.summary.cloaked, profiles: wantAll ? 'all' : 'owner', cache: cached.hit ? 'hit' : 'miss' });
      res.setHeader('x-cloak-scan-cache', cached.hit ? 'hit' : 'miss');
      const view = scanWithConnections(scan);
      if (force && !wantAll && url.searchParams.get('uninstall') === '1') {
        const visible = new Set(keyRows(scan).filter(({ k }) => k.kind === 'ref').map(({ k }) => k.bindingId));
        const missing = new Set();
        for (const row of registry.list()) {
          if (row.status !== 'active') continue;
          for (const binding of registry.get(row.id)?.bindings || []) {
            if (!visible.has(binding.id)) missing.add(binding.appId || 'unknown');
          }
        }
        view.unresolvedApps = [...missing];
      }
      return sendJson(res, 200, { ...view, proxyUrl: ctx.proxyBaseUrl, deepScanJobs: deepScan.list() });
    }
    // ---- D8 stage 3: surface manifest enrollment (owner gate admin/page) ----------------
    if ((req.method === 'GET' && url.pathname === '/admin/surface')
      || (req.method === 'POST' && (url.pathname === '/admin/surface/enroll' || url.pathname === '/admin/surface/revoke'))) {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('surface-manifest-denied', { scope, path: url.pathname });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Surface enrollment is an owner action.' });
      }
      const manifestPath = path.join(dir, SURFACE_FILENAME);
      const sealKey = store.deriveKey(SEAL_LABEL);
      if (req.method === 'GET') {
        const view = readSurfaceManifest({ manifestPath, key: sealKey });
        logger.event('surface-manifest-read', { entries: view.entries.length, refusals: view.refusals.length, seal: view.seal });
        return sendJson(res, 200, { ok: true, mode: options.vaultMode || process.env.CLOAK_VAULT_MODE || 'inline', path: manifestPath, ...view });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const app = payload && typeof payload.app === 'string' ? payload.app : '';
      if (url.pathname === '/admin/surface/enroll') {
        const from = payload && typeof payload.from === 'string' ? payload.from : '';
        const entries = payload && Array.isArray(payload.entries) ? payload.entries : [];
        if (!from) return sendJson(res, 400, { error: 'invalid_source' });
        try {
          const out = enrollSurface({ manifestPath, app, from, entries, key: sealKey });
          logger.event('surface-manifest-enroll', { app, entries: out.entries.length, replacedInvalid: out.replacedInvalid });
          scanResultCache.invalidate();
          return sendJson(res, 200, { ok: true, ...out });
        } catch (e) {
          const reason = String(e && e.message || e);
          return sendJson(res, 400, { error: reason.split(':')[0], reason });
        }
      }
      try {
        const out = revokeSurface({ manifestPath, app, key: sealKey, history: historyStore });
        logger.event('surface-manifest-revoke', { app, removed: out.removed });
        if (out.removed > 0) scanResultCache.invalidate();
        return sendJson(res, 200, { ok: true, ...out });
      } catch (e) {
        const reason = String(e && e.message || e);
        return sendJson(res, reason.startsWith('manifest-seal-invalid') ? 409 : 400, { error: reason.split(':')[0], reason });
      }
    }
    if (req.method === 'POST' && url.pathname === '/admin/shield/enc-seed') {
      if (demo) return sendJson(res, 404, { error: 'not_found' });
      if (scope !== 'shield') {
        logger.security('enc-seed-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only', hint: 'Only the Cloak Shield may seed the encrypted-store key.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const homeRaw = String(payload && payload.home || '');
      const home = path.resolve(homeRaw);
      const roots = scanRootsFor('owner').roots || [];
      let isDir = false;
      try { isDir = fs.statSync(home).isDirectory(); } catch { isDir = false; }
      const underRoot = isDir && roots.some(r => {
        const rr = path.resolve(r).toLowerCase();
        const hh = home.toLowerCase();
        return hh === rr || hh.startsWith(rr + path.sep);
      });
      let key = null;
      try { key = Buffer.from(String(payload && payload.keyB64 || ''), 'base64'); } catch { key = null; }
      if (!underRoot || !key || key.length !== 32) {
        logger.security('enc-seed-rejected', { underRoot });
        return sendJson(res, 400, { error: 'invalid_seed' });
      }
      let opened = false;
      try {
        const accountsDir = path.join(home, 'accounts');
        for (const acct of fs.readdirSync(accountsDir)) {
          const f = path.join(accountsDir, acct, 'third-party-providers.enc');
          if (!fs.existsSync(f)) continue;
          if (encChromiumDecrypt(fs.readFileSync(f), key)) { opened = true; break; }
        }
      } catch { opened = false; }
      if (!opened) {
        logger.security('enc-seed-rejected', { reason: 'key-does-not-open-store' });
        return sendJson(res, 400, { error: 'key_does_not_open_store' });
      }
      try {
        const cachePath = encKeyCachePath(home);
        fs.writeFileSync(cachePath, wrapBackup(key.toString('base64'), cachePath));
        logger.event('enc-seed-cached', { home: path.basename(home) });
        return sendJson(res, 200, { ok: true });
      } catch (e) {
        return sendJson(res, 500, { error: 'cache-write-failed' });
      }
    }
// ---- P3 App Matrix: cloak-all / repair (page or admin token; writes app configs) -------------
    if ((req.method === 'POST' && (url.pathname === '/admin/apps/cloak-all' || url.pathname === '/admin/apps/fix' || url.pathname === '/admin/apps/fix-all'))
      || (req.method === 'GET' && url.pathname === '/admin/apps/scan')) {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-matrix-denied', { scope, path: url.pathname });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The App Matrix is a dashboard surface.' });
      }
    }
    if (req.method === 'POST' && url.pathname === '/admin/apps/cloak-all') {
      if (!scope) {
        logger.security('apps-cloak-all-denied', { scope });
        return sendJson(res, 401, { error: 'unauthorized' });
      }
      if (cloakAllBusy) return sendJson(res, 429, { error: 'cloak_all_in_progress' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      // M9 (audit 2026-11-10): a rejected body never reaches the write path.
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload = {};
      try { payload = rb.ok && rb.buffer.length ? JSON.parse(rb.buffer.toString('utf8')) : {}; } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const wanted = Array.isArray(payload.keyIds) ? new Set(payload.keyIds.map(String)) : null;
      const wantAllProfiles = payload?.profiles === 'all';
      if (wantAllProfiles && scope !== 'admin') {
        logger.security('apps-cloak-all-profiles-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The all-profiles sweep is admin-only; the client token cloaks the owner profile.' });
      }
      cloakAllBusy = true;
      try {
        const scan = scanApps(buildVaultView(), { keyIdSecret,
          values: true,
          ...scanRootsFor(wantAllProfiles ? 'all' : 'owner'),
          proxyUrl: ctx.proxyBaseUrl,
        });
        const results = [];
        const changes = []; 
        const runKeyIds = new Set();
        let rows;
        if (payload.targets !== undefined) {
          rows = selectTargets(scan, payload.targets, 'cloak');
        } else {
          rows = keyRows(scan).filter(({ k }) => !k.disconnected && (k.source === 'service'
            ? wanted?.has(k.keyId) && k.capabilities.write && k.kind === 'raw'
            : (!wanted || wanted.has(k.keyId)) && ['raw', 'mismatch-raw-proxy'].includes(k.status) && k.value));
          if (wanted && new Set(rows.map(({ k }) => k.keyId)).size !== rows.length) rows = null;
        }
        if (!rows) return sendJson(res, 409, { error: 'target-changed' });
        for (const { app, k } of rows) {
          runKeyIds.add(k.keyId);
          results.push(await cloakOneKey({ app, k, routing: computeRouting(app, k), changes }));
        }
        const failures = results.filter(r => r.status === 'failed').length;
        const skips = results.filter(r => r.status === 'skipped').length;
        const runTs = new Date().toISOString();
        const cloakId = crypto.createHash('sha256').update(runTs + [...runKeyIds].sort().join(',')).digest('hex').slice(0, 12);
        historyStore.append({
          kind: 'cloak-run',
          ts: runTs,
          run: {
            cloakId,
            actor: 'cloak-all',
            apps: new Set(results.map(r => r.app)).size,
            success: results.filter(r => r.status === 'cloaked' || r.status === 'inserted').length,
            failed: failures,
            skipped: skips,
            perKey: results.map(r => ({ app: r.app, file: r.file, keyMask: r.mask, verdict: r.status, reason: r.error })),
            changes,
          },
        });
        logger.event('apps-cloak-all', { total: results.length, failures, skipped: skips });
        scanResultCache.invalidate(); // the op changed rows — the cached scan VIEW is stale now
        const refreshed = wantAllProfiles
          ? scanApps(buildVaultView(), { keyIdSecret, proxyUrl: ctx.proxyBaseUrl, ...scanRootsFor('all') })
          : refreshScan();
        return sendJson(res, 200, { results, failures, skipped: skips, total: results.length, scan: scanWithConnections(refreshed), proxyUrl: ctx.proxyBaseUrl });
      } finally {
        cloakAllBusy = false;
      }
    }
    if (req.method === 'POST' && url.pathname === '/admin/apps/fix') {
      if (!scope) {
        logger.security('apps-fix-denied', { scope });
        return sendJson(res, 401, { error: 'unauthorized' });
      }
      if (cloakAllBusy) return sendJson(res, 429, { error: 'cloak_all_in_progress' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const { app, file, context, keyId, targetId } = payload || {};
      if (typeof app !== 'string' || !app || typeof file !== 'string' || !file || typeof context !== 'string' || !context ||
          typeof keyId !== 'string' || !keyId || typeof targetId !== 'string' || !targetId ||
          app.length > 128 || file.length > 1024 || context.length > 512 || keyId.length > 128 || targetId.length > 128) {
        return sendJson(res, 400, { error: 'invalid_target', detail: 'app, file, context, keyId and targetId are required strings.' });
      }
      const suppliedUrl = typeof payload?.baseUrl === 'string' && payload.baseUrl.trim() ? payload.baseUrl.trim() : undefined;
      if (suppliedUrl !== undefined && scope !== 'admin') {
        logger.security('apps-fix-url-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Supplying a destination URL requires the admin token; the client token can only repair with the URL the config already declares.' });
      }
      cloakAllBusy = true;
      try {
        syncSecrets();
        const scan = mutationScan([app]);
        const hits = keyRows(scan).filter(({ app: a, k }) => a.id === app && k.file === file && k.context === context &&
          k.keyId === keyId && k.targetId === targetId);
        if (hits.length > 1) return sendJson(res, 409, { error: 'ambiguous-target' });
        const { k, app: hitApp } = hits[0] || {};
        if (!k) {
          return sendJson(res, 404, { error: 'key-not-found', detail: 'No scanned key matches app+file+context — rescan and retry.' });
        }
        if (k.disconnected || (payload.targetId !== undefined && payload.targetId !== k.targetId) ||
            (payload.keyId && k.keyId !== payload.keyId)) return sendJson(res, 409, { error: 'target-changed', detail: 'The key changed. Rescan and retry.' });
        if (k.status === 'cloaked') {
          return sendJson(res, 200, {
            status: 'already-cloaked', verdict: 'skip', reason: null, steps: [], test: null,
            keyId: k.keyId, credentialId: k.credentialId || null, reference: k.reference || null, proxyUrl: ctx.proxyBaseUrl,
          });
        }
        if (k.status === 'stale ref') {
          const reason = 'missing reference: the vault no longer knows this key — no auto-fix exists; restore the real key by hand or re-add it';
          historyStore.append({ kind: 'event', event: { action: 'fix', subject: `${app}/${path.basename(file)} ${k.mask}`, verdict: 'fail', reason: 'missing-reference' } });
          return sendJson(res, 200, {
            status: 'failed', verdict: 'fail', reason,
            fixHint: 'The config holds a CLOAK_REF the vault no longer knows. Add the real key again (it gets vaulted fresh) or delete that line from the config.',
            steps: [], test: null, keyId: k.keyId, proxyUrl: ctx.proxyBaseUrl,
          });
        }
        if (k.status !== 'mismatch-ref-url' && !k.value && k.source !== 'service') {
          return sendJson(res, 409, { error: 'value-unavailable', detail: 'The key value could not be read for this entry.' });
        }
        let routing;
        try {
          routing = computeRouting(hitApp, k, suppliedUrl);
        } catch (e) {
          routing = { ok: false, reason: String(e?.message || e).slice(0, 80), refUrl: null };
        }
        if (!routing.ok) {
          historyStore.append({ kind: 'event', event: { action: 'fix', subject: `${app}/${path.basename(file)} ${k.mask}`, verdict: 'skip', reason: routing.reason } });
          return sendJson(res, 200, {
            status: 'failed', verdict: 'fail', reason: routing.reason,
            fixHint: routing.reason === 'no-base-url-in-config' || routing.reason === 'app-not-routable'
              ? 'Supply the vendor base URL (https://api.vendor.io) in the request body as baseUrl, or add it to the app config next to the key.'
              : null,
            steps: [{ step: 'destination', ok: false, detail: routing.reason }],
            test: null, keyId: k.keyId, proxyUrl: ctx.proxyBaseUrl,
          });
        }
        const changes = [];
        const entry = (k.status === 'mismatch-ref-url')
          ? await repointUrlPairing({ app: hitApp, k, changes })
          : await cloakOneKey({ app: hitApp, k, routing, changes });
        if (entry.status === 'cloaked') modelCalls.delete(k.slotId);
        const test = entry.status === 'cloaked' ? entry.acceptedProbe || null : null;
        const verdict = entry.status === 'cloaked' ? 'success' : (entry.status === 'failed' ? 'fail' : 'skip');
        historyStore.append({
          kind: 'event',
          event: { action: 'fix', subject: `${app}/${path.basename(file)} ${k.mask}`, verdict, reason: entry.error || (test ? `probe: ${test.verdict}` : null) },
        });
        if (entry.status === 'cloaked') {
          const runTs = new Date().toISOString();
          historyStore.append({
            kind: 'cloak-run',
            ts: runTs,
            run: {
              cloakId: crypto.createHash('sha256').update(runTs + k.keyId).digest('hex').slice(0, 12),
              actor: 'fix',
              apps: 1,
              success: 1, failed: 0, skipped: 0,
              perKey: [{ app, file: k.file, keyMask: k.mask, verdict: 'cloaked', reason: null }],
              changes,
            },
          });
        }
        scanResultCache.invalidate();
        const refreshed = scanResultCache.get('owner', false, () => withKnownApps(refreshScan())).value;
        return sendJson(res, 200, {
          status: entry.status,
          verdict,
          reason: entry.error || null,
          fixHint: entry.status === 'cloaked' && !k.baseUrl && !k.overridePlan
            ? 'Set the endpoint in ' + hitApp.name + ' to ' + routing.refUrl + ', then rescan.'
            : (entry.fixHint || null), // owner ask 2026-12-09: a skip can carry its own hint (vendor refusal)
          steps: entry.steps,
          test,
          connectionStatus: entry.status === 'cloaked' && !test ? 'awaiting-connection' : undefined,
          keyId: k.keyId,
          credentialId: entry.credentialId || k.credentialId || null,
          reference: entry.reference,
          refUrl: entry.refUrl,
          backupPath: entry.backupPath,
          scan: scanWithConnections(refreshed),
          proxyUrl: ctx.proxyBaseUrl,
        });
      } finally {
        cloakAllBusy = false;
      }
    }
// ---- Global FIX ALL (owner-ratified 2026-11-07): one click heals every candidate key ----------
    // Home and Vault submit the same repairable slots. Recheck them before writing.
    if (req.method === 'POST' && url.pathname === '/admin/apps/fix-all') {
      if (!scope) {
        logger.security('apps-fix-all-denied', { scope });
        return sendJson(res, 401, { error: 'unauthorized' });
      }
      if (cloakAllBusy) return sendJson(res, 429, { error: 'cloak_all_in_progress' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      cloakAllBusy = true;
      try {
        syncSecrets();
        const scan = scanApps(buildVaultView(), { keyIdSecret,
          values: true,
          ...scanRootsFor('owner'),
          proxyUrl: ctx.proxyBaseUrl,
        });
        const results = [];
        const changes = [];
        const runKeyIds = new Set();
        let payload;
        try { payload = JSON.parse(rb.buffer.toString('utf8') || '{}'); }
        catch { return sendJson(res, 400, { error: 'invalid_json' }); }
        if (!payload || Array.isArray(payload) || typeof payload !== 'object') return sendJson(res, 400, { error: 'invalid_target' });
        const rows = selectTargets(scan, payload.targets, 'repair');
        if (!rows) return sendJson(res, 409, { error: 'target-changed' });
        for (const { app, k } of rows) {
          runKeyIds.add(k.keyId);
          const entry = k.status === 'mismatch-ref-url'
            ? await repointUrlPairing({ app, k, changes })
            : await cloakOneKey({ app, k, routing: computeRouting(app, k), changes });
          if (entry.status === 'cloaked') modelCalls.delete(k.slotId);
          results.push({
            app: app.id, file: k.file, keyMask: k.mask, status: entry.status,
            verdict: entry.status === 'cloaked' ? 'success' : entry.status === 'failed' ? 'fail' : 'skip',
            reason: entry.error || null,
          });
        }
        const summary = {
          success: results.filter(r => r.status === 'cloaked' || r.status === 'inserted').length,
          failed: results.filter(r => r.status === 'failed').length,
          skipped: results.filter(r => r.status === 'skipped').length,
          needsUrl: results.filter(r => r.reason === 'no-base-url-in-config').length,
        };
        const runTs = new Date().toISOString();
        const cloakId = crypto.createHash('sha256').update(runTs + [...runKeyIds].sort().join(',')).digest('hex').slice(0, 12);
        historyStore.append({
          kind: 'cloak-run',
          ts: runTs,
          run: {
            cloakId,
            actor: 'fix-all',
            apps: new Set(results.map(r => r.app)).size,
            success: summary.success,
            failed: summary.failed,
            skipped: summary.skipped,
            perKey: results.map(r => ({ app: r.app, file: r.file, keyMask: r.keyMask, verdict: r.status, reason: r.reason })),
            changes,
          },
        });
        logger.event('apps-fix-all', { total: results.length, ...summary });
        scanResultCache.invalidate(); // the op changed rows — the cached scan VIEW is stale now
        const refreshed = refreshScan();
        return sendJson(res, 200, { results, summary, scan: scanWithConnections(refreshed), proxyUrl: ctx.proxyBaseUrl });
      } finally {
        cloakAllBusy = false;
      }
    }
// ---- App Connect (owner scope 2026-11-24): write ONE key the composer already cloaked -------------
    // into approved configs. A different occupied built-in slot requires explicit confirmation.
    const listModels = url.pathname === '/admin/apps/models';
    if (req.method === 'POST' && (listModels || url.pathname === '/admin/apps/cloak-pick')) {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-pick-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Cloaking into app configs is a dashboard action.' });
      }
      if (cloakAllBusy) return sendJson(res, 429, { error: 'cloak_all_in_progress' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const value = composerValue(payload, scope);
      if (payload?.captureId && !value) return sendJson(res, 409, { error: 'capture-or-destination-changed' });
      const appIds = Array.isArray(payload && payload.apps) ? payload.apps.map(String) : [];
      if (typeof value !== 'string' || !value.length || value.length > MAX_SECRET_CHARS) {
        return sendJson(res, 400, { error: 'invalid_value' });
      }
      if (!listModels && (!appIds.length || appIds.some(a => !a || a.length > 128))) {
        return sendJson(res, 400, { error: 'invalid_apps' });
      }
      const validModel = id => typeof id === 'string' && /^[a-zA-Z0-9_][a-zA-Z0-9_./:@+-]{0,255}$/.test(id) && !id.includes(value);
      if (payload.modelId !== undefined && !validModel(payload.modelId)) {
        return sendJson(res, 400, { error: 'invalid_model', hint: 'Enter a model ID without spaces or leave it blank.' });
      }
      let supplied = typeof (payload && payload.upstreamUrl) === 'string' && payload.upstreamUrl.trim()
        ? payload.upstreamUrl.trim() : undefined;
      let protocol = payload.protocol;
      if (protocol !== undefined && protocol !== 'auto' && !CLOAK_PROTOCOLS.has(protocol)) {
        return sendJson(res, 400, { error: 'unsupported-protocol' });
      }
      if (supplied) {
        const resolved = resolveProtocol({
          url: supplied, selected: protocol === 'auto' ? undefined : protocol,
        });
        if (resolved.protocol && !CLOAK_PROTOCOLS.has(resolved.protocol)) {
          return sendJson(res, 400, { error: 'unsupported-protocol', hint: 'Choose an OpenAI-compatible or Anthropic Messages endpoint.' });
        }
        if (resolved.error === 'invalid-url') return sendJson(res, 400, { error: 'invalid_url', detail: 'Enter a base URL without credentials, a query or a fragment.' });
        if (resolved.error === 'protocol-conflict') {
          return sendJson(res, 200, { success: 0, results: appIds.map(app => ({
            app, status: 'skipped', error: resolved.error, detail: 'The selected API conflicts with this endpoint.',
          })) });
        }
        if (resolved.protocol) {
          supplied = resolved.baseUrl;
          protocol = resolved.protocol;
        }
      }
      if (listModels && (!supplied || !CLOAK_PROTOCOLS.has(protocol))) return sendJson(res, 400, { error: 'protocol-required' });
      const wantedName = typeof payload.name === 'string' && payload.name.trim() ? payload.name.trim().slice(0, 80) : null;
      let bind = null;
      if (supplied !== undefined) {
        bind = resolveUpstreamBinding(supplied);
        if (!bind.ok) return sendJson(res, 400, { error: 'invalid_url', detail: bind.error });
        syncSecrets();
        const boundElsewhere = [...secretsById].some(([id, v]) => {
          if (v !== value) return false;
          const rec0 = registry.get(id);
          return !!(rec0 && rec0.upstream && !sameEndpoint(rec0.upstream.baseUrl, bind.upstream.baseUrl));
        });
        if (listModels) {
          if (boundElsewhere) return sendJson(res, 409, { error: 'dest-mismatch' });
          const target = new URL(bind.upstream.baseUrl);
          if (target.protocol !== 'https:') return sendJson(res, 400, { error: 'https-required' });
          const dest = await assertPublicDestination(target.href);
          if (!dest.ok || !dest.addrs?.length) return sendJson(res, 400, { error: 'invalid_destination' });
          const anthropic = protocol === 'anthropic';
          const base = target.pathname.replace(/\/$/, '');
          target.pathname = base + (anthropic && !base.endsWith('/v1') ? '/v1/models' : '/models');
          const headers = anthropic ? { 'x-api-key': value, 'anthropic-version': '2023-06-01' } : { authorization: 'Bearer ' + value };
          try {
            const response = await (options.upstreamDial || dialUpstream)({ target, method: 'GET', headers,
              validatedAddrs: dest.addrs, signal: AbortSignal.timeout(8000), timeoutMs: 8000 });
            if (response.statusCode !== 200) {
              response.destroy();
              return sendJson(res, 502, { error: 'model-list-unavailable', status: response.statusCode });
            }
            const chunks = [];
            let size = 0;
            for await (const chunk of response) {
              if ((size += chunk.length) > 2 * 1024 * 1024) throw new Error('model-list-too-large');
              chunks.push(chunk);
            }
            const data = JSON.parse(Buffer.concat(chunks).toString('utf8')).data;
            const models = [...new Set(data.map(m => m?.id).filter(validModel))].slice(0, 1000);
            return sendJson(res, 200, { models });
          } catch {
            return sendJson(res, 502, { error: 'model-list-unavailable' });
          }
        }
        if (!boundElsewhere) {
          const dest = await assertPublicDestination(bind.upstream.baseUrl);
          if (!dest.ok) {
            if (!isUnresolvedOnly(dest)) return sendJson(res, 400, { error: 'invalid_url', hint: dest.error });
            bind.upstream = { ...bind.upstream, verified: false, verifyError: dest.error };
          }
        }
      }
      if (payload.captureId && composerValue(payload, scope) !== value) return sendJson(res, 409, { error: 'capture-unavailable' });
      cloakAllBusy = true;
      try {
        syncSecrets();
        let credId = null;
        for (const [id, v] of secretsById) if (v === value) { credId = id; break; }
        let created = false;
        let bound = false;
        if (!credId) {
          const rec0 = storeDetectedSecret({
            registry, store, value,
            provider: 'generic',
            label: 'cloaked from composer',
            upstream: bind ? bind.upstream : null,
          });
          secretsById.set(rec0.id, value);
          redactor.register(value, rec0.id);
          credId = rec0.id;
          created = true;
        } else if (bind) {
          const rec0 = registry.get(credId);
          if (rec0 && !rec0.upstream) {
            const r = registry.setUpstream(credId, bind.upstream);
            if (!r || !r.ok) return sendJson(res, 409, { error: 'bind_failed' });
            bound = true;
          } else if (rec0 && rec0.upstream && !sameEndpoint(rec0.upstream.baseUrl, bind.upstream.baseUrl)) {
            logger.security('apps-pick-destination-mismatch', { host: rec0.upstream.host });
            return sendJson(res, 409, {
              error: 'destination_mismatch',
              hint: 'This key is already bound to ' + rec0.upstream.host + '. Delete that credential first, or paste the key for this endpoint.',
            });
          }
        }
        const rec = registry.get(credId);
        if (!rec || rec.status !== 'active') return sendJson(res, 409, { error: 'credential_unavailable' });
        const { results, changes } = await installApps({
          rec, value, appIds, supplied, wantedName, protocol, modelId: payload.modelId, confirmReplacement: payload.confirmReplacement,
        });
        const runTs = new Date().toISOString();
        historyStore.append({
          kind: 'cloak-run',
          ts: runTs,
          run: {
            cloakId: crypto.createHash('sha256').update(runTs + value.slice(0, 8)).digest('hex').slice(0, 12),
            actor: 'pick',
            apps: new Set(results.map(r => r.app)).size,
            success: results.filter(r => r.status === 'cloaked' || r.status === 'inserted').length,
            failed: results.filter(r => r.status === 'failed').length,
            skipped: results.filter(r => r.status === 'skipped' || r.status === 'already-cloaked').length,
            perKey: results.map(r => ({ app: r.app, file: r.file, keyMask: r.mask, verdict: r.status, reason: r.error })),
            changes,
          },
        });
        logger.event('apps-cloak-pick', { apps: appIds.length, written: results.filter(r => r.status === 'cloaked').length });
        if (payload.captureId && latestCopy?.captureId === payload.captureId &&
            results.length && results.every(r => ['cloaked', 'inserted', 'already-cloaked'].includes(r.status))) latestCopy = null;
        const changed = created || bound || changes.length || results.some(r =>
          !['skipped', 'already-cloaked'].includes(r.status) || r.error === 'config-changed');
        if (changed) scanResultCache.invalidate();
        const refreshed = scanResultCache.get('owner', false, () => withKnownApps(refreshScan())).value;
        return sendJson(res, 200, {
          credentialId: credId, created, reference: results.find(r => r.verified && r.reference)?.reference || rec.reference,
          upstreamHost: rec.upstream ? rec.upstream.host : null,
          results,
          success: results.filter(r => r.status === 'cloaked' || r.status === 'inserted').length,
          scan: scanWithConnections(refreshed),
          proxyUrl: ctx.proxyBaseUrl,
        });
      } finally {
        cloakAllBusy = false;
      }
    }
    if (req.method === 'POST' && url.pathname === '/admin/apps/forget') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-forget-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Forgetting an app is a dashboard action.' });
      }
      if (cloakAllBusy) return sendJson(res, 429, { error: 'cloak_all_in_progress' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const appId = payload && payload.app;
      if (typeof appId !== 'string' || !/^[a-z0-9-]{1,64}$/.test(appId)) {
        return sendJson(res, 400, { error: 'invalid_target', detail: 'app is required.' });
      }
      if (!dataDir) return sendJson(res, 409, { error: 'no_data_dir' });
      const entry = readLedger(dataDir).apps[appId];
      if (!entry) return sendJson(res, 404, { error: 'not_known', detail: 'The ledger has not seen this app.' });
      cloakAllBusy = true;
      try {
        syncSecrets();
        const scan = scanApps(buildVaultView(), { keyIdSecret, values: true, ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl });
        if (scan.apps.some(a => a.id === appId)) {
          return sendJson(res, 409, { error: 'app_still_found', detail: 'This app is still on disk; disconnect it instead.' });
        }
        let deleted = 0;
        let kept = 0;
        for (const ref of entry.references || []) {
          const usedElsewhere = scan.apps.some(a => a.id !== appId && a.configs.some(c => c.keys.some(k => k.status === 'cloaked' && k.reference === ref)));
          if (usedElsewhere) { kept++; continue; }
          const rec = registry.getByReference(ref);
          if (rec?.bindingId) {
            registry.revokeBinding(rec.id, rec.bindingId, ref);
            modelCalls.delete(rec.bindingId);
            kept++;
          }
          else if (rec?.bindings?.length) kept++;
          else if (rec) { deleteCredentialRecord(rec.id); deleted++; }
        }
        forgetApp(dataDir, appId);
        serviceMemory.forget(appId);
        historyStore.append({ kind: 'event', event: { action: 'forget', subject: appId, verdict: 'success', reason: null } });
        logger.event('apps-forget', { app: appId, deleted, kept });
        const refreshed = withKnownApps(refreshScan());
        return sendJson(res, 200, { forgotten: true, app: appId, deleted, kept, scan: scanWithConnections(refreshed) });
      } finally {
        cloakAllBusy = false;
      }
    }

    function inspectFileFact(dir, cfg) {
      let size = 0;
      let text = null;
      try {
        const st = fs.statSync(cfg.path);
        size = st.size;
        if (st.size <= MAX_FILE_BYTES) text = fs.readFileSync(cfg.path, 'utf8');
      } catch { text = null; }
      const seen = text === null ? null : writeProof(cfg.format, text);
      const slots = { key: !!(seen && seen.slots && seen.slots.key), url: !!(seen && seen.slots && seen.slots.url) };
      let pair = null;
      if (seen && seen.pair && seen.pairSample && seen.pairSample.url) {
        pair = { provider: providerFromUrl(seen.pairSample.url), baseUrl: seen.pairSample.url };
      } else if (seen) {
        const b = (seen.binds || []).find(x => x && x.baseUrl) || null;
        if (b) pair = { provider: providerFromUrl(b.baseUrl), baseUrl: b.baseUrl };
      }
      return {
        rel: path.relative(dir, cfg.path).split(path.sep).join('/') || cfg.rel,
        format: cfg.format,
        size,
        slots,
        pair,
        parseOk: !!seen && seen.parseOk !== false && !(seen.slots && seen.slots.parseOk === false),
        providerShaped: isProviderConfig(cfg.path),
      };
    }
    function inspectDirReport(dir) {
      const sink = { skipped: [], caps: {} };
      const configs = probeConfigFiles(dir, sink);
      const entry = {
        id: 'owner-inspect', name: path.basename(dir), dir,
        provenance: 'owner', write: 'supported', pickable: true, multiProvider: true,
        configs: configs.map(c => ({ rel: c.rel, format: c.format })),
      };
      const evidence = collectEvidence({ dir, root: dir, entry, configs }, writeProof, sink);
      const record = scoreCandidate(dir, evidence);
      const facts = configs.map(c => inspectFileFact(dir, c));
      const okEnv = facts.some(f => f.format === 'env' && f.parseOk && f.providerShaped);
      const okYaml = facts.some(f => f.format === 'yaml' && f.parseOk && f.providerShaped);
      const files = facts.map(f => ({
        rel: f.rel,
        format: f.format,
        size: f.size,
        slots: f.slots,
        pair: f.pair,
        write: (f.parseOk && f.providerShaped
          && (f.format === 'json' || f.format === 'toml' || (f.format === 'env' && okYaml) || (f.format === 'yaml' && okEnv)))
          ? 'candidate' : 'unsupported',
      }));
      return {
        dir,
        found: files.length > 0,
        files,
        verdict: files.length && record
          ? { state: record.state, pairProven: !!evidence.pairProven, insertable: !!evidence.insertable }
          : null,
      };
    }

    function resolveLnkTarget(lnkPath) {
      const { spawnSync } = require('node:child_process');
      const { resolvePowerShell } = require('../cloak-core/psRuntime');
      const q = (s) => "'" + String(s).replace(/'/g, "''") + "'";
      const script = "$s = New-Object -ComObject WScript.Shell; $t = $s.CreateShortcut(" + q(lnkPath) + ").TargetPath; if ($t) { Write-Output $t }";
      let res = null;
      try {
        res = spawnSync(resolvePowerShell().exe, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', script],
          { timeout: 20000, windowsHide: true, encoding: 'utf8', maxBuffer: 1024 * 1024 });
      } catch { return null; }
      if (!res || res.error || res.status !== 0) return null;
      return String(res.stdout || '').split(/\r?\n/).map(s => s.trim()).find(Boolean) || '';
    }

    function shortcutConfigCandidates(matchName, targetPath) {
      const out = [];
      const push = (p) => {
        if (!p || out.includes(p)) return;
        if (isDirectorySync(p)) out.push(p);
      };
      const tag = { win32: 'win', darwin: 'mac', linux: 'lin' }[process.platform];
      const roots = (scanRootsFor('owner') || {}).roots || [];
      const low = String(matchName || '').toLowerCase();
      if (low) {
        for (const cat of AGENT_CATALOG) {
          if (!(cat.bins || []).some(b => String(b).toLowerCase() === low)) continue;
          for (const home of cat.homes || []) {
            if (home.os && home.os !== tag) continue;
            for (const root of roots) push(path.join(root, ...String(home.rel).split('/')));
          }
        }
      }
      const name = String(matchName || '');
      if (/^[A-Za-z0-9._ -]{1,64}$/.test(name) && name !== '.' && name !== '..') {
        if (process.env.LOCALAPPDATA) push(path.join(process.env.LOCALAPPDATA, name));
        if (process.env.APPDATA) push(path.join(process.env.APPDATA, name));
        const home = os.homedir();
        if (home) { push(path.join(home, '.config', name)); push(path.join(home, name)); }
      }
      if (targetPath) push(path.dirname(targetPath));
      return out;
    }

    // Manual location returns only names. Contents are read after scope approval.
    if (req.method === 'POST' && url.pathname === '/admin/apps/locate-files') {
      if (scope !== 'admin' && scope !== 'page') {
        return sendJson(res, 403, { ok: false, error: 'admin_only' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { ok: false, error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }); }
      const rawDir = typeof payload?.dir === 'string' ? payload.dir.trim() : '';
      if (!path.isAbsolute(rawDir) || /^[\\/]{2}/.test(rawDir)) return sendJson(res, 400, { ok: false, error: 'invalid_dir' });
      const dir = path.resolve(rawDir);
      const files = [];
      let entries;
      try {
        if (!fs.lstatSync(dir).isDirectory()) return sendJson(res, 400, { ok: false, error: 'invalid_dir' });
        entries = fs.opendirSync(dir);
        for (let checked = 0; checked < 256 && files.length < 64; checked++) {
          const entry = entries.readSync();
          if (!entry) break;
          if (entry.isFile() && isOverrideConfigFilename(entry.name)) files.push(entry.name);
        }
      } catch {
        return sendJson(res, 400, { ok: false, error: 'invalid_dir' });
      } finally {
        entries?.closeSync();
      }
      return sendJson(res, 200, { ok: true, dir, files: files.sort() });
    }

    // ---- inspect: which config files can receive cloak keys, and which provider/endpoint
    // pairs exist in this directory. Wrong-but-existing dirs simply report nothing found.
    if (req.method === 'POST' && url.pathname === '/admin/apps/inspect') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-inspect-denied', { scope });
        return sendJson(res, 403, { ok: false, error: 'admin_only', hint: 'Scanning a directory is a dashboard action.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { ok: false, error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }); }
      const rawDir = payload && typeof payload.dir === 'string' ? payload.dir.trim() : '';
      const dir = rawDir ? path.resolve(rawDir) : '';
      if (!dir || !isDirectorySync(dir)) return sendJson(res, 400, { ok: false, error: 'invalid_dir' });
      return sendJson(res, 200, { ok: true, report: inspectDirReport(dir) });
    }
    if (req.method === 'POST' && url.pathname === '/admin/apps/add') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-add-denied', { scope });
        return sendJson(res, 403, { ok: false, error: 'admin_only', hint: 'Adding an app is a dashboard action.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { ok: false, error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }); }
      const rawDir = payload && typeof payload.dir === 'string' ? payload.dir.trim() : '';
      const dir = rawDir ? path.resolve(rawDir) : '';
      if (!dir || !isDirectorySync(dir)) return sendJson(res, 400, { ok: false, error: 'invalid_dir' });
      const name = payload && typeof payload.name === 'string' && payload.name.trim() ? payload.name.trim().slice(0, 80) : undefined;
      let overrideLayout;
      let selectedApp;
      if (payload.overrideLayout !== undefined) {
        overrideLayout = normalizeOverrideLayout(payload.overrideLayout);
        if (!overrideLayout) return sendJson(res, 400, { ok: false, error: 'invalid_override_layout' });
        if (payload.appId !== undefined) {
          selectedApp = scanCache?.apps.find(app => app.id === payload.appId && !app.missing && !app.accountOnly);
          if (!selectedApp) return sendJson(res, 400, { ok: false, error: 'unknown_app' });
        }
        const { catalogue, keyFile, endpointFile } = overrideLayout;
        const inScope = [catalogue, keyFile, endpointFile].every(file => exactConfigFile(dir, file));
        if (!inScope) return sendJson(res, 400, { ok: false, error: 'config_scope_unverified' });
        const preview = scanAppsCore(buildVaultView(), {
          roots: [dir], onlyScopedExtraEntries: true, proxyUrl: ctx.proxyBaseUrl, keyIdSecret,
          extraEntries: [{ id: 'scope-preview', name: 'Config scope', dir, provenance: 'owner', overrideLayout }],
        });
        const keys = preview.apps[0]?.configs.find(config => config.path === path.join(dir, keyFile))?.keys || [];
        if (!keys.some(key => key.overrideSupported === true && key.cloakEligibility?.ready === true)) {
          return sendJson(res, 400, { ok: false, error: 'config_scope_unverified' });
        }
      }
      const r = addOwnerApp(dataDir, { dir, name: selectedApp?.name || name, overrideLayout, appId: selectedApp?.id });
      if (!r.ok) {
        return sendJson(res, r.error === 'no_data_dir' ? 409 : r.error === 'cap_reached' ? 409 : 400, { ok: false, error: r.error });
      }
      if (selectedApp) deepScan.invalidate(r.app.id);
      logger.event('apps-add', { app: r.app.id });
      refreshScan();
      broadcastScanChanged();
      return sendJson(res, 200, { ok: true, app: { id: r.app.id, name: r.app.name, dir: r.app.dir } });
    }
    // reload: clean Cloak's leftover state for ONE wiped app. safe by construction:
    // references only, never values.
    if (req.method === 'POST' && url.pathname === '/admin/apps/reload') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-reload-denied', { scope });
        return sendJson(res, 403, { ok: false, error: 'admin_only', hint: 'Reloading an app is a dashboard action.' });
      }
      if (cloakAllBusy) return sendJson(res, 429, { ok: false, error: 'cloak_all_in_progress' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { ok: false, error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }); }
      const appId = payload && payload.app;
      if (typeof appId !== 'string' || !/^[a-z0-9-]{1,64}$/.test(appId)) {
        return sendJson(res, 400, { ok: false, error: 'invalid_target' });
      }
      if (!dataDir) return sendJson(res, 409, { ok: false, error: 'no_data_dir' });
      cloakAllBusy = true;
      try {
        syncSecrets();
        const scan = scanApps(buildVaultView(), { keyIdSecret, ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl });
        const liveRefs = new Set();
        for (const a of scan.apps || []) {
          for (const c of a.configs || []) for (const k of c.keys || []) if (k && k.reference) liveRefs.add(k.reference);
        }
        const forgotten = forgetApp(dataDir, appId);
        let prunedCredentials = 0;
        for (const ref of (forgotten && forgotten.references) || []) {
          if (liveRefs.has(ref)) continue;
          const rec = registry.getByReference(ref);
          if (rec?.bindingId) registry.revokeBinding(rec.id, rec.bindingId, ref);
          else if (rec && !rec.bindings?.length && !rec.pausedSlots?.length) { deleteCredentialRecord(rec.id); prunedCredentials++; }
        }
        if (forgotten) historyStore.append({ kind: 'event', event: { action: 'reload', subject: appId, verdict: 'success', reason: null } });
        logger.event('apps-reload', { app: appId, forgotten: !!forgotten, pruned: prunedCredentials });
        refreshScan();
        broadcastScanChanged();
        return sendJson(res, 200, { ok: true, forgotten: forgotten ? { id: appId } : null, prunedCredentials });
      } finally {
        cloakAllBusy = false;
      }
    }
    // resolve-shortcut: a dropped .lnk/.exe names the app dir. name + bytes must match.
    if (req.method === 'POST' && url.pathname === '/admin/apps/resolve-shortcut') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-resolve-denied', { scope });
        return sendJson(res, 403, { ok: false, error: 'admin_only', hint: 'Resolving a shortcut is a dashboard action.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { ok: false, error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { ok: false, error: 'invalid_json' }); }
      const rawName = payload && typeof payload.name === 'string' ? payload.name : '';
      const base = path.basename(rawName);
      if (!base || base.length > 255) return sendJson(res, 400, { ok: false, error: 'invalid_name' });
      const lower = base.toLowerCase();
      const ext = path.extname(lower);
      let kind = 'unknown';
      let targetPath = null;
      let installDir = null;
      let exeName = null;
      if (ext === '.lnk') {
        if (!dataDir) return sendJson(res, 409, { ok: false, error: 'no_data_dir' });
        let bytes = null;
        try { bytes = Buffer.from(String(payload.base64 || ''), 'base64'); } catch { bytes = null; }
        if (!bytes || !bytes.length || bytes.length > 256 * 1024) return sendJson(res, 400, { ok: false, error: 'invalid_shortcut' });
        const tmpLnk = path.join(dataDir, 'resolve-' + process.pid + '-' + Date.now() + '-' + crypto.randomBytes(4).toString('hex') + '.lnk');
        let target = null;
        try {
          fs.writeFileSync(tmpLnk, bytes, { mode: 0o600 });
          target = resolveLnkTarget(tmpLnk);
        } catch { target = null; } finally {
          try { fs.unlinkSync(tmpLnk); } catch {  }
        }
        if (target === null) {
          logger.security('shortcut-resolve-failed', {});
          return sendJson(res, 500, { ok: false, error: 'shortcut_resolve_failed' });
        }
        if (target) {
          kind = 'lnk';
          targetPath = target;
          installDir = path.dirname(target);
          exeName = path.basename(target, path.extname(target));
        } else {
          kind = 'uwp';
        }
      } else if (ext === '.exe') {
        kind = 'exe';
        exeName = base.slice(0, -('.exe'.length));
      }
      const stem = base.slice(0, base.length - ext.length) || base;
      const configCandidates = shortcutConfigCandidates(exeName || stem, targetPath);
      const out = { ok: true, kind, configCandidates };
      if (targetPath) out.targetPath = targetPath;
      if (installDir) out.installDir = installDir;
      if (exeName) out.exeName = exeName;
      return sendJson(res, 200, out);
    }
    const remove = url.pathname === '/admin/apps/remove-provider';
    const reconnect = url.pathname === '/admin/apps/reconnect';
    if (req.method === 'POST' && (remove || reconnect || url.pathname === '/admin/apps/uncloak')) {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-uncloak-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Disconnecting an app is a dashboard action.' });
      }
      if (cloakAllBusy) return sendJson(res, 429, { error: 'cloak_all_in_progress' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const appId = payload && payload.app;
      const keyId = payload && payload.keyId;
      const targetId = payload && payload.targetId;
      const file = payload && payload.file;
      const context = payload && payload.context;
      const restoreForRemoval = url.pathname === '/admin/apps/uncloak' && payload?.restoreForRemoval === true;
      if (typeof appId !== 'string' || !appId || appId.length > 128 || typeof keyId !== 'string' || !keyId || keyId.length > 128 ||
          typeof targetId !== 'string' || !targetId || targetId.length > 128 ||
          typeof file !== 'string' || !file || file.length > 1024 || typeof context !== 'string' || !context || context.length > 512) {
        return sendJson(res, 400, { error: 'invalid_target', detail: 'app, file, context, keyId and targetId are required strings.' });
      }
      cloakAllBusy = true;
      try {
        syncSecrets();
        const scan = mutationScan([appId]);
        if (remove && !payload.deleteKey) {
          const app = scan.apps.find(a => a.id === appId);
          const hits = app?.configs.flatMap(c => c.keys).filter(key => key.keyId === keyId &&
            key.file === payload.file && key.context === payload.context && key.baseUrl === payload.baseUrl);
          if (hits?.length !== 1 || !payload.removalToken || hits[0].removalToken !== payload.removalToken || app.needsApproval || app.accountOnly || app.providerLayout?.error)
            return sendJson(res, 409, { error: 'target-changed' });
          const result = require('../cloak-core/appInventory').removeProvider(hits[0]);
          if (!result.verified || result.error) return sendJson(res, 409, { error: 'remove-unverified' });
          scanResultCache.invalidate();
          return sendJson(res, 200, { status: 'removed' });
        }
        const matches = keyRows(scan).filter(({ app, k }) => app.id === appId && k.keyId === keyId &&
          k.targetId === targetId && k.file === file && k.context === context);
        if (matches.length !== 1) return sendJson(res, 409, { error: 'target-changed' });
        const { app: hitApp, k } = matches[0] || {};
        if (!k) return sendJson(res, 404, { error: 'key-not-found', detail: 'Rescan and retry.' });
        if (hitApp.needsApproval || hitApp.accountOnly || hitApp.providerLayout?.error) return sendJson(res, 409, { error: 'unsafe-target' });
        if (remove) {
          const result = await deleteAppKey(hitApp, k);
          if (!result.ok) return sendJson(res, 409, { error: result.error || 'remove-unverified' });
          if (k.bindingId) modelCalls.delete(k.bindingId);
          scanResultCache.invalidate();
          refreshScan();
          return sendJson(res, 200, { status: 'removed', credentialKept: !!k.credentialId && !!registry.get(k.credentialId) });
        }
        if (reconnect && k.disconnected && k.kind === 'raw' && k.origin === 'consumer') {
          const result = await cloakOneKey({ app: hitApp, k, routing: computeRouting(hitApp, k), changes: [] });
          if (result.status !== 'cloaked') return sendJson(res, 409, { error: result.error || 'reconnect-failed' });
          scanResultCache.invalidate();
          return sendJson(res, 200, { status: 'awaiting-connection', credentialKept: true });
        }
        if (k.status !== 'cloaked') {
          return sendJson(res, 409, { error: 'not-cloaked', status: k.status, detail: 'This key is already raw or broken; there is no cloak connection to remove.' });
        }
        if (req._historyOperation) Object.assign(req._historyOperation, {
          credentialId: k.credentialId, bindingId: k.bindingId, appName: hitApp.name,
        });
        if (k.source === 'service') {
          try { await ctx.serviceWriter.read(hitApp, k); }
          catch { return sendJson(res, 409, { error: 'service-changed' }); }
        }
        const check = k.source !== 'service' && hitApp.serviceDiscovery && (restoreForRemoval || reconnect || k.origin === 'consumer' || !k.bindingId)
          ? k.overrideReason || await ctx.checkDesktop(hitApp, k.providerId, k) : null;
        if (check === 'request-active' || ctx.requestActive(k.bindingId, k.credentialId)) {
          return sendJson(res, 409, { error: 'request-active', detail: 'Wait for the current request to finish, then retry.' });
        }
        if (check === 'activity-unknown') {
          return sendJson(res, 409, { error: check, detail: 'Could not verify session activity. Check the running app and retry.' });
        }
        if (check) return sendJson(res, 409, { error: 'service-changed', detail: 'Run Deep Scan before changing this connection.' });
        if (reconnect || (!restoreForRemoval && k.bindingId && k.origin !== 'consumer')) {
          const rec = registry.getByReference(k.reference);
          if (!rec?.bindingId || hitApp.missing || hitApp.needsApproval || !matchesBinding(hitApp, k, rec) ||
              k.baseUrl !== k.refUrl || reconnect !== !!k.disconnected || k.origin === 'consumer') {
            return sendJson(res, 409, { error: 'binding-changed', detail: 'Rescan this app before trying again.' });
          }
          if (!registry.setDisconnected(rec.id, rec.bindingId, k.reference, !reconnect)) {
            return sendJson(res, 409, { error: 'binding-changed' });
          }
          scanResultCache.invalidate();
          modelCalls.delete(k.bindingId);
          const status = reconnect ? 'awaiting-connection' : 'disconnected';
          historyStore.append({ kind: 'event', event: { action: reconnect ? 'reconnect' : 'disconnect', subject: appId, verdict: 'success', reason: status } });
          return sendJson(res, 200, { status, credentialKept: true, app: appId, keyId });
        }
        const rawValue = k.credentialId ? secretsById.get(k.credentialId) : undefined;
        if (rawValue === undefined) {
          return sendJson(res, 409, { error: 'secret-unreadable', detail: 'The vault holds no value for this reference, so the real key cannot be restored from it.' });
        }
        const entry = await uncloakOneKey({ app: hitApp, k, rawValue, changes: [], pause: payload.disconnect === true });
        if (entry.status !== 'raw') {
          historyStore.append({ kind: 'event', event: { action: 'uncloak', subject: entry.reference, verdict: 'blocked', reason: entry.error } });
          return sendJson(res, entry.status === 'skipped' ? 409 : 500, { status: entry.status, error: entry.error, credentialKept: true, keyId: k.keyId, app: appId });
        }
        if (k.source !== 'service' && hitApp.providerLayout?.desktop) await ctx.refreshDesktop(hitApp, k.providerId, registry.get(k.credentialId)?.upstream?.baseUrl);
        if (restoreForRemoval || payload.disconnect === true) {
          modelCalls.delete(k.bindingId);
          scanResultCache.invalidate();
          historyStore.append({ kind: 'event', event: { action: 'disconnect', subject: appId, verdict: 'success', reason: 'restored-to-app' } });
          return sendJson(res, 200, { status: 'disconnected', credentialKept: true });
        }
        const after = scanApps(buildVaultView(), { keyIdSecret, values: true, ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl });
        modelCalls.delete(k.bindingId);
        let still = false;
        for (const a of after.apps) {
          if (a.serviceKeys?.some(s => s.credentialId === k.credentialId)) still = true;
          for (const cfg of a.configs) {
            for (const kk of cfg.keys) {
              if ((kk.status === 'cloaked' || kk.status === 'mismatch-ref-url') && kk.credentialId === k.credentialId) still = true;
            }
          }
        }
        const retained = registry.get(k.credentialId);
        still ||= !!(retained?.bindings?.length || retained?.pausedSlots?.length);
        // Keep credentials that are still used by another slot.
        if (!still) deleteCredentialRecord(k.credentialId, false, { instantForget: false });
        scanResultCache.invalidate();
        historyStore.append({ kind: 'event', event: { action: 'uncloak', subject: entry.reference, verdict: 'success', reason: appId } });
        logger.event('apps-uncloak', { app: appId, credentialKept: still });
        return sendJson(res, 200, { status: 'raw', verified: entry.verified, credentialKept: still, keyId: k.keyId, app: appId, scan: stripValues(withKnownApps(after)) });
      } finally {
        cloakAllBusy = false;
      }
    }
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
      const newValue = payload?.value;
      if (typeof newValue !== 'string' || newValue.length === 0 || newValue.length > MAX_SECRET_CHARS) {
        return sendJson(res, 400, { error: 'invalid_value' });
      }
      syncSecrets();
      const rec = registry.get(refreshMatch[1]);
      if (!rec || rec.status !== 'active') return sendJson(res, 404, { error: 'not_found' });
      const shared = rec.bindings?.length > 1 || rec.pausedSlots?.length > 0;
      let selected;
      if (payload.targetId && !cloakAllBusy) {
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
      if (shared) {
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
        secretsById.set(credentialId, newValue);
        redactor.register(newValue, credentialId);
        modelCalls.delete(selected.bindingId);
        broadcastScanChanged();
        logger.security('binding-refreshed', { id: credentialId.slice(0, 12), bindingId: selected.bindingId });
        return sendJson(res, 200, { ok: true, credentialId, reference: selected.reference,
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
      secretsById.set(rec.id, newValue);
      if (typeof oldValue === 'string') redactor.unregister(oldValue);
      redactor.register(newValue, rec.id);
      logger.security('credential-refreshed', { id: rec.id.slice(0, 12) });
      return sendJson(res, 200, {
        ok: true,
        reference: rec.reference,
        note: 'Key saved under the same reference. Test each app with the new key before you revoke the old key at the provider.',
      });
    }
    // security-v2: the version view. The deployed version and staged flag come from the deploy
    // stamp; the git probe is cached for 60 s (fresh=1 bypasses it after an install) and is
    // injectable for tests. The page gets facts only, installing stays in the Shield's hands.
    if (req.method === 'GET' && url.pathname === '/admin/version') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('version-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The version check is a dashboard view.' });
      }
      const versionCache = await versionDriftCache(url.searchParams.get('fresh') === '1');
      // drift 'unknown' = the deploy stamp names a repository we cannot read.
      return sendJson(res, 200, {
        running: versionCache.running,
        available: versionCache.available,
        updateAvailable: versionCache.updateAvailable,
        drift: versionCache.drift,
        deployedVersion: versionCache.deployedVersion,
        buildVerified: versionCache.buildVerified,
        updateRequest: currentUpdate(),
      });
    }
    if (req.method === 'POST' && url.pathname === '/admin/update/run') {
      // the silent SYSTEM lane is closed. The update is ONE UAC prompt
      // from the Shield tray again (Cloak update), so the page cannot install behind it.
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('update-run-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The update is a dashboard action.' });
      }
      logger.security('update-run-lane-closed', { scope });
      /* Queue and verify the update through Shield. */
      return sendJson(res, 410, { error: 'update_lane_closed', hint: 'Install the staged build from the Cloak Shield tray (Cloak update); Windows asks once.' });
    }
    if (req.method === 'POST' && url.pathname === '/admin/verify-outgoing') {
      // M3 (audit 2026-11-12): admin scope only. answers "does this text contain a stored secret".
      if (scope !== 'admin') {
        logger.security('verify-outgoing-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The leak check is an administrator tool — open Cloak with the admin link.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const text = typeof payload?.text === 'string' ? payload.text : '';
      const matched = countLeaks(text);
      return sendJson(res, 200, { clean: matched === 0, checkedSecrets: secretsById.size, matchedCount: matched });
    }
    if (req.method === 'GET' && url.pathname === '/admin/status') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('status-read-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Status is a dashboard view.' });
      }
      return sendJson(res, 200, {
        ok: true,
        mode: demo ? 'demo' : 'production',
        // identity wall live mode: 'observe' | 'enforce'. the owner flips it for the doctor.
        identityMode,
        vaultMode,
        storageMode: store.storageModeName,
        credentialCount: registry.list().length,
        providers: providerNames(demo, customProviders()),
        modelBackendConfigured: demo || Boolean(modelBackendUrl),
        proxyBaseUrl,
        supportedSurface: 'cloak-composer',
        // shield state for the master switch: armed from the ack/arm file, connected from the pid file.
        shieldCapture: currentCopy(),
        shieldArmed: lastKnownArmed(),
        // tray pause: a PAUSE under the master, never a kill.
        shieldPaused: shieldPausedReported === true,
        shieldConnected: shieldRunningNow(),
        shieldCommandPending: shieldCommandQueue.length > 0,
        // Reveal protection (owner design 2026-11-13) + decoy state for the dashboard.
        revealMode,
        revealSessionActive,
        decoyCount: registry.list().filter((r) => r.decoy).length,
        lastDecoyHit: lastDecoyHitAt,
      });
    }
    // ---- Service diagnostics (build contract §4; page or admin token, metadata only) ----
    // SERVICE-SIDE checks only: what the running service can honestly verify about itself
    // (vault integrity from its own open store/registry, storage mode, provider count, default
    // port, Shield pid liveness). NEVER any secret material, statuses, counts, names only.
    // The isolation boundary probe is a USER-context check and stays in `cloak doctor` (run
    // non-elevated); the response says so instead of pretending the boundary was tested here.
    if (req.method === 'POST' && url.pathname === '/admin/service/diagnostics') {
      // Scope: page + admin (metadata-only checks; the dashboard renders them).
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('diagnostics-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Diagnostics are a dashboard view.' });
      }
      const checks = [];
      // storage mode in plain words (audit A5): warn when the key file travels with the vault.
      checks.push({ id: 'storage', status: store.storageModeName === 'weak-fallback' ? 'warn' : 'ok', summary: `Vault storage: ${store.storageModeLabel}` });
      syncSecrets();
      const recs = registry.list();
      let good = 0;
      for (const rec of recs) {
        try { store.get(rec.id); good++; } catch {  }
      }
      checks.push(good === recs.length
        ? { id: 'vault', status: 'ok', summary: `Vault opens; ${good} credential(s) decrypt cleanly` }
        : { id: 'vault', status: 'fail', summary: `${recs.length - good} of ${recs.length} credential(s) fail to decrypt or are missing` });
      const custom = customProviders();
      checks.push(customCache.errors.length
        ? { id: 'providers', status: 'warn', summary: `${providerNames(demo, custom).length} provider(s); ${customCache.errors.length} custom provider(s) failed to load` }
        : { id: 'providers', status: 'ok', summary: `${providerNames(demo, custom).length} provider(s) configured` });
      // default-port occupancy: ok when THIS service owns 8787, in-use otherwise.
      const DEFAULT_PORT = 8787;
      if (ctx.boundPort === DEFAULT_PORT) {
        checks.push({ id: 'port', status: 'ok', summary: `Default port ${DEFAULT_PORT} is served by this service` });
      } else {
        const probe = await new Promise((resolve) => {
          const srv = net.createServer();
          srv.once('error', (e) => resolve({ inUse: true, code: e.code }));
          srv.listen(DEFAULT_PORT, '127.0.0.1', () => srv.close(() => resolve({ inUse: false })));
        });
        checks.push(probe.inUse
          ? { id: 'port', status: 'warn', summary: `Port ${DEFAULT_PORT} is in use by another process`, hint: 'The default service port is taken; this service runs on ' + ctx.boundPort + '.' }
          : { id: 'port', status: 'ok', summary: `Port ${DEFAULT_PORT} is free (this service runs on ${ctx.boundPort})` });
      }
      // shield pid liveness: the doctor's check, reused.
      const shieldCheck = checkShieldRunning(shieldStateDir);
      checks.push({
        id: 'shield',
        status: shieldCheck.status === 'ok' ? 'ok' : 'warn',
        summary: shieldCheck.summary,
        ...(shieldCheck.hint ? { hint: shieldCheck.hint } : {}),
      });
      const note = 'Service-side checks only. The isolation boundary probe is a USER-context check and lives in `cloak doctor` (run it non-elevated). No secret material is reported — statuses, counts and names only.';
      logger.event('service-diagnostics', { checks: checks.length });
      return sendJson(res, 200, { checks, note });
    }
    // ---- Service restart (build contract §4; client or admin token) --------------------------
    // The service restarts its own scheduled task (schtasks /End + /Run). It answers 202
    // FIRST (the response is flushed; the page toasts and reconnects), then schedules the
    // restart after ~300 ms. Guard: only meaningful when the service actually runs as the
    // isolated scheduled task, an inline `cloak run` is honestly refused (409).
    if (req.method === 'POST' && url.pathname === '/admin/service/restart') {
      // M5 (audit 2026-11-12): admin only. a restart wipes in-memory reveal grants and rate limits.
      if (scope !== 'admin') {
        logger.security('service-restart-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Restarting the service is an administrator action — open Cloak with the admin link.' });
      }
      if (!runsAsTask) {
        logger.security('service-restart-refused', { reason: 'inline-mode' });
        return sendJson(res, 409, { error: 'inline-mode', hint: 'restart via the task scheduler or the tray' });
      }
      logger.security('service-restart-requested', { taskName: serviceTaskName });
      sendJson(res, 202, { status: 'restarting', taskName: serviceTaskName });
      const t = setTimeout(() => {
        Promise.resolve((typeof options.restartScheduler === 'function' ? options.restartScheduler : defaultRestartScheduler)(serviceTaskName))
          .then((r) => logger.event('service-restart-scheduler', { ended: !!(r && r.ended), started: !!(r && r.started) }))
          .catch((e) => logger.security('service-restart-failed', { message: String(e?.message || e).slice(0, 120) }));
      }, 300);
      t.unref?.();
      return;
    }
    // ---- Shield arm command channel (build contract §4; page -> service -> Shield) -----------
    // GET (the Shield's poll): returns the ONE pending command and LEAVES it pending until the
    // ACK consumes it; doubles as the liveness heartbeat. POST from the page: stores a pending
    // {id, action, ts} (in memory + <dataDir>/shield-cmd.json, overwritten per command). If the
    // Shield has not polled within the stale window, the page gets an honest 'pending' instead
    // of 'sent'. ACK: the Shield reports it applied the command; the service consumes then.
    if (req.method === 'GET' && url.pathname === '/admin/shield/command') {
      // P4/P7 closed: the command channel (+ alert relay) is page -> service -> Shield.
      if (scope !== 'shield') {
        logger.security('shield-command-read-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only', hint: 'The command channel is the Cloak Shield\'s own poll.' });
      }
      shieldSeenAt = Date.now();
      const alert = shieldAlertQueue.shift() || null;
      return sendJson(res, 200, {
        command: shieldCommandQueue[0] || null,
        pendingCommands: shieldCommandQueue.length,
        armed: lastKnownArmed(),
        // the tray pause as this service last heard it.
        paused: shieldPausedReported === true,
        alert,
        pendingAlerts: shieldAlertQueue.length,
        revealMode,
        // A9 (audit 2026-11-28): the port we ACTUALLY bound. the Shield's broker needs it.
        port: ctx.boundPort,
        pipe: ctx.pipeLane ? ctx.pipeLane.pipeName : null,
      });
    }
    if (req.method === 'POST' && url.pathname === '/admin/shield/command') {
      // P4 closed: only admin mints arm/disarm directly; the page queues an update request.
      if (scope !== 'admin') {
        logger.security('shield-command-write-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Shield commands are an owner action — the dashboard switch or the admin link.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const action = payload?.action;
      if (action !== 'arm' && action !== 'disarm') return sendJson(res, 400, { error: 'invalid_action' });
      // finding 5 (2026-11-20): queue, never overwrite a pending command.
      const id = issueShieldCommand(action);
      const armed = action === 'arm';
      if (!shieldConnectedNow()) {
        return sendJson(res, 200, { status: 'pending', id, action, armed, note: 'shield not seen recently' });
      }
      return sendJson(res, 200, { status: 'sent', id, action, armed });
    }
    /* Queue and verify the update through Shield. */
    if (req.method === 'POST' && url.pathname === '/admin/shield/update') {
      // the one-UAC install is the tray's again. security boundary: a
      // page token may only QUEUE; the Shield polls with its own token and runs it.
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('shield-update-request-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Only the dashboard or the admin link can request an update.' });
      }
      const active = currentUpdate();
      if (active?.state === 'installing') return sendJson(res, 409, { error: 'update_in_progress' });
      if (active?.state === 'queued') return sendJson(res, 200, { status: 'pending', id: active.id });
      const inline = !shieldConnectedNow();
      if (inline && Date.now() - inlineSeen >= SHIELD_STALE_MS) {
        logger.security('shield-update-refused-offline', {});
        return sendJson(res, 409, {
          error: 'shield_not_connected',
          hint: 'The Cloak Shield is not connected to the service. Use the tray icon: Cloak update.',
        });
      }
      const pending = shieldCommandQueue.find((c) => c.action === 'update');
      const id = inline ? crypto.randomBytes(8).toString('hex') : (pending ? pending.id : issueShieldCommand('update'));
      updateRequest = { id, state: 'queued', inline, at: Date.now() };
      logger.security('shield-update-requested', { id, connected: true });
      return sendJson(res, 200, { status: pending ? 'pending' : 'sent', id });
    }
    // ---- Shield state report ------------------------------------
    // The tray PAUSE lives in the Shield, so the Shield is the only truth for it. It is
    // REPORTED here on change and never commanded from this side (the master switch is
    // /admin/shield/toggle). The poll hands the cached value back, so a service restart
    // converges within one tick instead of silently forgetting a pause the Shield still has.
    if (req.method === 'POST' && url.pathname === '/admin/shield/state') {
      if (scope !== 'shield') {
        logger.security('shield-state-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only', hint: 'Shield state is reported by the Cloak Shield itself.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (isReference(payload?.capturedReference)) {
        syncSecrets();
        const rec = registry.getByReference(payload.capturedReference);
        const value = rec && secretsById.get(rec.id);
        if (!value || rec.decoy || rec.bindingId || rec.status !== 'active' ||
            crypto.createHmac('sha256', value).update(rec.reference).digest('hex') !== payload.proof) {
          return sendJson(res, 409, { error: 'capture-unavailable' });
        }
        latestCopy = { id: rec.id, reference: rec.reference, proof: payload.proof, order: ++copyOrder,
          captureId: crypto.randomBytes(24).toString('hex') };
        copied.set(rec.id, copyOrder);
        sendScanEvent('shield-copy', {});
      }
      if (typeof payload?.paused === 'boolean' && payload.paused !== shieldPausedReported) {
        shieldPausedReported = payload.paused;
        logger.event('shield-pause-reported', { paused: payload.paused });
      }
      if (payload?.updateId && currentUpdate()?.id === payload.updateId && !updateRequest.inline
        && updateRequest.state === 'installing' && ['cancelled', 'failed'].includes(payload.updateState)) {
        updateRequest.state = payload.updateState;
      }
      return sendJson(res, 200, { ok: true, paused: shieldPausedReported === true });
    }
    if (req.method === 'POST' && url.pathname === '/admin/shield/command/ack') {
      // the command ack is the SHIELD's own report; a page-token holder cannot consume it.
      if (scope !== 'shield') {
        logger.security('shield-command-ack-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only', hint: 'The command ack is the Cloak Shield\'s own channel.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof payload?.id !== 'string' || !payload.id || typeof payload?.armed !== 'boolean') {
        return sendJson(res, 400, { error: 'invalid_ack' });
      }
      const ackedIdx = shieldCommandQueue.findIndex((c) => c.id === payload.id);
      if (ackedIdx >= 0) {
        if (shieldCommandQueue[ackedIdx].action === 'update' && updateRequest?.id === payload.id) {
          updateRequest.state = 'installing';
        }
        shieldCommandQueue.splice(ackedIdx, 1);
        persistShieldCommand(); 
      }
      // tray pause is REPORTED by the Shield, never commanded.
      const pausedNow = typeof payload?.paused === 'boolean'
        ? payload.paused
        : (shieldLastAck ? shieldLastAck.paused === true : false);
      shieldLastAck = { id: payload.id, armed: payload.armed, paused: pausedNow, at: new Date().toISOString() };
      shieldPausedReported = pausedNow;
      persistArmState(payload.armed);
      logger.event('shield-command-acked', { armed: payload.armed, paused: pausedNow });
      return sendJson(res, 200, { ok: true });
    }
// ---- Shield MASTER toggle -----------------
    // {on:true} = start + arm (already-running -> armed via the channel; else create/ensure the
    //   CloakShield task, schtasks /Run, poll the pid file ~10 s, push arm). failures are
    //   honest: {status:'failed', hint}, never a fake success.
    // {on:false} = disarm + stop (disarm stays pending in shield-cmd.json; then /End +
    //   tree-kill + clear the pid file).
    // one toggle at a time (P1/P2 2026-11-08): concurrent POST -> 409. the OFF path carries a
    // supersession guard, a pid-generation guard, an honest 'stop-failed' 503, and clears its
    // own unacked quit (P1-1).
    if (req.method === 'POST' && url.pathname === '/admin/shield/toggle') {
      // the Shield switch is the MASTER control and NEVER asks (the
      // tray-confirm here added friction with no security). admin + page execute; shield/mcp
      // refused. identity BEFORE body.
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('shield-toggle-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The Shield switch is an owner control — the dashboard or the admin link.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof payload?.on !== 'boolean') {
        return sendJson(res, 400, { error: 'invalid_on', detail: 'Body must be {"on":true|false}.' });
      }
      // P1-2 fix (2026-11-08): one server-side slot. overlapping toggles get 409.
      if (shieldToggleInFlight) {
        logger.security('shield-toggle-busy-refused', {});
        return sendJson(res, 409, { error: 'toggle_in_progress', detail: 'A Shield switch is already settling — wait for it to finish, then try again.' });
      }
      shieldToggleInFlight = true;
      try {
      if (payload.on) {
        if (shieldRunningNow()) {
          // master semantics: ON = start + ARM. a running Shield with cloak off gets armed, not restarted.
          issueShieldCommand('arm');
          logger.event('shield-toggle-already-running', { armed: lastKnownArmed() });
          return sendJson(res, 200, { status: 'already-running' });
        }
        // ensure the task exists, lazily + idempotently. wrapper file + task XML are rewritten on version drift.
        let taskRegistration = null; 
        try {
          writeShieldLaunchWrapper();
          const ex = await (shieldRunner.query ? shieldRunner.query() : shieldRunner.exists());
          if (!ex.ok) {
            let xmlCreated = false;
            const xmlPath = (typeof shieldRunner.createXml === 'function') ? writeShieldTaskXml({ resolveOwnerSid: () => resolveOwnerSid(options, ownerContext), shieldStateDir, shieldXmlCommand, shieldXmlArguments, shieldTaskXmlPath }) : null;
            if (xmlPath) {
              const created = await shieldRunner.createXml(xmlPath);
              if (created.ok) xmlCreated = true;
              else logger.security('shield-toggle-xml-create-failed', { output: String(created.output || '').slice(0, 200) });
            } else if (typeof shieldRunner.createXml === 'function') {
              logger.security('shield-toggle-owner-unresolved', { hint: 'no owner username — XML principal skipped, plain /Create fallback' });
            }
            if (!xmlCreated) {
              const created = await shieldRunner.create();
              if (!created.ok) {
                logger.security('shield-toggle-task-create-failed', { output: String(created.output || '').slice(0, 200) });
                return sendJson(res, 503, {
                  status: 'failed',
                  hint: 'Could not register the CloakShield task (XML and plain /Create both failed: ' + String(created.output || '').slice(0, 120) + '). Register the CloakShield task (elevated) or start via login autostart.',
                });
              }
              taskRegistration = 'plain-create';
            } else {
              taskRegistration = 'xml';
            }
          } else if (typeof shieldRunner.queryXml === 'function') {
            // stale-action refresh: an old registration is re-registered. never a fake success.
            let actual = '';
            try {
              const q = await shieldRunner.queryXml();
              actual = q && q.ok ? String(q.output || '') : '';
            } catch { actual = ''; }
            if (!actual) {
              // Unreadable definition: treat as stale and re-register (never a fake success).
              logger.security('shield-toggle-task-definition-unreadable', {});
            }
            const norm = actual.toLowerCase().replace(/&quot;/g, '"');
            const cmdStale = !norm.includes(`<command>${shieldXmlCommand.toLowerCase()}</command>`);
            const argsStale = !norm.includes(`<arguments>//nologo "${shieldWrapperPath.toLowerCase()}"</arguments>`);
            if (!actual || cmdStale || argsStale) {
              const xmlPath = (typeof shieldRunner.createXml === 'function') ? writeShieldTaskXml({ resolveOwnerSid: () => resolveOwnerSid(options, ownerContext), shieldStateDir, shieldXmlCommand, shieldXmlArguments, shieldTaskXmlPath }) : null;
              if (xmlPath) {
                const created = await shieldRunner.createXml(xmlPath);
                if (created.ok) {
                  taskRegistration = 'xml';
                  logger.event('shield-toggle-task-refreshed', { reason: !actual ? 'unreadable' : 'stale' });
                } else {
                  logger.security('shield-toggle-task-refresh-failed', { output: String(created.output || '').slice(0, 200) });
                }
              }
            }
          }
        } catch (e) {
          logger.security('shield-toggle-task-check-failed', { message: String(e?.message || e).slice(0, 120) });
          return sendJson(res, 503, {
            status: 'failed',
            hint: 'Could not register the CloakShield task (' + String(e?.message || e).slice(0, 80) + '). Register the CloakShield task (elevated) or start via login autostart.',
          });
        }
        // A1-R: who owns the broker port BEFORE we start the Shield.
        const brokerOwnerBefore = await identity.brokerOwner().catch(() => null);
        const started = await shieldRunner.start();
        if (!started.ok) {
          logger.security('shield-toggle-run-failed', { output: String(started.output || '').slice(0, 200) });
          return sendJson(res, 503, {
            status: 'failed',
            hint: 'schtasks /Run CloakShield failed. Register the CloakShield task (elevated) or start via login autostart.',
          });
        }
        // Poll the pid file for a live pid (the Shield writes shield.pid on boot).
        const timeoutMs = Number.isInteger(options.shieldStartTimeoutMs) ? options.shieldStartTimeoutMs : 10000;
        const stepMs = Number.isInteger(options.shieldStartPollMs) ? options.shieldStartPollMs : 250;
        const deadline = Date.now() + timeoutMs;
        let pid = null;
        while (Date.now() < deadline) {
          if (shieldRunningNow()) {
            try { pid = parseInt(fs.readFileSync(shieldPidPath, 'utf8'), 10) || null; } catch { pid = null; }
            break;
          }
          await new Promise(r => setTimeout(r, Math.min(stepMs, Math.max(1, deadline - Date.now()))));
        }
        if (!pid) {
          logger.security('shield-toggle-start-timeout', { pidFile: shieldPidPath, timeoutMs });
          return sendJson(res, 503, {
            status: 'failed',
            hint: `The Shield process did not appear within ${Math.round(timeoutMs / 1000)}s (no live pid in ${shieldPidPath}). Check shield.log and the CloakShield task in Task Scheduler.`,
          });
        }
        // master switch semantics: a fresh Shield boots ARMED regardless of any persisted state.
        issueShieldCommand('arm');
        logger.event('shield-toggle-started', { pid, registration: taskRegistration || 'existing-task' });
        armBrokerPinSoon(brokerOwnerBefore);
        // provenance: 'xml' when created via the owner-principal XML, else 'plain-create'.
        return sendJson(res, 200, taskRegistration === 'xml'
          ? { status: 'started', pid }
          : { status: 'started', pid, note: taskRegistration === 'plain-create'
            ? 'registered via plain /Create (no owner-principal XML) — verify the tray icon appears'
            : undefined });
      }
      // OFF: disarm + stop. graceful first; the kill is the backup.
      const shieldWasRunning = shieldRunningNow();
      const commandId = crypto.randomBytes(8).toString('hex');
      // finding 5: enqueue the quit, never overwrite.
      enqueueShieldCommand(shieldWasRunning
        ? { id: commandId, action: 'quit', disarm: true, ts: new Date().toISOString() }
        : { id: commandId, action: 'disarm', ts: new Date().toISOString() }); 
      let pid = null;
      try { pid = parseInt(fs.readFileSync(shieldPidPath, 'utf8'), 10) || null; } catch {  }
      const originalPid = pid; 
      if (shieldWasRunning && originalPid) {
        // /End legitimately fails when no task instance is running; only called after the graceful path.
        await shieldRunner.end();
        // give the Shield's poll time to see 'quit', ack and exit before the kill.
        const graceMs = Number.isInteger(options.shieldStopGraceMs) ? options.shieldStopGraceMs : 6000;
        const stepMs = 200;
        let superseded = false;
        const graceDeadline = Date.now() + graceMs;
        while (Date.now() < graceDeadline && fs.existsSync(shieldPidPath) && shieldRunningNow()) {
          // supersession guard (P1-2): if OUR quit is no longer the head, a later toggle owns the stop.
          if (!shieldCommandQueue.some((c) => c.id === commandId) && shieldCommandQueue.length) { superseded = true; break; }
          await new Promise(r => setTimeout(r, Math.min(stepMs, Math.max(1, graceDeadline - Date.now()))));
        }
        if (superseded) {
          logger.event('shield-toggle-superseded', { commandId, pending: (shieldCommandQueue[0] && shieldCommandQueue[0].action) || null });
          return sendJson(res, 200, { status: 'superseded', note: 'A newer Shield command took over during the stop — kill skipped, pid file and heartbeat untouched.' });
        }
        try { pid = parseInt(fs.readFileSync(shieldPidPath, 'utf8'), 10) || null; } catch { pid = null; }
        if (pid && pid !== originalPid && processAlive(pid)) {
          // generation guard (P1-2): a DIFFERENT live Shield owning the pid file is never tree-killed.
          logger.event('shield-toggle-stale-generation', { commandId, originalPid, freshPid: pid });
          return sendJson(res, 200, { status: 'superseded', note: 'A fresh Shield process appeared mid-stop — it will consume the pending quit.' });
        }
      }
      // backup tree-kill, but ONLY the generation this OFF decided to stop.
      let stopTarget = null;
      if (shieldWasRunning && originalPid && pid === originalPid && shieldRunningNow()) stopTarget = originalPid;
      if (stopTarget !== null) {
        const killed = await shieldRunner.killPid(stopTarget);
        if (!killed.ok) logger.security('shield-toggle-kill-failed', { pid: stopTarget, output: String(killed.output || '').slice(0, 200) });
      }
      // honest stop answer (P2-1): a still-alive target reports failure, not success.
      if (stopTarget !== null && shieldRunningNow()) {
        // poison-quit clearing applies here too (P1-1).
        const poisonIdx = shieldCommandQueue.findIndex((c) => c.id === commandId && c.action === 'quit');
        if (poisonIdx >= 0) {
          shieldCommandQueue.splice(poisonIdx, 1);
          persistShieldCommand();
        }
        logger.security('shield-toggle-stop-failed', { pid: stopTarget });
        return sendJson(res, 503, { status: 'stop-failed', pid: stopTarget, note: 'The Shield process did not stop (kill failed). Pid file and heartbeat are left intact — try again.' });
      }
      // guarded pid-file cleanup (P2-2): never delete an entry a live foreign process owns.
      let currentPid = null;
      try { currentPid = parseInt(fs.readFileSync(shieldPidPath, 'utf8'), 10) || null; } catch { currentPid = null; }
      if (currentPid === null || currentPid === originalPid || !processAlive(currentPid)) {
        try { fs.rmSync(shieldPidPath, { force: true }); } catch {  }
      }
      if (!shieldRunningNow()) {
        shieldSeenAt = 0; 
      }
      // poison-quit clearing (P1-1): a quit that was never acked is cleared, so a stale
      // command cannot block the next logon autostart.
      const unackedQuitIdx = shieldCommandQueue.findIndex((c) => c.id === commandId && c.action === 'quit');
      if (unackedQuitIdx >= 0) {
        shieldCommandQueue.splice(unackedQuitIdx, 1);
        persistShieldCommand();
      }
      logger.event('shield-toggle-stopped', { pid: originalPid, graceful: !!(shieldWasRunning && !shieldRunningNow()) });
      return sendJson(res, 200, { status: 'stopped' });
      } finally {
        shieldToggleInFlight = false; 
      }
    }
    return sendJson(res, 404, { error: 'not_found' });
  }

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

  function isPrivateAddress(ip) {
    return require('../cloak-core/policy').isPrivateAddress(ip);
  }

  // split contract Unit 2: the S9 forward-time DNS recheck lives in ./proxyDial.
  const assertForwardResolution = createForwardResolution({ dnsLookup: options.dnsLookup, logger, historyStore });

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
      captureCaller(req.socket, scanCache?.callerApps || []).then(caller => {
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

  async function handleProxyInner(req, res, url, trace, respond, startedAt) {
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
    if (record.bindingId) {
      trace.bindingId = record.bindingId;
      if (!trace.probe && req.method === 'POST' && /\/(?:chat\/completions|responses|messages)\/?$/.test(url.pathname)) {
        const id = record.bindingId;
        // Reinstalling in the same slot keeps its ID but gets a fresh reference.
        const previous = modelCalls.get(id);
        const evidence = previous?.reference === record.reference ? previous : { reference: record.reference };
        modelCalls.set(id, evidence);
        trace.modelResult = 'unconfirmed';
        res.once('finish', () => {
          if (trace.modelResult === 'confirmed') {
            if (modelCalls.get(id) !== evidence) return;
            evidence.at = Date.now();
            sendScanEvent('model-call', { id, at: evidence.at });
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
        decision.target.search = scrubText(searchToScrub, { stored: queryStored, autocloak: 'off' }).text;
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
        const scrubbed = scrubText(plain.toString('utf8'), { stored: bodyStored, autocloak: 'off' });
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
      key = store.get(record.id);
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
    const upstreamAbort = new AbortController();
    if (res.destroyed) upstreamAbort.abort();
    else res.once('close', () => { if (!res.writableFinished) upstreamAbort.abort(); });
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
        const observer = require('./modelResult').modelResult(/^text\/event-stream\b/i.test(outHeaders['content-type'] || ''));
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

  function handleStatic(req, res, url) {
    const entry = STATIC_FILES[url.pathname];
    if (!entry || (req.method !== 'GET' && req.method !== 'HEAD')) return sendJson(res, 404, { error: 'not_found' });
    const [file, type] = entry;
    try {
      let content = fs.readFileSync(path.join(COMPOSER_DIR, file));
      if (file.startsWith('docs/') && file.endsWith('.html')) {
        const dashboard = fs.readFileSync(path.join(COMPOSER_DIR, 'index.html'), 'utf8');
        const word = dashboard.match(/<h1 class="brand-word"[^>]*>([\s\S]*?)<\/h1>/);
        if (word) content = Buffer.from(content.toString().replace('<span class="doc-word">Cloak</span>', () =>
          '<span class="doc-word">' + word[1] + '</span>'));
      }
      res.writeHead(200, {
        'content-type': type,
        'content-length': content.length,
        'cache-control': 'no-store',
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
        // CSP connect-src admits the Shield broker's loopback port (8788): the dashboard's
        // reveal hop needs it. F05-3: form-action is not inherited from default-src. the
        // script-src hash is load-bearing: do not touch it.
        'content-security-policy': "default-src 'self'; script-src 'self' 'sha256-HAvP6J2eZfJdpnDD8ZjsKrngogJSZNGzWccLAqI11Ik='; style-src 'self'; connect-src 'self' http://127.0.0.1:8788 http://localhost:8788; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
        'referrer-policy': 'no-referrer',
      });
      res.end(req.method === 'HEAD' ? undefined : content);
    } catch {
      sendJson(res, 500, { error: 'static_unavailable' });
    }
  }

  // ---------------------------------------------------------------- router

  // ---- Open-lane posture: CORS, preflight, body type (audit A8, 2026-11-28) --------------
  // The posture written down, because the code had none and one accident hid another. The
  // service answers CORS on exactly three lanes, /llm/*, /api/chat, /proxy/*, and only
  // for a LOOPBACK Origin, reflected one at a time (never `*`). Those are the lanes local
  // tools drive (README: "the local pass-through"), so a page served from another local
  // port may use them; a page from anywhere else gets no allow-origin, its preflight fails,
  // and it never reaches the operator's model budget. /admin/* stays exactly as it was: no
  // CORS headers and no preflight answer, so a foreign page still cannot drive it.
  function isOpenLane(pathname) {
    return pathname === '/api/chat' || pathname === '/llm' || pathname.startsWith('/llm/')
      || pathname === '/proxy' || pathname.startsWith('/proxy/');
  }
  const LOOPBACK_ORIGIN = /^https?:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?$/;
  function applyOpenLaneCors(req, res) {
    const origin = String(req.headers.origin || '');
    if (!LOOPBACK_ORIGIN.test(origin)) return false;
    res.setHeader('access-control-allow-origin', origin);
    res.setHeader('vary', 'origin');
    return true;
  }
  function answerPreflight(req, res, corsAllowed) {
    if (corsAllowed) {
      // the requested header list is echoed; safe with a pinned origin set.
      res.setHeader('access-control-allow-methods', 'GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS');
      res.setHeader('access-control-allow-headers', String(req.headers['access-control-request-headers'] || 'authorization, content-type'));
      res.setHeader('access-control-max-age', '600');
    }
    res.writeHead(204, { 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    res.end();
  }
  // A8 + F01-2 (audit 2026-11-28): open lanes take only non-simple body types. a foreign
  // page could post JSON as text/plain in no-cors mode, no preflight, and spend the model
  // budget. application/json and application/octet-stream are the two non-simple ones.
  const OPEN_LANE_SIMPLE_TYPES = new Set(['text/plain', 'application/x-www-form-urlencoded', 'multipart/form-data']);
  const OPEN_LANE_BODY_TYPES = new Set(['application/json', 'application/octet-stream']);
  function openLaneBodyTypeOk(req) {
    if (req.method !== 'POST' && req.method !== 'PUT' && req.method !== 'PATCH') return true;
    if (req.headers['content-type'] === undefined) return req.headers.origin === undefined;
    const type = String(req.headers['content-type']).split(';')[0].trim().toLowerCase();
    if (OPEN_LANE_BODY_TYPES.has(type)) return true;
    if (!OPEN_LANE_SIMPLE_TYPES.has(type)) return true; 
    return req.headers.origin === undefined;
  }

  // protection core: one handler, two transports. the pipe
  // dispatches through the exact same code paths. /proxy, /llm and static stay TCP by policy.
  async function handleTcpRequest(req, res) {
    // security-v2: kernel identity resolves at connection time and rides the request. hot
    // lanes never wait for it; lanes that need it handle the pending case themselves.
    const connSock = req.socket;
    req.identity = (connSock && connSock._cloakIdentity) || null;
    // request-level stun cut too: the parser can beat the socket gate's destroy.
    if (identity.mode === 'enforce' && req.identity
        && identity.isStunned(req.identity.pid, req.identity.image).stunned) {
      connSock.destroy();
      return;
    }
    if (!hostOk(req)) {
      return sendJson(res, 403, { error: 'forbidden_host' });
    }
    // F01-4 (audit 2026-11-28): fold a leading // on the RAW target BEFORE the URL parse
    // (folding after the parse is dead code), and only when the first segment is a local
    // route. /proxy/v1/http://evil.example keeps its :// for the absolute-URI rejection.
    let rawTarget = String(req.url || '/');
    if (rawTarget.startsWith('//')) {
      const folded = '/' + rawTarget.replace(/^\/+/, '');
      const first = folded.split(/[?#]/)[0].split('/')[1] || '';
      if (LOCAL_FIRST_SEGMENTS.has(first)) rawTarget = folded;
    }
    if (rawTarget.length > 1024) rawTarget = rawTarget.slice(0, 1024);
    let url;
    try { url = new URL(rawTarget, `http://127.0.0.1:${ctx.boundPort}`); } catch {
      return sendJson(res, 400, { error: 'bad_request' });
    }
    // One trailing slash is not a different route: `/healthz/` missed the exact switch.
    if (url.pathname.length > 1 && url.pathname.endsWith('/')) url.pathname = url.pathname.replace(/\/+$/, '') || '/';
    // decrypt-audit: every SecretStore.get() in this request is attributed to its route bucket.
    enterForPath(url.pathname);
    try {
      if (url.pathname === '/healthz') {
        const expected = req.headers['x-cloak-expected-commit'];
        return sendJson(res, 200, expected
          ? { ok: true, buildMatches: expected === selfStamp?.commit }
          : { ok: true });
      }
      // page-token handoff (Security architecture 2.0): CAP IS DELETED; the token is minted
      // per boot. an Origin, when present, must be this service's own loopback origin.
      if (url.pathname === '/session/page-token' && req.method === 'GET') {
        const origin = req.headers.origin;
        const originOk = origin === undefined || origin === null || origin === ''
          || origin === `http://127.0.0.1:${ctx.boundPort}` || origin === `http://localhost:${ctx.boundPort}`;
        if (!originOk) {
          logger.security('page-token-handout-denied', { reason: 'origin-refused' });
          return sendJson(res, 403, { error: 'origin-refused' });
        }
        // 4.1: an expired token is re-minted by the handout, so a reload always gets a usable one.
        remintPageTokenIfExpired();
        return sendJson(res, 200, {
          pageToken,
          expiresAt: pageTokenMintedAt + PAGE_TOKEN_TTL_MS,
          // broker ticket (audit 2026-11-23): the reveal front door on 8788 is the ONLY plaintext
          // route. the ticket is minted here, memory-only, expires; the broker validates it over
          // the secret pipe before any card is shown.
          brokerTicket: mintBrokerTicket(),
          vaultMode: options.vaultMode || process.env.CLOAK_VAULT_MODE || 'inline',
          mode: demo ? 'demo' : 'production',
          proxyBaseUrl,
        });
      }
      // One-shot vault migration (Stage 2 activation via scripts/setup-isolation.ps1).
      if (url.pathname === '/migrate' && req.method === 'POST') {
        if (!migrateKey || migrated.used) return sendJson(res, 410, { error: 'migration_closed' });
        const suppliedMigrateKey = req.headers['x-migrate-key'];
        let migrateOk = false;
        try {
          const a = Buffer.from(String(suppliedMigrateKey || ''), 'utf8');
          const b = Buffer.from(String(migrateKey || ''), 'utf8');
          migrateOk = a.length === b.length && crypto.timingSafeEqual(a, b);
        } catch { migrateOk = false; }
        if (!migrateOk) {
          logger.security('migrate-denied', {});
          return sendJson(res, 403, { error: 'invalid_migrate_key' });
        }
        // claim the one-shot SYNCHRONOUSLY before the body await, so concurrent requests cannot both pass.
        migrated.used = true;
        migrateKey = null;
        try { fs.rmSync(path.join(dir, 'migrate.key'), { force: true }); } catch {}
        const rb = await readBody(req, 8 * 1024 * 1024);
        if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
        let payload;
        try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
        const items = Array.isArray(payload?.credentials) ? payload.credentials : [];
        let n = 0;
        syncSecrets();
        const known = new Set(secretsById.values());
        for (const item of items.slice(0, 1000)) {
          if (typeof item?.value !== 'string' || item.value.length === 0) continue;
          if (known.has(item.value)) continue; 
          // customByName (2026-11-20): migrated custom-provider keys land under their provider entry.
          const real = getProvider(item.provider, customProviders());
          const created = storeDetectedSecret({
            registry, store, value: item.value,
            provider: real ? item.provider : 'generic',
            customByName: customProviders(),
            referenceTag: item.referenceTag,
            label: typeof item.label === 'string' ? item.label : 'migrated from pre-isolation vault',
            reference: typeof item.reference === 'string' ? item.reference : undefined,
          });
          secretsById.set(created.id, item.value);
          redactor.register(item.value, created.id);
          n++;
        }
        logger.security('migrate-completed', { count: n });
        return sendJson(res, 200, { migrated: n });
      }
      if (url.pathname === '/core.js') {
        res.writeHead(200, { 'content-type': 'text/javascript; charset=utf-8', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
        return res.end(coreBundle);
      }
      if (url.pathname.startsWith('/admin/')) return await handleAdmin(req, res, url);
      // unauth lanes are open to local callers by design but rate-capped per caller.
      const openLane = isOpenLane(url.pathname);
      const corsAllowed = openLane ? applyOpenLaneCors(req, res) : false;
      if (openLane && req.method === 'OPTIONS') return answerPreflight(req, res, corsAllowed);
      if (openLane && !openLaneBodyTypeOk(req)) {
        logger.security('open-lane-content-type-refused', {
          path: url.pathname.slice(0, 64), method: req.method,
          type: String(req.headers['content-type'] || '').slice(0, 48),
        });
        return sendJson(res, 415, {
          error: 'unsupported_media_type',
          detail: 'These lanes take application/json (or application/octet-stream for binary bodies). A CORS-simple body type needs no preflight, so a foreign page could spend this lane with no handshake.',
          supported: [...OPEN_LANE_BODY_TYPES],
        });
      }
      if (url.pathname === '/llm' || url.pathname.startsWith('/llm/')) {
        const caller = await callerKey(req);
        const gate = unauthLimiter(caller);
        if (!gate.allowed) {
          logger.security('llm-rate-limited', { caller, count: gate.count });
          return sendJson(res, 429, { error: 'rate_limited', retryAfterMs: gate.retryAfterMs });
        }
        return await handleLlmPass(req, res, url);
      }
      if (url.pathname === '/api/chat') {
        if (req.method !== 'POST') return sendJson(res, 405, { error: 'method_not_allowed' });
        const caller = await callerKey(req);
        const gate = unauthLimiter(caller);
        if (!gate.allowed) {
          logger.security('chat-rate-limited', { caller, count: gate.count });
          return sendJson(res, 429, { error: 'rate_limited', retryAfterMs: gate.retryAfterMs });
        }
        return await handleChat(req, res);
      }
      if (url.pathname === '/proxy' || url.pathname.startsWith('/proxy/')) {
        // A8: the lane that records usage against a reference had no limiter at all.
        const caller = await callerKey(req);
        const gate = proxyLimiter(caller);
        if (!gate.allowed) {
          logger.security('proxy-rate-limited', { caller, count: gate.count });
          return sendJson(res, 429, { error: 'rate_limited', retryAfterMs: gate.retryAfterMs });
        }
        return await handleProxy(req, res, url);
      }
      return handleStatic(req, res, url);
    } catch (e) {
      logger.security('internal-error', { name: e?.name || 'Error', message: String(e?.message || '').slice(0, 200), stack: String(e?.stack || '').slice(0, 400) });
      if (!res.headersSent) sendJson(res, 500, { error: 'internal_error' });
      else res.destroy();
    }
  }

  // local first segments, for the leading-// fold only.
  const LOCAL_FIRST_SEGMENTS = new Set(['healthz', 'admin', 'session', 'api', 'llm', 'proxy', 'core.js', 'docs', 'index.html']);

  const server = http.createServer(handleTcpRequest);
  // security-v2: the connection gate resolves kernel identity BEFORE HTTP parsing; stunned sockets die here.
  server.on('connection', (socket) => { identity.gateConnection(socket); });

  await new Promise((res, rej) => { server.once('error', rej); server.listen(port, bindHost, () => { server.off('error', rej); res(); }); });

  // Node routes CONNECT here, bypassing the router. deny it explicitly.
  server.on('connect', (req, socket) => {
    // never log a query string: the page token rides in EventSource query params (verify
    // sweep 2026-12-05 SECURITY#14) — audit lines carry a path only.
    logger.security('proxy-connect-denied', { path: String(req.url || '').split('?')[0].slice(0, 64) });
    socket.write('HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    socket.destroy();
  });

  const actualPort = server.address().port;
  ctx.port = actualPort;
  ctx.boundPort = actualPort;
  ctx.proxyBaseUrl = `http://127.0.0.1:${actualPort}/proxy`;

  // protection core step 3: the secret pipe runs PARALLEL to
  // TCP and carries ONLY the Shield's token-authenticated calls, dispatched through the
  // same handler. /proxy, /llm and static are refused on the pipe by policy.
  const pipeLaneEnabled = systemCardMode || options.pipeLane === 'on' || (!demo && options.pipeLane !== 'off');
  if (pipeLaneEnabled) {
    const pipeSid = options.pipeOwnerSid || resolveOwnerSid(options, ownerContext);
    if (pipeSid) {
      createPipeLane({
        pipeName: `cloak-secret-${actualPort}`,
        ownerSid: pipeSid,
        psExe: `${process.env.SystemRoot || 'C:\\Windows'}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`,
        auth: (token, hello) => pipePeerVerdict(hello, token),
        log: logger,
        onCall: async (msg) => {
          const { Readable } = require('node:stream');
          const reqPath = String(msg.url || '');
          if (!reqPath.startsWith('/admin/') && reqPath !== '/healthz') {
            return { status: 404, body: { error: 'pipe-lane-admin-only', hint: 'The pipe serves admin calls only — /proxy and /llm stay TCP for app configs.' } };
          }
          const headers = {
            authorization: `Bearer ${shieldToken}`,
            host: `127.0.0.1:${ctx.boundPort}`,
            'content-type': 'application/json',
          };
          const fakeReq = Readable.from(msg.body ? [Buffer.from(String(msg.body))] : []);
          fakeReq.method = msg.method || 'GET';
          fakeReq.url = reqPath;
          fakeReq.headers = headers;
          fakeReq.socket = { remoteAddress: '127.0.0.1' };
          // broker front door (step 4): a call that arrived over the DACL-verified pipe IS the
          // Shield broker. fail closed when the lane never verified its DACL.
          fakeReq.viaPipe = ctx.pipeLane?.verified === true;
          let statusCode = 0;
          let respBody = '';
          const fakeRes = {
            headersSent: false,
            statusCode: 200,
            writeHead(code) { statusCode = code; this.headersSent = true; },
            end(b) { this.headersSent = true; if (b) respBody += String(b); },
            write(b) { respBody += String(b); return true; },
            on() { return this; }, once() { return this; }, emit() { return true; },
            destroy() {}, removeListener() {},
          };
          await handleTcpRequest(fakeReq, fakeRes);
          let parsed = null;
          try { parsed = respBody ? JSON.parse(respBody) : null; } catch { parsed = { raw: respBody.slice(0, 400) }; }
          return { status: statusCode || fakeRes.statusCode || 200, body: parsed };
        },
      }).then((lane) => {
        ctx.pipeLane = lane;
        logger.event('pipe-lane-ready', { pipe: lane.pipeName, tightened: lane.verified });
        if (!lane.verified) logger.security('pipe-lane-dacl-unverified', { sddl: String(lane.sddl).slice(0, 160) });
      }).catch((e) => {
        logger.security('pipe-lane-failed', { error: String(e && e.message || e).slice(0, 160) });
      });
    } else {
      logger.security('pipe-lane-no-owner-sid', {});
    }
  }

  // the SYSTEM-only attest lane (D:P(A;;GA;;;SY)): a same-user process can read the
  // Shield token but cannot open this pipe. only the SYSTEM card carrying the one-time
  // secret can approve. unverified DACL = the lane stays dead.
  if (systemCardMode) {
    const attestAuth = (token) => {
      if (typeof token !== 'string') return false;
      const pc = pendingConfirms.get(token);
      return !!pc && !pc.consumed && Date.now() <= pc.expiresAt && timingSafeEqualStr(token, pc.secret);
    };
    const attestOnCall = async (msg) => {
      const secret = typeof msg.secret === 'string' ? msg.secret : '';
      const pc = pendingConfirms.get(secret);
      if (!pc || pc.consumed || Date.now() > pc.expiresAt || !timingSafeEqualStr(secret, pc.secret)) {
        logger.security('attest-secret-rejected', { hadPending: !!pc });
        return { ok: false, error: 'invalid_secret' };
      }
      if (msg.credId !== pc.credId) {
        pc.consumed = true;
        pendingConfirms.delete(secret);
        const bad = confirmWaiters.get(secret);
        if (bad) { clearTimeout(bad.timer); confirmWaiters.delete(secret); bad.resolve(false); }
        logger.security('attest-credential-mismatch', { id: String(msg.credId || '').slice(0, 12) });
        return { ok: false, error: 'credential_mismatch' };
      }
      pc.consumed = true;
      pendingConfirms.delete(secret);
      const waiter = confirmWaiters.get(secret);
      if (waiter) { clearTimeout(waiter.timer); confirmWaiters.delete(secret); }
      const granted = msg.granted === true;
      if (granted && !mintRevealFor(pc.credId, pc.grant)) {
        if (waiter) waiter.resolve(false);
        return { ok: false, error: 'mint_failed' };
      }
      logger.security(granted ? 'system-card-approved' : 'system-card-denied', { id: pc.credId.slice(0, 12) });
      if (waiter) waiter.resolve(granted);
      return { ok: true, approved: granted };
    };
    // in-process handles for the in-repo tests; the real call still crosses the DACL pipe.
    ctx.attestAuth = attestAuth;
    ctx.attestOnCall = attestOnCall;
    attestLanePromise = createPipeLane({
      pipeName: `cloak-attest-${actualPort}`,
      aclMode: 'system',
      ownerSid: null,
      psExe: `${process.env.SystemRoot || 'C:\\Windows'}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`,
      auth: attestAuth,
      onCall: attestOnCall,
      log: logger,
    }).then((lane) => {
      ctx.attestLane = lane;
      logger.event('attest-lane-ready', { pipe: lane.pipeName, tightened: lane.verified });
      if (!lane.verified) logger.security('attest-lane-dacl-unverified', { sddl: String(lane.sddl).slice(0, 160) });
      // a fast test boot can close before the tighten finishes: never strand a live listener.
      if (closing) lane.close();
    }).catch((e) => {
      ctx.attestLane = { verified: false };
      logger.security('attest-lane-failed', { error: String(e && e.message || e).slice(0, 160) });
    });
  }

  // admin token: memory only, shown via `cloak admin-link` / the console banner.
  // session.json and pagecap.json are not written anymore; old pagecap files are inert.
  // no desktop shortcut here: `cloak setup` creates the single Shield icon.

  watchForLateShield();
  queueEncSeeds();

  logger.event('service-started', {
    storageMode: store.storageModeName,
    mode: demo ? 'demo' : 'production',
    providerPort, modelPort, servicePort: actualPort,
    autocloak: autocloakMode,
    launchUrl: `http://127.0.0.1:${actualPort}/`,
  });

  // the scanner sleeps and wakes on change. watch roots = the
  // owner profile root(s) + every catalog home that exists. handles unref'd, torn down on close.
  const onScanWake = makeWakeAction({
    broadcast: broadcastScanChanged,
    lastApps: () => scanCache && scanCache.summary && scanCache.summary.apps,
    scan: refreshScan, // never called; pinned by test/unit/scanWakeAction.test.js
  });
  const scanWatchRoots = (scanRootsFor('owner').roots || []).filter(Boolean);
  function isDirectorySync(p) { try { return fs.statSync(p).isDirectory(); } catch { return false; } }
  function watchScanSources(scan) {
    const roots = new Set(scanWatchRoots);
    for (const root of scanWatchRoots) {
      for (const entry of AGENT_CATALOG) {
        for (const h of entry.homes || []) {
          let dir = path.join(root, h.rel);
          while (dir !== root && !isDirectorySync(dir)) dir = path.dirname(dir);
          roots.add(dir);
        }
      }
    }
    for (const source of scan?.scanSources.values() || []) for (const dir of source.dirs) roots.add(dir);
    scanWatch.setRoots(roots);
  }
  const scanWatch = createScanWatcher({
    logger,
    onChange: changes => {
      try {
        for (const { root, filename } of changes) {
          const target = filename ? path.join(root, filename) : root;
          for (const [appId, source] of scanCache?.scanSources || []) {
            if (source.catalogueFiles.has(target) || [...source.dirs].some(dir => dir === target || dir.startsWith(target + path.sep))) {
              // Windows also reports the config directory when a child is replaced.
              const registrationChanged = source.registrations?.some(({ file, stamp, savedOnly }) =>
                !savedOnly && currentFileStamp(file) !== stamp);
              deepScan.invalidate(appId, null, { keepService: !registrationChanged });
            } else if (source.dirs.has(root)) {
              deepScan.invalidate(appId, target);
            }
          }
        }
        watchScanSources(scanCache);
        // O2: ping + report; the next read walks once (this used to scan, then invalidate it).
        const { apps } = onScanWake();
        logger.event('scan-wake', { apps });
      } catch {  }
    },
  });
  watchScanSources(scanCache);

  async function close() {
    closing = true;
    if (scanWatch) scanWatch.close();
    deepScan.close();
    for (const r of scanEventClients) { try { r.end(); } catch {  } }
    scanEventClients.clear();
    if (attestLanePromise) await attestLanePromise.catch(() => {});
    if (ctx.pipeLane) ctx.pipeLane.close();
    if (ctx.attestLane) ctx.attestLane.close();
    for (const w of confirmWaiters.values()) { clearTimeout(w.timer); w.resolve(false); }
    confirmWaiters.clear();
    pendingConfirms.clear();
    server.closeAllConnections?.();
    await new Promise(r => server.close(r));
    if (provider) { provider.closeAllConnections?.(); await new Promise(r => provider.close(r)); }
    if (model) { model.closeAllConnections?.(); await new Promise(r => model.close(r)); }
    // WP7 (owner 5B 2026-12-07): the floor sidecar refreshes once at clean shutdown.
    try { historyStore.writeAlarmHead(); } catch { /* best effort */ }
    // F02-5 (audit 2026-11-28): cached plaintext is dropped and vault buffers wiped on
    // close. stated limit (store.js): handed-out strings are immutable, so V8 heap copies
    // and crash dumps are beyond this call.
    secretsById.clear();
    redactor.clear();
    store.zeroize();
  }

  return { server, provider, model, close, adminToken, pageToken, shieldToken, mcpToken, port: actualPort, providerPort, modelPort, ctx, proxyBaseUrl: ctx.proxyBaseUrl };
}

function readJsonNoBom(p) {
  // BOM: PowerShell Set-Content utf8 writes one and JSON.parse throws (hit live 2026-11-19).
  const raw = fs.readFileSync(p, 'utf8').replace(/^\uFEFF/, '');
  return JSON.parse(raw);
}
// finding 9 (2026-11-20): the installer's .deploy-repo stamp names the repo the running copy came from.
function deployedRepoPath(root) {
  try {
    const d = readJsonNoBom(path.join(root, '.deploy-repo'));
    return (d && typeof d.repo === 'string' && d.repo) ? d.repo : null;
  } catch { return null; }
}
// build-stamp candidates, in read order: two levels above src/service (repo run AND
// deployed copy; the old one-level read left drift blind, audit 2026-11-22), then the
// legacy src-level stamp.
function selfStampCandidates(serviceDir, override) {
  if (override) return [override];
  return [
    path.join(serviceDir, '..', '..', 'build-stamp.json'),
    path.join(serviceDir, '..', 'build-stamp.json'),
  ];
}
module.exports = { startService, deployedRepoPath, selfStampCandidates, shieldWrapperFileContent, ownerNodeFromStartupVbs, decodeRequestBody, INFLATED_BODY_LIMIT };

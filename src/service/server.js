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

const crypto = require('node:crypto');
const path = require('node:path');
const fs = require('node:fs');
const cloakPaths = require('../cloak-core/cloakPaths');
const { createShieldLauncher } = require('./shield/launcher');
const http = require('node:http');
const { sendJson: sendJsonResponse } = require('./http-util');
const { completeOperation } = require('./historyActivity');
const { launchConfirmCard } = require('./confirmCard');
const { createRateLimiter } = require('./rateLimit');
const { resolveDataDir } = require('./datadir');
const { SecretStore } = require('../cloak-core/store');
const { createInstantForget } = require('./instantForget');
const { Registry } = require('../cloak-core/registry');
const { setBackupKeyProvider } = require('../cloak-core/appInventory');
const { Redactor, SafeLogger } = require('../cloak-core/redactor');
const { createSealedHistory } = require('../cloak-core/alarmSeal');
const { createHistoryStore, setActiveHistory } = require('../cloak-core/history');
const { createCapture } = require('./credentials/capture');
const { CLOAK_PROTOCOLS } = require('../cloak-core/endpointProtocol');
const { scopeExpired } = require('./handoffScope');
const { reconcileDamaged } = require('../cloak-core/vaultGuard');
const { withSource } = require('../cloak-core/decryptAudit');
const { createIdentity } = require('./identity');
const { ownerNodeFromStartupVbs, shieldWrapperFileContent } = require('./shieldLauncher');
const { resolveOwnerSid } = require('./shieldTask');
const { currentFileStamp, createAppCloak } = require('./appCloak');
const { SURFACE_FILENAME } = require('../cloak-core/surfaceManifest');
const { recoverPending } = require('../cloak-core/integrationPlan');
const { buildCoreBundle } = require('./coreBundle');
const { createLlmPassHandler, setLlmEnvGate } = require('./llmPass');
const { PROXY_RESPONSE_LIMIT } = require('./http/limits');
const { createProxyHandlers } = require('./proxy/handler');
const { createInstaller } = require('./consumerInstall');
const { createConnectionsRestore } = require('./connections/restore');
const { createCredentialsRoutes } = require('./credentials/routes');
const { createShieldReveal } = require('./shield/reveal');
const { createCredentialsBindings } = require('./credentials/bindings');
const { createHistoryRoutes } = require('./history/routes');
const { createConnectionsMcp } = require('./connections/mcp');
const { createHistoryHandoff } = require('./history/handoff');
const { createDiscoveryRoutes } = require('./discovery/routes');
const { createSystemSurface } = require('./system/surface');
const { createShieldSeeds } = require('./shield/seeds');
const { createConnectionsRepair } = require('./connections/repair');
const { createConnectionsRoutes } = require('./connections/routes');
const { createDiscoveryInspect } = require('./discovery/inspect');
const { createConnectionsDisconnect } = require('./connections/disconnect');
const { createCredentialsVerification } = require('./credentials/verification');
const { createSystemUpdates } = require('./system/updates');
const { createCredentialsOutgoing } = require('./credentials/outgoing');
const { createSystemRoutes } = require('./system/routes');
const { createShieldRoutes } = require('./shield/routes');
const { createAdminHandler } = require('./http/admin');
const { createRouter } = require('./http/router');
const { createPipeLane } = require('./pipeLane');
const { makeWakeAction } = require('./scanWakeAction');
const { AGENT_CATALOG } = require('../cloak-core/agentCatalog');
const { createScanWatcher } = require('./scanWatch');
const { decodeRequestBody, INFLATED_BODY_LIMIT } = require('./requestBody');
const { createCredentialsDecoys } = require('./credentials/decoys');
const { createCredentialsSync } = require('./credentials/sync');
const { createSystemVersion } = require('./system/version');
const { createHttpTokens } = require('./http/tokens');
const { createShieldGrants } = require('./shield/grants');
const { createHttpAuth } = require('./http/auth');
const { createCredentialsOperations } = require('./credentials/operations');
const { createSystemRestart } = require('./system/restart');
const { createShieldCommands } = require('./shield/commands');
const { createTransportPeers } = require('./transport/peers');
const { createDiscoveryScanning } = require('./discovery/scanning');
const { attachDesktopChecks } = require('./connections/desktop');
const { createConnectionsTargets } = require('./connections/targets');
const { createTransportTickets } = require('./transport/tickets');

function sendJson(res, status, body) {
  return sendJsonResponse(res, status, completeOperation(res, status, body));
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
        + '). Refusing to guess the vault mode — run `credloop doctor` to diagnose, restore the marker, '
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
      message: 'CREDLOOP IS RUNNING IN INLINE VAULT MODE: a same-user process can read the vault. Enable full isolation from an elevated prompt with ' + ISOLATION_SETUP_COMMAND,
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
  const session = { pageToken: crypto.randomBytes(32).toString('hex'), pageTokenMintedAt: Date.now() };

  // Cloak-only approvals are short-lived, metadata-only capabilities. They carry no plaintext
  // value and are intentionally memory-only: a restart invalidates an agent handoff.
  const handoffScopes = new Map();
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

  const repoRoot = path.resolve(__dirname, '..', '..');
  const { retiredDecoyValues, fireDecoyHit, plantDecoys, alerts, shieldAlertQueue, serveDecoyWorld } = createCredentialsDecoys({
    logger, historyStore, sendJson, registry, store, secretsById, redactor, dir, demo, options,
  });
  const { selfStamp, versionDriftCache } = createSystemVersion({
    selfStampCandidates, serviceDir: __dirname, options, deployedRepoPath, repoRoot, readJsonNoBom,
  });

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

  const { syncSecrets } = createCredentialsSync({
    registry, secretsById, store, redactor, logger, vaultDamagedIds, historyStore,
  });

  logger.event('vault-unlocked', { credentials: secretsById.size, storageMode: store.storageModeName, mode: demo ? 'demo' : 'production' });

  const { shieldToken, mcpToken } = createHttpTokens({
    paths, dir, logger, options, ownerContext,
  });

  const {
    keyIdSecret, probeToken, reveal, dialogProofState, ATTESTATION_TTL_MS, attestations, mintRevealFor,
    pendingConfirms, CONFIRM_CARD_TTL_MS, confirmWaiters, revealModePath, revealTake, REVEAL_PASS_MAX,
    consumeAttestation, consumeRevealGrant, cancelReveal,
  } = createShieldGrants({
    dir, options, systemCardMode, logger,
  });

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

  const discovery = { scanCache: null };
  const {
    customProviders, buildVaultView, recordForRawKey, connectionState, deleteCredentialRecord, providers,
  } = createCredentialsOperations({
    registry, refreshScan: () => refreshScan(), instantForget, store, secretsById, redactor, discovery,
    keyIdSecret, timingSafeEqualStr, dir, logger,
  });

  const { runsAsTask, serviceTaskName, defaultRestartScheduler } = createSystemRestart({
    dir, demo, options,
  });

  const shieldStateDir = ownerContext.userDir || dir;
  const {
    queueEncSeeds, confirmation, shieldState,
    persistShieldCommand, currentUpdate, lastKnownArmed,
    issueShieldCommand, shieldConnectedNow, updates, SHIELD_STALE_MS, persistArmState,
    enqueueShieldCommand, updateChannel, verifyUpdate,
  } = createShieldCommands({
    options, selfStamp, repoRoot, dir, logger, demo, scanRootsFor: profiles => scanRootsFor(profiles),
    vaultMode, shieldStateDir,
  });

// ---- Shield MASTER toggle ---------------------------------------
  // ON: start the Shield in the OWNER's interactive session (per-user task + ONLOGON
  // trigger), then arm it. OFF: disarm, then stop it. state + launch artifacts live in the
  // OWNER dir (the SYSTEM vault is unreadable to the tray; live defect 2026-11-08).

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

  const {
    confirmAckPeerVerdict, settleKeySeekIdentity, strikeKeySeeker, peerIdentity, ackPeerVerdict,
    noteKeySeek, armBrokerPinSoon, pipePeerVerdict, watchForLateShield,
  } = createTransportPeers({
    identity, logger, shieldToken, isClosing: () => closing,
  });

  const { writeShieldLaunchWrapper, shieldRunner, shieldRunningNow } = createShieldLauncher({
    shieldStateDir, options, repoRoot, deployedRepoPath, ownerContext, logger, shieldWrapperPath, shieldPidPath,
  });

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

  const {
    callerKey, pageTokenExpired, pageOriginOk, authScope, presentedToken, TOKEN_SHAPE,
    remintPageTokenIfExpired,
  } = createHttpAuth({
    timingSafeEqualStr, adminToken, session, shieldToken, mcpToken, PAGE_TOKEN_TTL_MS, logger, ctx,
    identity,
  });

  const {
    refreshScan, scanRootsFor, trackPending, pendingByBinding, pendingByCredential, modelCalls,
    sendScanEvent, deepScan, broadcastScanChanged, scanApps, mcpScopeFor, handoffAppCatalog, proxyUrlFor,
    publicHandoff, scanEventClients, scanResultCache, withKnownApps, rememberScan, serviceMemory,
    scanWithConnections, keyRows,
  } = createDiscoveryScanning({
    ctx, ownerContext, dataDir, handoffScopeSweep, handoffScopes, instantForget, dir, store, logger,
    registry, buildVaultView, keyIdSecret, discovery, watchScanSources, identity, historyStore,
  });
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

  ctx.consumerLocks = require('../cloak-core/consumerLock').consumerLock(dir);
  const consumerAccess = require('./shield/consumerLocks').createConsumerLocks({
    ctx, confirmation, shieldConnectedNow, sendJson, broadcastScanChanged, cancelReveal,
  });
  const { countLeaks, handleChat, isUnresolvedOnly, assertPublicDestination, resolveUpstreamBinding, handleProxy } = createProxyHandlers({
    options, demo, modelPort, modelBackendUrl, providerPort, ctx, identity, historyStore, logger,
    syncSecrets, secretsById, probeToken, registry, retiredDecoyValues, fireDecoyHit, recordForRawKey,
    trackPending, pendingByBinding, pendingByCredential, modelCalls, sendScanEvent, customProviders,
    store, sendJson, timingSafeEqualStr, getCallerApps: () => discovery.scanCache?.callerApps || [], getRotation: () => rotation,
  });
  const { saveProofs, clipboard, copied, currentCopy, composerValue, repairCapturedEndpoint, savedForSetup } = createCapture({
    registry, secretsById, syncSecrets, customProviders, resolveUpstreamBinding, assertPublicDestination,
  });
  const { probeCredential, computeRouting, cloakOneKey, repointUrlPairing, uncloakOneKey, deleteAppKey } = createAppCloak({ ctx, historyStore, customProviders, resolveUpstreamBinding, assertPublicDestination, instantForget });
  attachDesktopChecks({
    ctx, deepScan, identity,
  });
  const rotation = require('./rotation').createRotation(ctx, probeCredential, rec => {
    for (const b of rec.bindings || []) modelCalls.delete(b.id);
    broadcastScanChanged();
  });

  const { mutationScan, credentialTargetChanged, selectTargets } = createConnectionsTargets({
    keyRows, scanApps, buildVaultView, keyIdSecret, scanRootsFor: profiles => scanRootsFor(profiles),
    ctx, connectionState,
  });
  const installApps = createInstaller({
    ctx, keyIdSecret, computeRouting, cloakOneKey, queueEncSeeds,
    scan: mutationScan,
  });
  // Internal fixture only. No route, CLI flag or beta action accepts a Vault ID for installation.
  if (demo && options.testDistribution === true && ctx.appScanRoots?.length) {
    ctx.installFromVault = async ({ credentialId, appIds, protocol }) => {
      if (protocol !== undefined && !CLOAK_PROTOCOLS.has(protocol)) throw new Error('unsupported-protocol');
      if (connectionState.cloakAllBusy) throw new Error('cloak_all_in_progress');
      connectionState.cloakAllBusy = true;
      try {
        syncSecrets();
        const rec = registry.get(credentialId);
        const value = secretsById.get(credentialId);
        if (!value || !rec?.upstream || rec.status !== 'active' || rec.decoy) throw new Error('credential_unavailable');
        const result = await installApps({ rec, value, appIds, protocol, supplied: rec.upstream.baseUrl });
        refreshScan();
        return result;
      } finally { connectionState.cloakAllBusy = false; }
    };
  }

  const { brokerTicketValid, mintBrokerTicket } = createTransportTickets();
  const routes = [
    consumerAccess.route,
    createConnectionsRestore({
      sendJson, connectionState, ctx, broadcastScanChanged, historyStore,
    }),
    createCredentialsRoutes({
      logger, sendJson, vaultDamagedCount, demo, registry, maxCredentials, customProviders, store,
      secretsById, redactor, savedForSetup, ctx, copied, scrubLimiter, callerKey, syncSecrets,
      swapLimiter, composerValue, repairCapturedEndpoint, resolveUpstreamBinding, assertPublicDestination, isUnresolvedOnly,
      fireDecoyHit, historyStore,
    }),
    createShieldReveal({
      consumerAccess,
      sendJson, reveal, shieldRunningNow, confirmation, logger,
      confirmAckPeerVerdict, historyStore,
      systemCardMode, settleKeySeekIdentity, strikeKeySeeker, peerIdentity, dialogProofState,
      ATTESTATION_TTL_MS, ackPeerVerdict, attestations, identity, mintRevealFor, ctx, pendingConfirms,
      CONFIRM_CARD_TTL_MS, confirmWaiters, systemCardLauncher, brokerTicketValid,
      revealModePath, callerKey, revealTake, REVEAL_PASS_MAX, registry, fireDecoyHit,
      consumeAttestation, consumeRevealGrant, noteKeySeek, syncSecrets, store, plantDecoys,
      retiredDecoyValues, redactor, secretsById,
    }),
    createCredentialsBindings({
      logger, sendJson, customProviders, demo, registry, credentialTargetChanged, historyStore,
      deleteCredentialRecord, resolveUpstreamBinding, assertPublicDestination, isUnresolvedOnly,
    }),
    createHistoryRoutes({
      logger, sendJson, historyStore,
    }),
    createConnectionsMcp({
      sendJson, mcpScopeFor, syncSecrets, registry, secretsById, installApps, refreshScan, scanApps,
      buildVaultView, scanRootsFor, ctx, keyIdSecret, probeCredential,
    }),
    createHistoryHandoff({
      sendJson, handoffScopes, saveProofs, secretsById, registry, handoffAppCatalog, proxyUrlFor,
      handoffScopeSweep, publicHandoff,
    }),
    createDiscoveryRoutes({
      timingSafeEqualStr, session, pageTokenExpired, pageOriginOk, adminToken, logger, sendJson,
      scanEventClients, deepScan, discovery, scanApps, buildVaultView, scanRootsFor, keyIdSecret, ctx,
      scanResultCache, registry, withKnownApps, rememberScan, ownerContext, refreshScan, serviceMemory,
      scanWithConnections, keyRows,
    }),
    createSystemSurface({
      logger, sendJson, dir, store, options, scanResultCache, historyStore,
    }),
    createShieldSeeds({
      demo, sendJson, logger, scanRootsFor,
    }),
    createConnectionsRepair({
      logger, sendJson, connectionState, scanApps, buildVaultView, keyIdSecret, scanRootsFor, ctx,
      selectTargets, keyRows, cloakOneKey, computeRouting, historyStore, scanResultCache, refreshScan,
      scanWithConnections, syncSecrets, mutationScan, repointUrlPairing, modelCalls, withKnownApps,
    }),
    createConnectionsRoutes({
      logger, sendJson, connectionState, composerValue, repairCapturedEndpoint, resolveUpstreamBinding, syncSecrets, secretsById,
      registry, assertPublicDestination, options, isUnresolvedOnly, store, redactor, installApps,
      historyStore, clipboard, scanResultCache, withKnownApps, refreshScan, scanWithConnections, ctx,
      dataDir, scanApps, buildVaultView, keyIdSecret, scanRootsFor, modelCalls, deleteCredentialRecord,
      serviceMemory,
    }),
    createDiscoveryInspect({
      isDirectorySync, scanRootsFor, sendJson, logger, discovery, buildVaultView, ctx, keyIdSecret,
      dataDir, deepScan, refreshScan, broadcastScanChanged, connectionState, syncSecrets, scanApps,
      registry, deleteCredentialRecord, historyStore,
    }),
    createConnectionsDisconnect({
      logger, sendJson, connectionState, syncSecrets, mutationScan, scanResultCache, keyRows,
      deleteAppKey, modelCalls, refreshScan, registry, cloakOneKey, computeRouting, ctx, historyStore,
      secretsById, uncloakOneKey, scanApps, buildVaultView, keyIdSecret, scanRootsFor,
      deleteCredentialRecord, withKnownApps,
    }),
    createCredentialsVerification({
      logger, sendJson, registry, probeCredential, historyStore, syncSecrets, connectionState, rotation,
      scanApps, buildVaultView, scanRootsFor, ctx, keyIdSecret, keyRows, credentialTargetChanged,
      secretsById, store, redactor, modelCalls, broadcastScanChanged,
    }),
    createSystemUpdates({
      logger, sendJson, versionDriftCache, currentUpdate,
    }),
    createCredentialsOutgoing({
      logger, sendJson, countLeaks, secretsById,
    }),
    createSystemRoutes({
      logger, sendJson, demo, identityMode, vaultMode, store, registry, customProviders, modelBackendUrl,
      proxyBaseUrl, currentCopy, lastKnownArmed, shieldState, shieldRunningNow, reveal, alerts,
      syncSecrets, providers, ctx, shieldStateDir, runsAsTask, serviceTaskName, options,
      defaultRestartScheduler,
    }),
    createShieldRoutes({
      confirmation,
      logger, sendJson, shieldState, shieldAlertQueue, lastKnownArmed, reveal, ctx, issueShieldCommand,
      shieldConnectedNow, currentUpdate, updates, SHIELD_STALE_MS, syncSecrets, registry, secretsById,
      clipboard, copied, sendScanEvent, persistShieldCommand, persistArmState, shieldRunningNow,
      writeShieldLaunchWrapper, shieldRunner, options, ownerContext, shieldStateDir, shieldXmlCommand,
      shieldXmlArguments, shieldTaskXmlPath, shieldWrapperPath, identity, shieldPidPath,
      armBrokerPinSoon, enqueueShieldCommand,
    }),
  ];
  const handleAdmin = createAdminHandler({
    scanResultCache, authScope, historyStore, updateChannel, verifyUpdate, sendJson, updates,
    currentUpdate, identity, presentedToken, TOKEN_SHAPE, fireDecoyHit, serveDecoyWorld, logger,
    timingSafeEqualStr, session, pageTokenExpired, routes,
  });
  const handleTcpRequest = createRouter({
    identity, sendJson, ctx, selfStamp, logger, remintPageTokenIfExpired, session,
    PAGE_TOKEN_TTL_MS, mintBrokerTicket, options, demo, proxyBaseUrl, migrateKey, migrated, dir,
    syncSecrets, secretsById, customProviders, registry, store, redactor, coreBundle, handleAdmin,
    callerKey, unauthLimiter, handleLlmPass, handleChat, proxyLimiter, handleProxy,
  });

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
        if (bad) { clearTimeout(bad.timer); confirmWaiters.delete(secret); bad.resolve('invalidated'); }
        logger.security('attest-credential-mismatch', { id: String(msg.credId || '').slice(0, 12) });
        return { ok: false, error: 'credential_mismatch' };
      }
      pc.consumed = true;
      pendingConfirms.delete(secret);
      const waiter = confirmWaiters.get(secret);
      if (waiter) { clearTimeout(waiter.timer); confirmWaiters.delete(secret); }
      const granted = msg.granted === true;
      if (granted && !mintRevealFor(pc.credId, pc.grant)) {
        if (waiter) waiter.resolve('invalidated');
        return { ok: false, error: 'mint_failed' };
      }
      logger.security(granted ? 'system-card-approved' : 'system-card-denied', { id: pc.credId.slice(0, 12) });
      if (waiter) waiter.resolve(!granted && msg.expired === true ? 'expired' : granted);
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
    lastApps: () => discovery.scanCache && discovery.scanCache.summary && discovery.scanCache.summary.apps,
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
          for (const [appId, source] of discovery.scanCache?.scanSources || []) {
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
        watchScanSources(discovery.scanCache);
        // O2: ping + report; the next read walks once (this used to scan, then invalidate it).
        const { apps } = onScanWake();
        logger.event('scan-wake', { apps });
      } catch {  }
    },
  });
  watchScanSources(discovery.scanCache);

  async function close() {
    closing = true;
    if (scanWatch) scanWatch.close();
    deepScan.close();
    for (const r of scanEventClients) { try { r.end(); } catch {  } }
    scanEventClients.clear();
    if (attestLanePromise) await attestLanePromise.catch(() => {});
    if (ctx.pipeLane) ctx.pipeLane.close();
    if (ctx.attestLane) ctx.attestLane.close();
    confirmation.cancel(null);
    for (const w of confirmWaiters.values()) { clearTimeout(w.timer); w.resolve('cancelled'); }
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

  return { server, provider, model, close, adminToken, pageToken: session.pageToken, shieldToken, mcpToken, port: actualPort, providerPort, modelPort, ctx, proxyBaseUrl: ctx.proxyBaseUrl };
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

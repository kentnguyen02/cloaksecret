'use strict';

const os = require('node:os');
const path = require('node:path');
const { ownerProfileRoots, scanAppsCooperatively, scanApps: scanAppsCore, writeProof } = require('../../cloak-core/appInventory');
const { AGENT_CATALOG } = require('../../cloak-core/agentCatalog');
const { loadOwnerApps } = require('../ownerApps');
const { isHandoffId, scopeExpired, selectHandoffApps } = require('../handoffScope');
const { SEAL_LABEL } = require('../../cloak-core/surfaceManifest');
const { newApps, wipedApps, rememberApps, missingApps, stampWiped } = require('../appLedger');
const { resolveAppIcons } = require('../appIcons');
const { makeScanCache } = require('../scanCache');
const { createDeepScan } = require('../deepScan');

function createDiscoveryScanning({
  ctx, ownerContext, dataDir, handoffScopeSweep, handoffScopes, instantForget, dir, store, logger,
  registry, buildVaultView, keyIdSecret, discovery, watchScanSources, identity, historyStore,
}) {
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
  ctx.undo = require('../../cloak-core/integrationPlan').createUndo(ctx);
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
    const connectedBindings = {}, firstCalls = {};
    for (const app of scan.apps) for (const key of [...app.configs.flatMap(c => c.keys), ...(app.serviceKeys || [])]) {
      const call = modelCalls.get(key.bindingId);
      if (!call || key.status !== 'cloaked' || call.reference !== key.reference || key.disconnected) continue;
      if (call.at) connectedBindings[key.bindingId] = call.at;
      if (call.firstCall) firstCalls[key.bindingId] = call.firstCall;
    }
    return { ...scan, connectedBindings, firstCalls, lockedConsumers: ctx.consumerLocks.list() };
  }

  function keyRows(scan) {
    return scan.apps.flatMap(app => [...app.configs.flatMap(c => c.keys), ...(app.serviceKeys || [])]
      .filter(k => !k.serviceDuplicate && !k.readOnly).map(k => ({ app, k })));
  }
  // P3b: the scan VIEW is cached — TTL freshness, force=1 never hits,
  // mutations invalidate (via broadcastScanChanged and the write handlers). Not an auth path.
  const serviceMemory = require('../serviceMemory').serviceMemory(dir, store, logger);
  const scanResultCache = makeScanCache({ ttlMs: 12000 });
  function refreshScan() {
    const vault = buildVaultView();
    return rememberScan(scanApps(vault, { ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl, keyIdSecret }));
  }

  function rememberScan(scanned) {
    discovery.scanCache = scanned;
    for (const app of discovery.scanCache.apps) {
      const source = discovery.scanCache.scanSources.get(app.id);
      if (source) serviceMemory.remember(app, source, app.scopeRevision);
    }
    watchScanSources(discovery.scanCache);
    return discovery.scanCache;
  }
  const scanEventClients = new Set();
  const inspectService = async (item, signal) => {
    const { scanRegistration, savedSelection } = require('../serviceDiscovery');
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
          appId: job.appId, appName: discovery.scanCache?.apps.find(app => app.id === job.appId)?.name, attention: job.status === 'failed' || Number(job.skippedFiles) > 0 } });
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
  ctx.serviceWriter = require('../serviceWriter').createServiceWriter({ ctx, identity, keyIdSecret, deepScan });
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
  return {
    refreshScan, scanRootsFor, trackPending, pendingByBinding, pendingByCredential, modelCalls,
    sendScanEvent, deepScan, broadcastScanChanged, scanApps, mcpScopeFor, handoffAppCatalog, proxyUrlFor,
    publicHandoff, scanEventClients, scanResultCache, withKnownApps, rememberScan, serviceMemory,
    scanWithConnections, keyRows,
  };
}

module.exports = { createDiscoveryScanning };

'use strict';

const path = require('node:path');
const { AGENT_CATALOG } = require('../agentCatalog');
const { approvedDeepFile, sourceMayExist } = require('../agentDiscovery');
const { consumerProtocol } = require('../endpointProtocol');
const { catalogueFor } = require('./catalog');
const {
  splitJsonOverride, structureJoin, providerBlocks, attachStructureJoin, savedServiceSlots,
  serviceKeyRows,
} = require('./manifests');
const { isProxyUrl, cloakEligibility, sameUrlTarget, keyIdOf } = require('./matching');

function matchApps({ apps, surfaceGroups, scanSources, fileVersions, byKeyId, vaultView, opts, includeValues, proxyUrl }) {
  // F1 (external scan audit 2026-12-04): the all-profiles sweep can list the same catalog
  // app under two homes (a sandbox profile and the owner's); rememberApps is keyed by id,
  // so two rows with one id overwrite each other in the ledger. One id = one row: the
  // owner profile's row wins when known, else the first root's row (deterministic).
  const ownerRoot = opts.ownerProfile ? path.resolve(String(opts.ownerProfile)) : null;
  // one app is one row no matter which of its dirs a candidate came
  // from. Same-root rows sharing an id are MERGED (configs, keys, drops, strongest verdict);
  // only across roots does F1's owner-profile precedence still pick one row.
  const mergeAppRow = (into, from) => {
    if (from.providerLayout) {
      const prior = into.providerLayout;
      const chosen = prior && prior.file !== from.providerLayout.file ? { error: 'ambiguous-endpoint' }
        : prior?.error || prior?.providers ? prior : from.providerLayout;
      Object.defineProperty(into, 'providerLayout', { value: chosen, writable: true });
    }
    if (from.builtinTargets && !into.builtinTargets) {
      into.builtinTargets = from.builtinTargets;
      Object.defineProperty(into, 'builtinVersion', { value: from.builtinVersion });
    }
    if (includeValues) into.installSlots.push(...from.installSlots);
    const cfgSeen = new Set(into.configs.map(c => c.path));
    for (const cfg of from.configs) {
      if (cfgSeen.has(cfg.path)) continue;
      cfgSeen.add(cfg.path);
      into.configs.push(cfg);
    }
    const exSeen = new Set(into.excluded.map(e => e.rel + '\0' + e.reason));
    for (const e of from.excluded) {
      const k = e.rel + '\0' + e.reason;
      if (exSeen.has(k)) continue;
      exSeen.add(k);
      into.excluded.push(e);
    }
    into.excludedTotal = (into.excludedTotal || 0) + (from.excludedTotal || 0);
    if (from.origin === 'manifest') into.origin = 'manifest';
    if (into.builtinProviders == null) into.builtinProviders = from.builtinProviders;
    const ev = { ...(into.evidence || {}) };
    for (const [k, v] of Object.entries(from.evidence || {})) {
      if (typeof v === 'boolean') ev[k] = ev[k] === true || v === true;
      else if (ev[k] == null) ev[k] = v;
    }
    into.evidence = ev;
    into.state = (ev.pairProven || ev.insertable) ? 'actionable' : (ev.slotProven ? 'no-key' : 'detected');
    if (from.confidence === 100) into.confidence = 100;
    for (const agg of byKeyId.values()) {
      for (const o of agg.occurrences) if (o.app === from.id) o.app = into.id;
    }
  };
  {
    const byId = new Map();
    for (const app of apps) {
      if (!byId.has(app.id)) { byId.set(app.id, app); continue; }
      const cur = byId.get(app.id);
      if (path.resolve(String(app.root || '')) === path.resolve(String(cur.root || ''))) {
        mergeAppRow(cur, app);
        continue;
      }
      if (ownerRoot && path.resolve(String(app.root || '')) === ownerRoot
        && path.resolve(String(cur.root || '')) !== ownerRoot) byId.set(app.id, app);
    }
    apps.length = 0;
    apps.push(...byId.values());
  }
  for (const app of apps) {
    for (const cfg of app.configs) {
      for (const k of cfg.keys) {
        const agg = byKeyId.get(k.keyId);
        const others = [...new Set((agg ? agg.occurrences : []).map(o => o.app).filter(a => a !== app.id))];
        if (others.length) k.sharedWith = others;
      }
    }
  }
  // D8 stage 5: finish the cross-file join for each manifest app over the union of its files
  // (the enrolled dir and the catalog-declared config dir are separate candidates).
  for (const [appId, group] of surfaceGroups) {
    const entry = AGENT_CATALOG.find(e => e.id === appId);
    const layout = entry?.overrideLayout;
    const facts = catalogueFor(entry, group.root, version => {
      const source = scanSources.get(appId);
      source.catalogueFiles.add(version.file);
      source.dirs.add(path.dirname(version.file));
      if (includeValues) fileVersions.set(version.file, { ...version });
    });
    const applySplit = splitJsonOverride(layout, group.files, group.root, facts);
    const byContext = structureJoin(group.files, facts?.endpoints);
    const envTargets = new Map();
    if (layout?.kind === 'env-yaml') {
      for (const f of group.files) {
        if (f.format !== 'yaml') continue;
        const envs = new Set([...providerBlocks(f).flatMap(b => b.envs),
          ...f.bindings.map(b => b.envName)]);
        for (const env of envs) envTargets.set(env, (envTargets.get(env) || 0) + 1);
      }
    }
    for (const rec of group.records) {
      const join = byContext.get(rec.file + '\u0000' + rec.context);
      if (join) attachStructureJoin(rec, join, rec.root);
      if (rec.format === 'env' && envTargets.get(rec.context) > 1) {
        rec.overrideReason = 'ambiguous-endpoint';
        rec.overrideSupported = false;
        continue;
      }
      if (applySplit) applySplit(rec, includeValues, proxyUrl);
    }
  }
  for (const app of apps) {
    const source = scanSources.get(app.id);
    const view = source.registrations?.length === 1 && source.discovery;
    if (view) {
      if (app.providerLayout?.desktop) app.pickable = true;
      if (!view.offline) app.availableProviders = view.providers;
    }
    // Only a live selection can supply a write target or an installation template.
    let selection = view?.credentials === 'verified' ? view : null;
    if (!selection && !includeValues && opts.savedServiceRows && source.serviceConfig &&
        !app.needsApproval && !app.accountOnly) {
      const slots = savedServiceSlots(app, source, vaultView, opts.savedServiceRows(app.id, source));
      if (slots.length) selection = { slots };
    }
    if (selection) {
      app.serviceKeys = serviceKeyRows(selection, opts.keyIdSecret, app, source, vaultView, proxyUrl)
        .filter(k => !k.file || !opts.dropKey?.(k));
      app.resolvedServiceKeys = app.serviceKeys.filter(k => k.routeCount).length;
      for (const k of app.serviceKeys) {
        if (!k.builtinId || !k.capabilities.write || k.kind !== 'raw') continue;
        app.builtinTargets ||= [];
        if (!app.builtinTargets.some(t => t.id === k.builtinId)) app.builtinTargets.push({
          id: k.builtinId, name: k.providerName, url: k.baseUrl, protocol: k.declaredProtocol,
        });
      }
    }
    const unresolved = new Map();
    if (source.endpointCompanions.length) {
      for (const cfg of app.configs) for (const key of cfg.keys) {
        if (key.baseUrl || key.kind !== 'raw') continue;
        if (!unresolved.has(key.file)) unresolved.set(key.file, new Set());
        unresolved.get(key.file).add(key.context);
      }
    }
    for (const companion of source.endpointCompanions) {
      const pending = unresolved.get(companion.keyFile);
      if (companion.profile !== app.root || !pending || !companion.contexts.some(context => pending.has(context))) continue;
      const { file, scope, format } = companion;
      const check = approvedDeepFile(file, scope, true);
      if (check && opts.deepFiles?.get(app.id)?.get(file) !== check.stamp) {
        source.deepFiles.set(file, { ...check, scope, format, reason: 'missing-endpoint' });
      }
    }
    app.deepScanAvailable = !app.accountOnly && (source.deepFiles.size > 0 || !!source.registrations);
    const absent = (app.providerLayout?.competing || []).map(file => ({ file, absent: true }));
    let ready = app.serviceKeys?.filter(key => key.capabilities.write).length || 0;
    let total = app.serviceKeys?.length || 0;
    for (const cfg of app.configs) for (const k of cfg.keys) {
      if (k.serviceDuplicate) continue;
      // A companion config may supply the proxy path only after the cross-file join.
      if (k.status === 'cloaked' && k.refUrl && (k.baseUrl
          ? k.baseUrl.replace(/\/+$/, '') !== k.refUrl.replace(/\/+$/, '')
          : k.bindingId)) {
        k.status = 'mismatch-ref-url';
        k.mismatch = 'ref-url';
        const occurrence = byKeyId.get(k.keyId)?.occurrences.find(o => o.file === k.file && o.context === k.context);
        if (occurrence) occurrence.status = k.status;
      }
      const desktop = app.providerLayout?.desktop;
      if (desktop && (k.file !== app.providerLayout.file || !app.providerLayout.providers.has(k.providerId) ||
          k.context !== "providers." + k.providerId + ".settings.apiKey")) k.overrideReason = 'unsupported-layout';
      const facts = app.providerLayout?.catalogueFacts;
      const sdk = facts?.sdks.get(k.providerId || k.overridePlan?.id || k.providerBlock);
      if (sdk) Object.defineProperty(k, 'catalogueSdk', { value: sdk });
      const vendor = isProxyUrl(k.baseUrl, proxyUrl) ? vaultView.upstreamByReference?.get(k.reference)?.baseUrl : k.baseUrl;
      const protocol = consumerProtocol(app, k, vendor);
      if (protocol.error && protocol.error !== 'invalid-url' &&
          !(k.kind === 'ref' && k.status === 'cloaked')) k.overrideReason ||= protocol.error;
      if (protocol.protocol) k.apiProtocol = protocol.protocol;
      k.cloakEligibility = cloakEligibility(app, k, proxyUrl);
      total++;
      if (k.cloakEligibility.ready) ready++;
      if (includeValues) {
        const catalogues = sdk ? [facts.version.file] : k.endpointSource === 'catalogue' ? [...source.catalogueFiles] : [];
        k.configVersions = [...new Set([k.file, k.overrideFile || k.boundFile, ...catalogues])]
          .map(file => fileVersions.get(file)).filter(Boolean).concat(absent);
        if (desktop) k.configVersions.push(app.providerLayout.registration);
      }
    }
    const layout = AGENT_CATALOG.find(entry => entry.id === app.id)?.overrideLayout;
    const editable = !app.needsApproval && !app.providerLayout?.error && !app.accountOnly
      && app.pickable !== false && app.tier !== 'uncloak';
    const customFile = editable && layout?.customFile && path.resolve(app.root, layout.customFile);
    const custom = customFile && app.configs.find(c => c.path === customFile);
    const shape = customFile ? (custom?.customShape === 'empty-json' && total ? null : custom?.customShape)
      : app.providerLayout?.desktop ? 'inline-json' : app.providerLayout?.custom ? 'split-json' : layout?.kind === 'env-yaml' ? 'env-yaml'
      : app.evidence?.encEditable ? 'enc-chromium' : null;
    const canInsert = app.evidence?.insertable === true &&
      (!customFile || !!shape || (!total && !custom && !sourceMayExist(customFile)));
    app.cloakEligibility = {
      ready, total,
      createShape: editable && shape || null,
      installable: editable && (app.evidence?.encEditable === true || canInsert),
    };
    for (const k of [...app.configs.flatMap(c => c.keys), ...(app.serviceKeys || [])]) {
      if (!k.file || !k.root || k.serviceDuplicate || k.readOnly) continue;
      const { integrationPlan, matchesBinding } = require('../integrationPlan');
      const slot = integrationPlan(app, k, k.credentialId, k.baseUrl).bindingId;
      const record = k.kind === 'raw' ? vaultView.byValueId?.get(k.slot?.valueId || k.keyId)
        : vaultView.referenceToRecord.get(k.reference);
      const previous = record?.bindings?.find(b => b.id === slot);
      const saved = record && vaultView.upstreamByReference?.get(record.reference)?.baseUrl;
      if (record && k.kind === 'raw') {
        k.credentialId = record.id;
        if (previous) k.origin = previous.origin;
        if (k.source === 'service') k.capabilities.reveal = true;
        if (saved && record.pausedSlots?.includes(slot) && (!k.baseUrl || sameUrlTarget(saved, k.baseUrl))) {
          k.disconnected = true;
          k.origin = 'consumer';
          k.baseUrl ||= saved;
        }
      }
      k.slotId = slot;
      if (k.kind === 'ref' && record?.bindingId && k.status === 'cloaked' && !k.disconnected) {
        k.canRotateBinding = matchesBinding(app, k, record);
      }
      k.targetId = keyIdOf(JSON.stringify([slot, k.keyId, k.baseUrl, k.status, !!k.disconnected, k.providerId]), opts.keyIdSecret);
      const reason = k.cloakEligibility?.reason;
      const blocked = app.needsApproval || (reason && reason !== 'no-base-url-in-config');
      if (k.disconnected) k.action = 'reconnect';
      else if (k.status === 'cloaked') k.action = 'protected';
      else if (k.status === 'mismatch-ref-url' && k.kind === 'ref' && !k.baseUrl && k.refUrl &&
          k.overrideSupported === true && k.overrideFile && k.overridePlan) k.action = 'repair';
      else if (k.status === 'stale ref' || blocked || (k.kind === 'ref' && !k.baseUrl)) k.action = 'manual';
      else if (!k.baseUrl) k.action = 'endpoint';
      else if (k.status === 'mismatch-ref-url' || k.status === 'mismatch-raw-proxy' || previous) k.action = 'repair';
      else k.action = 'cloak';
    }
    app.capabilities = {
      custom: !app.accountOnly && app.tier === 'custom',
      builtin: !app.accountOnly && (app.tier === 'builtin' || app.builtinProviders > 0
        || app.configs.some(c => c.keys.some(k => k.endpointSource === 'catalogue' && k.overrideSupported))),
    };
  }
}

module.exports = { matchApps };

'use strict';

const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const { SURFACE_FILENAME, readSurfaceManifest } = require('../surfaceManifest');
const {
  manifestCandidate, discoverAppsSteps, approvedDeepFile, MAX_FILE_BYTES, fileStamp,
  readApprovedDeepFile,
} = require('../agentDiscovery');
const { AGENT_CATALOG } = require('../agentCatalog');
const { hermesProtocol } = require('../endpointProtocol');
const { classOf } = require('../classify');
const { providerFromUrl } = require('../keyShape');
const { writeProviderMap, MAP_FILENAME } = require('../providerMap');
const { profileRoots, relOf } = require('./profiles');
const { writeProof } = require('../integration/verification');
const { countBuiltinCatalogue, overrideCatalogue, catalogueFor } = require('./catalog');
const {
  openCodeLayoutGuard, providerBlocks, structureJoin, providerLayout, builtinSlots, splitJsonOverride,
  configStamp, attachStructureJoin, matchingOverride, setOverride,
} = require('./manifests');
const { sweepRollbackTmps } = require('../integration/rollback');
const {
  MCP_FILE_RE, slotShape, applyTierGate, classifyValue, isProxyUrl, keyIdOf, maskOf, sameUrlTarget,
} = require('./matching');
const { EXTRACTORS, extractYamlBindings, jsonProviderUrls } = require('./parsers');
const { resolveEncKey } = require('../integration/chromium');
const { encChromiumDecrypt, encKeyCachePath, encExtract, encChromiumEncrypt } = require('./chromium');
const { countOccurrences, customJsonShape, envEndpoint } = require('../integration/planning');
const { matchApps } = require('./matchApps');

// ---- scan ---------------------------------------------------------------------------
// size gate comes from agentDiscovery, one constant for both readers (P4).

function scanApps(vaultView, opts) {
  const work = scanAppsSteps(vaultView, opts);
  let step;
  do { step = work.next(); } while (!step.done);
  return step.value;
}

const SCAN_SLICE_MS = 2;

async function scanAppsCooperatively(vaultView, opts, isCurrent) {
  const work = scanAppsSteps(vaultView, opts);
  let deadline = performance.now() + SCAN_SLICE_MS;
  let step;
  for (step = work.next(); !step.done; step = work.next()) {
    if (performance.now() >= deadline) {
      await new Promise(resolve => setImmediate(resolve));
      if (!isCurrent()) return null;
      deadline = performance.now() + SCAN_SLICE_MS;
    }
  }
  return step.value;
}

function* scanAppsSteps(vaultView, opts = {}) {
  // Key IDs are HMAC under a per-boot
  // secret. the old silent fallback to plain sha256 reintroduced the offline confirmation
  // oracle for any caller that forgot the secret — fail closed instead.
  if (!opts.keyIdSecret) throw new Error('key-id-secret-required: key ids are HMAC under the per-boot secret (M2) — pass keyIdSecret');
  const roots = opts.roots || profileRoots(opts.homedir, opts);
  const includeValues = opts.values === true;
  const proxyUrl = typeof opts.proxyUrl === 'string' && opts.proxyUrl.startsWith('http')
    ? opts.proxyUrl.replace(/\/+$/, '')
    : null;
  const apps = [];
  const scanSources = new Map();
  const fileVersions = new Map();
  const byKeyId = new Map(); // keyId -> { value, occurrences: [appIds] } for sharedWith
  const mcpExposure = []; // MCP server env keys: the doctor's visibility surface
  // coverage sink (docs/scan-reliability.md): every silent drop records instead of vanishing.
  const sink = { skipped: [], caps: {} };
  // D8 stage 3/4 (owner plan 2026-12-11): read the operative manifest, name every refusal,
  // and turn validated entries into extra candidates under the exact enrolled dir. The
  // manifest never adds a key itself: the normal filters and the detector still decide.
  const manifestRows = [];
  if (opts.surfaceManifestDir) {
    const manifestPath = path.join(opts.surfaceManifestDir, SURFACE_FILENAME);
    const manifest = readSurfaceManifest({ manifestPath, key: opts.surfaceSealKey || null });
    sink.manifest = manifest;
    const profileRoot = roots[0] || opts.surfaceManifestDir;
    for (const entry of manifest.entries) {
      const row = manifestCandidate(entry, profileRoot);
      if (row) manifestRows.push(row);
    }
    for (const refusal of manifest.refusals) {
      const absolute = !!refusal.path && path.isAbsolute(refusal.path);
      sink.skipped.push({
        app: refusal.app || 'manifest-surface',
        root: absolute ? path.parse(refusal.path).root : profileRoot,
        dir: opts.surfaceManifestDir,
        path: absolute ? refusal.path : path.join(profileRoot, ...String(refusal.path || '.').split('/')),
        reason: refusal.reason,
      });
    }
  }
  // D8 stage 5: a manifest app's surface spans its catalog config dir and the enrolled dir,
  // which are separate candidates. Keep their files for one cross-file join after the sweep.
  const manifestAppIds = new Set(manifestRows.map(r => r.id));
  const surfaceGroups = new Map(); // app id -> { root, files, records }
  for (const root of roots) {
    const extraEntries = root === roots[0] ? [...(opts.extraEntries || []), ...manifestRows] : undefined;
    const discoveryRoots = opts.onlyScopedExtraEntries ? [] : [root];
    for (const cand of (yield* discoverAppsSteps(discoveryRoots, { writeProof, sink, extraEntries, deepFiles: opts.deepFiles,
      scopedEntries: opts.extraEntries }))) {
      yield;
      if (opts.targetApps && !opts.targetApps.has(cand.id)) continue;
      const appId = cand.baseId || cand.id; // the catalog identity, even when the row id is suffixed
      const appEntry = {
        id: cand.id, name: cand.name, multiProvider: cand.multiProvider,
        resolvable: cand.resolvable, root, origin: cand.origin || 'sweep', configs: [],
        builtinProviders: countBuiltinCatalogue(cand.entry, root),
        icon: cand.icon, pickable: cand.pickable, bins: cand.bins || [],
        evidence: cand.record.evidence, confidence: cand.record.confidence, state: cand.record.state,
        excluded: [],
      };
      if (includeValues) Object.defineProperty(appEntry, 'installSlots', { value: [] });
      apps.push(appEntry);
      let source = scanSources.get(appEntry.id);
      if (!source) {
        source = { dirs: new Set(), catalogueFiles: new Set(), deepFiles: new Map(), endpointCompanions: [] };
        scanSources.set(appEntry.id, source);
      }
      source.dirs.add(cand.dir);
      if (cand.registrations?.length) {
        for (const file of cand.registrations) source.dirs.add(path.dirname(file));
        appEntry.serviceDiscovery = true;
        appEntry.pickable = false;
        source.registrations = [...(source.registrations || []), ...cand.registrations.map(file => {
          if (cand.entry.savedCredentials && file === path.join(root, cand.entry.savedCredentials)) {
            return { file, root, savedOnly: true, stamp: 'saved-selection' };
          }
          return { file, root, ...approvedDeepFile(file, root, true) };
        })];
      }
      if (cand.needsApproval) {
        Object.assign(appEntry, { needsApproval: true, setupDir: cand.dir, confidence: 'unverified',
          configEditable: false, tier: 'uncloak', tierReason: 'Approve the configuration folder to check this app.' });
        continue;
      }
      const nativeEntry = cand.baseId && AGENT_CATALOG.find(e => e.id === cand.baseId);
      const layout = (nativeEntry || cand.entry)?.overrideLayout;
      const layoutRoot = cand.entry?.provenance === 'owner' ? cand.dir : root;
      if (layout?.kind === 'split-json' && layout.endpointFile && cand.entry?.provenance !== 'owner') {
        source.serviceConfig = { root, file: path.resolve(layoutRoot, layout.endpointFile) };
      }
      const registration = source.registrations?.length === 1 && source.registrations[0].root === root
        ? source.registrations[0] : null;
      const discovery = registration && opts.discoveryFor?.(appId, registration);
      if (discovery) source.discovery = discovery;
      const verified = discovery?.credentials === 'verified' && discovery.providerDetails &&
        (!discovery.skippedRows || Array.isArray(discovery.blockedIntegrations));
      const guard = appId === 'opencode' && layout?.kind === 'split-json' && cand.entry?.provenance !== 'owner'
        ? openCodeLayoutGuard(root, path.resolve(layoutRoot, layout.endpointFile), verified ? registration : null) : null;
      Object.defineProperty(appEntry, 'providerLayout', { value: guard, writable: true });
      // claim this candidate's discovery-time drops for the row; the count survives the sample cap.
      const COVERAGE_SAMPLE = 50;
      appEntry.excludedTotal = 0;
      for (const e of sink.skipped) {
        if (e.claimed || e.app !== appEntry.id || e.dir !== cand.dir) continue;
        e.claimed = true;
        appEntry.excludedTotal++;
        if (appEntry.excluded.length < COVERAGE_SAMPLE) {
          appEntry.excluded.push({ rel: relOf(root, e.path), reason: e.reason });
        }
      }
      const drop = (rel, reason) => {
        appEntry.excludedTotal++;
        if (appEntry.excluded.length < COVERAGE_SAMPLE) appEntry.excluded.push({ rel, reason });
      };
      const texts = [];
      const slot = { key: false, url: false };
      let unknownFormat = false;
      let parseErrors = 0;
      for (const cfg of cand.configs) {
        yield;
        source.dirs.add(path.dirname(cfg.path));
        let text = null;
        let encBuf = null;
        try {
          const st = fs.statSync(cfg.path);
          if (!st.isFile()) { drop(cfg.rel, 'read-failed'); continue; }
          if (opts.values) sweepRollbackTmps(cfg.path);
          if (st.size > MAX_FILE_BYTES && cand.deepFiles?.get(cfg.path) !== fileStamp(st)) {
            const approved = cfg.format !== 'enc-chromium' && cand.entry
              && (cand.origin === 'catalog' || cand.origin === 'manifest' || cand.entry.overrideLayout)
              && approvedDeepFile(cfg.path, cand.root);
            if (approved) source.deepFiles.set(cfg.path, { ...approved, scope: cand.root, format: cfg.format });
            drop(cfg.rel, 'size-cap');
            continue;
          }
          if (cfg.format === 'enc-chromium') encBuf = fs.readFileSync(cfg.path);
          else text = st.size > MAX_FILE_BYTES ? readApprovedDeepFile(cfg.path, fileStamp(st)) : fs.readFileSync(cfg.path, 'utf8');
          if (cfg.format !== 'enc-chromium' && text === null) { drop(cfg.rel, 'read-failed'); continue; }
          if (includeValues) fileVersions.set(cfg.path, { file: cfg.path, stamp: fileStamp(st) });
        } catch { drop(cfg.rel, 'read-failed'); continue; }
        texts.push({ full: cfg.path, text, cfg, encBuf });
        if (cfg.format === 'enc-chromium') continue; // rows + slots come from the decrypted payload below
        if (!MCP_FILE_RE.test(path.basename(String(cfg.rel || cfg.path)))) {
          const s = slotShape(cfg.format, text);
          slot.key = slot.key || s.key; slot.url = slot.url || s.url;
          if (s.parseOk === false) parseErrors++;
        }
        if (cfg.format !== 'yaml' && !EXTRACTORS[cfg.format]) {
          unknownFormat = true;
          drop(cfg.rel, 'format-unknown');
        }
      }
      for (const t of texts) {
        if (t.cfg.format !== 'enc-chromium') continue;
        const keyOf = typeof opts.encKeyProvider === 'function' ? opts.encKeyProvider : (h) => resolveEncKey(h, opts);
        let key = null;
        try { key = keyOf(cand.dir); } catch { key = null; }
        const payload = key ? encChromiumDecrypt(t.encBuf, key) : null;
        if (key && !payload) {
          try { fs.rmSync(encKeyCachePath(cand.dir), { force: true }); } catch { /* best effort */ }
        }
        if (!payload) {
          cand.record.evidence.encBlocked = 'owner session required — cannot read the encrypted store here (DPAPI key missing outside the owner session)';
          drop(t.cfg.rel, 'undecryptable');
          continue;
        }
        const { rows, slot: encSlot } = encExtract(payload);
        slot.key = slot.key || encSlot.key; slot.url = slot.url || encSlot.url;
        const rt = encChromiumDecrypt(encChromiumEncrypt(payload, key), key);
        if (rt && JSON.stringify(rt) === JSON.stringify(payload)) cand.record.evidence.encEditable = true;
        else cand.record.evidence.encBlocked = 're-encrypt round-trip failed — refusing to edit';
        t.encRows = rows;
      }
      if (!texts.length && !guard?.registration) { applyTierGate(appEntry, cand, slot, unknownFormat, parseErrors); continue; }
      // D8 stage 5: the structural join over this candidate's parsed files. Rows stay the
      // extractor's; the join only adds endpoint, pairing and sources to them.
      const structureFiles = [];
      for (const t of texts) {
        if (t.cfg.format === 'enc-chromium' || typeof t.text !== 'string') continue;
        const f = { path: t.full, format: t.cfg.format, text: t.text };
        if (t.cfg.format === 'yaml') f.bindings = extractYamlBindings(t.text);
        structureFiles.push(f);
      }
      const approvedCatalogue = overrideCatalogue(nativeEntry ? { ...cand, entry: nativeEntry } : cand, root);
      const facts = catalogueFor(approvedCatalogue.entry, approvedCatalogue.root, version => {
        source.catalogueFiles.add(version.file);
        source.dirs.add(path.dirname(version.file));
        if (includeValues) fileVersions.set(version.file, { ...version });
      });
      if (layout?.kind === 'env-yaml') {
        for (const file of structureFiles.filter(f => f.format === 'yaml')) {
          if (layout.endpointFile && file.path !== path.resolve(layoutRoot, layout.endpointFile)) continue;
          const env = structureFiles.find(f => f.format === 'env' && path.dirname(f.path) === path.dirname(file.path)
            && (!layout.keyFile || f.path === path.resolve(layoutRoot, layout.keyFile)));
          if (!env) continue;
          const contexts = providerBlocks(file).flatMap(block => block.envs);
          source.endpointCompanions.push({ profile: root, scope: cand.root, file: file.path, keyFile: env.path, contexts, format: 'yaml' });
        }
      }
      const catalogue = facts?.endpoints;
      if (discovery && layout?.kind === 'split-json') {
        source.serviceAuthFile = path.resolve(layoutRoot, layout.keyFile);
        source.serviceCatalogue = catalogue;
      }
      const targets = (facts?.builtinTargets || [])
        .filter(t => layout?.kind === 'env-yaml' ? t.env : layout?.kind === 'inline-json' && t.apiType)
        .map(t => t.env ? { ...t, ...layout.nativeEnv?.[t.env] } : t);
      if (targets.length) {
        appEntry.builtinTargets = targets;
        Object.defineProperty(appEntry, 'builtinVersion', { value: facts.version });
      }
      const structureByContext = structureJoin(structureFiles, catalogue);
      if (layout?.kind === 'split-json') appEntry.providerLayout = providerLayout(structureFiles, layout, layoutRoot, facts, guard, discovery);
      if (includeValues) appEntry.installSlots.push(...builtinSlots(structureFiles, layout, layoutRoot, catalogue, fileVersions, source.catalogueFiles));
      const applySplit = !manifestAppIds.has(appId) && splitJsonOverride(layout, structureFiles, layoutRoot, facts);
      let surfaceGroup = null;
      if (manifestAppIds.has(appId)) {
        surfaceGroup = surfaceGroups.get(appId);
        if (!surfaceGroup) { surfaceGroup = { root, files: [], records: [] }; surfaceGroups.set(appId, surfaceGroup); }
        for (const f of structureFiles) if (!surfaceGroup.files.some(x => x.path === f.path)) surfaceGroup.files.push(f);
      }
      const provUrlFor = new Map(); // providerId -> { url, file, name } | null (ambiguous)
      for (const t of texts) {
        if (t.cfg.format !== 'json') continue;
        for (const pu of jsonProviderUrls(t.text)) {
          if (!pu.id || !pu.url || countOccurrences(t.text, pu.url) !== 1) continue;
          if (provUrlFor.has(pu.id)) provUrlFor.set(pu.id, null); // two files claim the id
          else provUrlFor.set(pu.id, { url: pu.url, file: t.full, name: pu.name || null });
        }
      }
      const bindingFor = new Map(); // envName -> { baseUrl, boundFile } (exactly one distinct destination)
      const ambiguousBindings = new Set();
      {
        const byEnv = new Map();
        for (const t of texts) {
          if (t.cfg.format !== 'yaml') continue;
          for (const b of extractYamlBindings(t.text)) {
            const list = byEnv.get(b.envName) || [];
            list.push({ ...b, boundFile: t.full });
            byEnv.set(b.envName, list);
          }
        }
        for (const [envName, list] of byEnv) {
          const distinct = [...new Set(list.map(b => b.baseUrl))];
          if (distinct.length === 1 && new Set(list.map(b => b.boundFile)).size === 1) {
            // chip name (owner report 2026-12-03): several blocks may bind the same env to the
            // same url; the first (often a nameless default block like the top `model:`) must not
            // bury a later block's owner-typed `name:`. Prefer a carrier, fall back to the first.
            const winner = list.find(b => b.baseUrl === distinct[0] && b.display) || list.find(b => b.baseUrl === distinct[0]) || {};
            const modes = new Set(layout?.kind === 'env-yaml' ? list.filter(b => b.apiMode !== undefined).map(b => hermesProtocol(b.apiMode)) : []);
            bindingFor.set(envName, { baseUrl: distinct[0], boundFile: list[0].boundFile, block: winner.block || null,
              modelId: winner.modelId, display: winner.display || null, protocol: modes.size === 1 ? modes.values().next().value : undefined,
              protocolConflict: modes.size > 1 });
          } else {
            ambiguousBindings.add(envName);
          }
        }
      }
      for (const t of texts) {
        const { full, text, cfg } = t;
        let removalToken, removalStamp;
        let configEntry = appEntry.configs.find(c => c.path === full);
        if (!configEntry) {
          configEntry = { path: full, format: cfg.format, resolvable: cfg.resolvable, rel: cfg.rel, keys: [] };
          appEntry.configs.push(configEntry);
        }
        let found = [];
        try {
          const custom = layout?.customFile && full === path.resolve(layoutRoot, layout.customFile);
          found = t.encRows || (EXTRACTORS[cfg.format] || (() => []))(text, {
            onDocument: custom ? doc => { configEntry.customShape = customJsonShape(doc); } : undefined,
            opencodeAuth: layout?.kind === 'split-json' && full === path.resolve(layoutRoot, layout.keyFile),
          });
        } catch {
          configEntry.error = 'parse-failed';
          drop(cfg.rel, 'parse-failed');
          continue;
        }
        for (const k of found) {
          const cls = classifyValue(k.value, vaultView);
          // MCP DISTINCTION: mcp-server env keys are a distinct class —
          // never app API-key rows, never cloakable by the app flow (the server process reads its env
          // directly; a reference would 401). They leave the matrix as a recorded drop; the doctor's
          // mcp-keys check is their honest visibility surface.
          if (k.mcp) {
            mcpExposure.push({ app: appEntry.id, root, rel: cfg.rel, context: k.context, kind: cls.kind });
            drop(cfg.rel, 'mcp-server-env');
            continue;
          }
          // InstantForget enforcement: the CALLER may suppress rows for keys it
          // knows were deleted on purpose. storage-agnostic: the predicate decides, this file knows nothing.
          if (opts.dropKey && opts.dropKey({ file: full, rel: cfg.rel, format: cfg.format, context: k.context, value: k.value, credentialId: cls.credentialId })) continue;
          // dual URL sources (2026-11-07): declared in the key's own file (.env var or json sibling) and
          // in a yaml binding table. both are reported so the cloak can prove they agree before re-pointing
          // either (url-conflict otherwise). a proxy URL never identifies the vendor.
          const isProxy = (u) => u && isProxyUrl(u, opts.proxyUrl);
          const activeEnvUrl = (k.baseUrl && !k.baseUrlWeak) ? k.baseUrl : null;
          const weakEnvUrl = k.baseUrlWeak ? k.baseUrl : null;
          // WP6 (finding 9, narrowed by debug F1): promotion fires only from a proxy active url.
          const isLoopback = (u) => { try { return ['localhost', '127.0.0.1', '::1'].includes(new URL(u).hostname.toLowerCase().replace(/^\[|\]$/g, '')); } catch { return false; } };
          const promoted = !!activeEnvUrl && isProxy(activeEnvUrl)
            && !!k.altWeakUrl && !isProxy(k.altWeakUrl) && !isLoopback(k.altWeakUrl);
          let yamlBlockUrl = null;
          let boundFile = null;
          let providerName = k.providerName || null; // the extractor's own provider-block name (json paths / yaml blocks)
          let providerBlock = null; // the config's own provider id (the yaml block key)
          let declaredProtocol = k.apiType ? ({ 'openai-chat-completions': 'openai', 'anthropic-messages': 'anthropic' })[k.apiType] : undefined;
          let protocolConflict;
          if (cfg.format === 'env') {
            const binding = bindingFor.get(k.context);
            if (binding) {
              yamlBlockUrl = binding.baseUrl;
              k.modelId = binding.modelId;
              boundFile = binding.boundFile;
              providerBlock = binding.block || null;
              providerName = providerName || binding.display || binding.block || null;
              declaredProtocol = binding.protocol;
              protocolConflict = binding.protocolConflict;
            }
          }
          let bridgeUrl = null;
          let bridgeFile = null;
          if (cfg.format === 'json' && k.baseUrl == null && k.providerId) {
            const e = provUrlFor.get(k.providerId);
            if (e && e.url) { bridgeUrl = e.url; bridgeFile = e.file; boundFile = bridgeFile; if (!providerBlock) providerBlock = k.providerId; }
          }
          const envFileUrl = activeEnvUrl;
          const vendorUrl = [activeEnvUrl, yamlBlockUrl, bridgeUrl, weakEnvUrl].find(u => u && !isProxy(u)) || null;
          // drift chips classify on the active line, never on the promoted comment.
          const vaultRec = cls.reference ? vaultView.referenceToRecord.get(cls.reference) : null;
          const purpose = classOf(k.value);
          const toolSlot = /^(?:meshy(?:_?3d)?|brave_search|tavily|serper|firecrawl|exa|browserbase|elevenlabs|fal)_(?:api_?)?(?:key|token)$/i.test(k.context)
            || /^(?:tools|plugins|extensions|skills)(?:\.|\[)/i.test(k.context);
          if (!yamlBlockUrl && !bridgeUrl && !declaredProtocol && !vaultRec?.bindingId &&
              (toolSlot || (purpose.class === 'svc' && ['stripe', 'slack', 'github', 'supabase', 'aws'].includes(purpose.provider)))) {
            drop(cfg.rel, 'non-llm-service');
            continue;
          }
          const declaredUrl = activeEnvUrl || yamlBlockUrl || bridgeUrl || weakEnvUrl || null;
          const commentLine = k.altWeakLine ? String(text || '').split('\n')[k.altWeakLine - 1] : null;
          const baseUrl = promoted ? k.altWeakUrl : declaredUrl;
          const baseUrlWeak = promoted ? true : (!activeEnvUrl && !yamlBlockUrl && !!weakEnvUrl);
          const baseUrlLine = promoted
            ? (commentLine ? commentLine.trim() : null)
            : (baseUrlWeak ? (k.baseUrlLine || null) : null);
          // drift (build contract §5): classifyValue judges the value only, this site also knows the bound
          // URL. mismatch-ref-url: a vaulted ref pointing at a real vendor URL (401 at the vendor).
          // mismatch-raw-proxy: a raw key whose URL already points at the local proxy.
          let status = cls.status;
          let mismatch = null;
          if (status === 'cloaked' && declaredUrl && !isProxyUrl(declaredUrl, proxyUrl)) {
            status = 'mismatch-ref-url';
            mismatch = 'ref-url';
          } else if ((status === 'raw' || status === 'raw copy') && declaredUrl && isProxyUrl(declaredUrl, proxyUrl)) {
            status = 'mismatch-raw-proxy';
            mismatch = 'raw-proxy';
          }
          const keyId = keyIdOf(k.value, opts.keyIdSecret);
          // app-facing ref URL: the proxy base plus the bound destination's path, only when vaulted and paired.
          let refUrl = null;
          let upstreamHost = null;
          const upstream = (vaultRec && vaultView.upstreamByReference && vaultView.upstreamByReference.get)
            ? (vaultView.upstreamByReference.get(cls.reference) || null)
            : null;
          if (vaultRec && upstream) {
            upstreamHost = upstream.host;
            let destPath = '';
            try { destPath = new URL(upstream.baseUrl).pathname || ''; } catch { destPath = ''; }
            refUrl = proxyUrl ? `${proxyUrl}${destPath}` : null;
          }
          const rec = {
            keyId,
            mask: maskOf(k.value),
            kind: cls.kind,
            status,
            provider: vendorUrl ? providerFromUrl(vendorUrl) : (upstream ? upstreamHost : null),
            providerName, // the app's display name for this provider, null for bare env keys
            providerBlock, // the config's own provider id (yaml block key), the toggle target when no url derives one
            baseUrl,
            baseUrlWeak,
            baseUrlLine,
            refUrl: cls.kind === 'ref' ? refUrl : null,
            urlPresent: !!vendorUrl,
            context: k.context,
            provenance: `${cfg.rel} (${k.provenance})`,
            credentialId: cls.credentialId,
            reference: cls.reference,
            root,
            file: full,
            rel: cfg.rel,
            format: cfg.format,
          };
          if (k.modelId) Object.defineProperty(rec, 'observedModel', { value: k.modelId });
          if (k.templateId) Object.defineProperty(rec, 'templateId', { value: k.templateId });
          if (k.providerId) Object.defineProperty(rec, 'providerId', { value: k.providerId });
          if (declaredProtocol) Object.defineProperty(rec, 'declaredProtocol', { value: declaredProtocol });
          if (vaultRec?.bindingId && cls.kind === 'ref') {
            rec.bindingId = vaultRec.bindingId;
            rec.origin = vaultRec.origin;
            if (vaultRec.protocol) Object.defineProperty(rec, 'savedProtocol', { value: vaultRec.protocol });
            if (vaultRec.templateApi) Object.defineProperty(rec, 'savedTemplateApi', { value: vaultRec.templateApi });
            if (vaultRec.disconnected) rec.disconnected = true;
          }
          if (mismatch) rec.mismatch = mismatch; // 'ref-url' | 'raw-proxy', UI chip for the drift
          if (boundFile) rec.boundFile = boundFile; // internal only - cloak-all needs the binding file path (cross-file rewrite + rollback); stripped from public output
          if (envFileUrl) rec.envFileUrl = envFileUrl;   // destination declared in the key's own file (.env URL var / json sibling)
          if (yamlBlockUrl) rec.yamlBlockUrl = yamlBlockUrl; // destination declared in a yaml binding table block
          if (includeValues) rec.value = k.value;
          if (opts.keyIdSecret && ['raw', 'raw copy'].includes(status) && typeof text === 'string' &&
              ['env', 'json'].includes(cfg.format) && !boundFile && !providerBlock && !t.encRows) {
            removalToken ||= crypto.createHmac('sha256', opts.keyIdSecret).update(full).update('\0').update(text).digest('hex');
            rec.removalToken = removalToken;
            if (includeValues) Object.defineProperty(rec, 'removalStamp', { value: removalStamp ||= configStamp(text) });
          }
          const template = k.templateId && targets.find(t => t.id === k.templateId);
          const builtin = template || (cfg.format === 'env' && targets.find(t => t.env === k.context &&
            (!providerBlock || providerBlock === t.id) && (!declaredUrl || isProxy(declaredUrl) || sameUrlTarget(declaredUrl, t.url))));
          if (builtin) {
            rec.builtinId = builtin.id;
            rec.providerName = builtin.name;
            if (!declaredProtocol && builtin.protocol) {
              declaredProtocol = builtin.protocol;
              Object.defineProperty(rec, 'declaredProtocol', { value: declaredProtocol });
            }
          }
          if (k.templateId && !template && !declaredUrl) rec.overrideReason = 'missing-endpoint';
          const join = structureByContext.get(full + '\u0000' + k.context);
          if (join) attachStructureJoin(rec, join, root);
          if (k.overrideReason) rec.overrideReason = k.overrideReason;
          if (protocolConflict) rec.overrideReason = 'protocol-conflict';
          if (cfg.format === 'env' && ambiguousBindings.has(k.context)) rec.overrideReason = 'ambiguous-endpoint';
          if (cfg.format === 'enc-chromium' && rec.baseUrl && !k.overrideReason) {
            rec.endpointSource = 'config';
            rec.overrideSupported = true;
          }
          if (applySplit) applySplit(rec, includeValues, proxyUrl);
          if (layout && !declaredUrl && !rec.overrideReason) {
            const matches = matchingOverride(layout, structureFiles, full, cfg.format, k.context, layoutRoot);
            if (template && full === path.resolve(layoutRoot, layout.customFile || '') && k.context.endsWith('.config.access.apiKey')) {
              matches.push({ target: structureFiles.find(f => f.path === full),
                descriptor: { kind: 'inline-json', id: template.id, providerId: k.providerId, apiType: template.apiType } });
            }
            const endpointEnv = builtin?.endpointEnv;
            if (endpointEnv && !matches.length && targets.filter(t => t.env === k.context).length === 1) {
              matches.push({ target: { path: full, text }, descriptor: { kind: 'env-pair', id: builtin.id, env: k.context, endpointEnv } });
            }
            if (matches.length > 1) rec.overrideReason = 'ambiguous-endpoint';
            if (matches.length === 1) {
              const { descriptor, target, apiMode } = matches[0];
              if (apiMode && !declaredProtocol) Object.defineProperty(rec, 'declaredProtocol', { value: hermesProtocol(apiMode) });
              const url = catalogue?.get(descriptor.id.toLowerCase());
              if ((descriptor.kind === 'inline-json' && target.path !== full)
                || url === null || (rec.baseUrl && url && !sameUrlTarget(rec.baseUrl, url))) {
                rec.overrideReason = 'ambiguous-endpoint';
              } else if (!url) {
                rec.overrideReason = 'missing-endpoint';
              } else {
                rec.builtinId = descriptor.id.replace(/^builtin:/, '');
                rec.baseUrl = url;
                rec.endpointSource = 'catalogue';
                rec.urlPresent = true;
                if (!rec.provider) rec.provider = providerFromUrl(url);
                try {
                  if (descriptor.kind === 'env-pair') envEndpoint(target.text, descriptor.endpointEnv, 'http://localhost');
                  else require('../consumerOverride').plan(target.text, descriptor, 'http://localhost');
                  rec.overrideSupported = true;
                  if (includeValues) setOverride(rec, target, descriptor);
                } catch { rec.overrideReason = 'unsupported-format'; }
              }
            }
          }
          if (!declaredUrl && cls.kind === 'ref' && rec.refUrl && layout?.kind === 'inline-json' &&
              layout.customFile && full === path.resolve(layoutRoot, layout.customFile) && k.providerId &&
              !String(k.providerId).startsWith('builtin:') && !rec.overrideReason) {
            const savedApiType = rec.savedTemplateApi || (rec.savedProtocol === 'anthropic' ? 'anthropic-messages' :
              rec.savedProtocol === 'openai' ? 'openai-chat-completions' : undefined);
            const descriptor = rec.templateId
              ? { kind: 'inline-json', id: rec.templateId, providerId: k.providerId, apiType: k.apiType || savedApiType }
              : { kind: 'provider-map-json', id: k.providerId, context: k.context, reference: cls.reference };
            try {
              require('../consumerOverride').plan(text, descriptor, rec.refUrl);
              setOverride(rec, { path: full, text }, descriptor);
              rec.overrideSupported = true;
            } catch { rec.overrideReason = 'unsupported-layout'; }
          }
          configEntry.keys.push(rec);
          if (surfaceGroup) surfaceGroup.records.push(rec);
          const agg = byKeyId.get(keyId) || { keyId, value: includeValues ? k.value : null, mask: rec.mask, kind: cls.kind, occurrences: [] };
          if (includeValues && !agg.value) agg.value = k.value;
          agg.occurrences.push({ app: appEntry.id, root, file: full, rel: cfg.rel, context: k.context, format: cfg.format, status, credentialId: cls.credentialId });
          byKeyId.set(keyId, agg);
        }
      }
      applyTierGate(appEntry, cand, slot, unknownFormat, parseErrors);
    }
  }

  matchApps({ apps, surfaceGroups, scanSources, fileVersions, byKeyId, vaultView, opts, includeValues, proxyUrl });
  yield;
  const publicApps = includeValues ? apps : stripValues(apps);
  // Coverage block: drops no app row could claim — candidates the discovery verdict
  // swallowed whole (P1b: no-config-hint / verdict-drop) plus their named files. Sample
  // bounded like the per-app lists; the count survives the cap.
  const unattributed = [];
  let unattributedTotal = 0;
  for (const e of sink.skipped) {
    if (e.claimed) continue;
    unattributedTotal++;
    if (unattributed.length < 500) {
      unattributed.push({
        app: e.app,
        rel: relOf(e.root, e.path),
        reason: e.reason,
      });
    }
  }
  // D8 stage 2 (owner plan 2026-12-11): the provider map is a VIEW, regenerated on every
  // scan and never read back. a failed write leaves the previous file intact and is
  // named in coverage; it never fails the scan.
  if (opts.providerMapDir && !opts.targetApps) {
    const mapWrite = writeProviderMap(opts.providerMapDir, apps, { logger: opts.logger });
    if (!mapWrite.ok) {
      unattributedTotal++;
      if (unattributed.length < 500) unattributed.push({ app: 'provider-map', rel: MAP_FILENAME, reason: 'provider-map-write-failed' });
    }
  }
  const summary = { raw: 0, cloaked: 0, stale: 0, mismatch: 0, apps: apps.length };
  for (const app of apps) for (const k of [...app.configs.flatMap(cfg => cfg.keys), ...(app.serviceKeys || [])]) {
    if (k.serviceDuplicate || k.readOnly) continue;
    if (k.disconnected || k.mismatch || k.status?.startsWith('mismatch-')) summary.mismatch++; // drift states get their own honest bucket
    else if (k.status === 'raw' || k.status === 'raw copy') summary.raw++;
    else if (k.status === 'cloaked') summary.cloaked++;
    else if (k.status === 'stale ref') summary.stale++;
  }
  const out = { apps: publicApps, byKeyId, summary, generatedAt: new Date().toISOString(), profiles: roots.length, mcpExposure, coverage: { caps: sink.caps, unattributed, unattributedTotal } };
  Object.defineProperty(out, 'callerApps', { value: apps.filter(a => !a.needsApproval)
    .map(({ id, name, bins, root }) => ({ id, name, bins, root })) });
  Object.defineProperty(out, 'scanSources', { value: scanSources });
  return out;
}

function stripValues(apps) {
  return JSON.parse(JSON.stringify(apps, (k, v) => (k === 'value' || k === 'root' || k === 'boundFile' || k === 'configVersions' ? undefined : v)));
}

module.exports = { scanApps, stripValues, scanAppsCooperatively };

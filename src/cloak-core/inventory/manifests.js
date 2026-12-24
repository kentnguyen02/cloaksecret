'use strict';

const path = require('node:path');
const crypto = require('node:crypto');
const { REF_PATTERN } = require('../reference');
const { serviceBlocked, matchStructure } = require('../structureMatch');
const { hermesProtocol } = require('../endpointProtocol');
const { sourceMayExist } = require('../agentDiscovery');
const { providerFromUrl } = require('../keyShape');
const { MASK_BULLETS, keyIdOf, isProxyUrl } = require('./matching');
const { extractJson } = require('./parsers');
const { emptyEnvValue } = require('../integration/planning');
const { CATALOGUE_SDKS } = require('./catalog');
const { relOf } = require('./profiles');

// Rejoin saved source hints to the same profile's Vault bindings. An empty live scan supersedes older bindings.
function savedServiceSlots(app, source, vault, rows) {
  const { integrationPlan } = require('../integrationPlan');
  if (rows?.length === 0) return [];
  const bindings = new Map();
  for (const rec of vault.referenceToRecord.values()) {
    const b = rec.bindingId && rec.bindings[0];
    if (b && b.appId === app.id && b.context === 'service:' + b.providerId) bindings.set(b.id, rec);
  }
  const slots = [];
  for (const hint of rows ?? [...bindings].map(([slot, rec]) => ({
    slot, integration: rec.bindings[0].providerId, kind: 'ref',
  }))) {
    const config = { ...source.serviceConfig, format: 'service', context: 'service:' + hint.integration };
    if (integrationPlan(app, config).bindingId !== hint.slot) continue;
    const record = bindings.get(hint.slot);
    if (hint.kind === 'ref' && !record) continue;
    slots.push({ integration: hint.integration, mask: hint.kind === 'ref' ? record.reference : MASK_BULLETS,
      routes: [], hint, config });
  }
  return slots;
}

function serviceKeyRows(view, secret, app, source, vault, proxyUrl) {
  const { maskKeyShapes } = require('../detector');
  return view.slots.map(slot => {
    const providers = (view.providerDetails || []).filter(p => p.integration === slot.integration);
    const routes = slot.routes.filter(route => route.integration === slot.integration);
    const integration = maskKeyShapes(slot.integration).slice(0, 160);
    const row = {
      keyId: keyIdOf(JSON.stringify(['service', app.id, slot.integration]), secret), integration,
      source: 'service', mask: slot.mask || MASK_BULLETS, provenance: 'Local service · Active key',
      providerName: providers.length === 1 && providers[0].name
        ? maskKeyShapes(providers[0].name).slice(0, 160) : integration,
      routeCount: routes.length,
      hosts: [...new Set(routes.map(r => r.host).filter(Boolean))].slice(0, 3).map(host => maskKeyShapes(host).slice(0, 160)),
    };
    const ref = REF_PATTERN.test(slot.mask) ? slot.mask : null;
    const record = ref && vault.referenceToRecord.get(ref);
    const saved = record || vault.byValueId?.get(slot.valueId);
    const paired = saved && vault.upstreamByReference?.get(saved.reference);
    const urls = new Set(routes.map(r => r.baseUrl).filter(Boolean));
    if (slot.hint?.baseUrl) urls.add(slot.hint.baseUrl);
    const proxied = [...urls].some(url => isProxyUrl(url, proxyUrl));
    const expected = paired?.baseUrl && URL.canParse(paired.baseUrl) && proxyUrl
      ? proxyUrl + new URL(paired.baseUrl).pathname : null;
    if (slot.hint && !urls.size && expected) urls.add(expected);
    row.kind = ref ? 'ref' : 'raw';
    row.status = !ref ? (proxied ? 'mismatch-raw-proxy' : 'raw')
      : !record ? 'stale ref' : expected && urls.size === 1 && urls.has(expected) ? 'cloaked' : 'mismatch-ref-url';
    if (ref) row.reference = ref;
    if (record) row.credentialId = record.id;
    if (record?.disconnected) row.disconnected = true;
    row.capabilities = { reveal: !!record, copyReference: !!record, write: false, restore: false };
    if (slot.hint) {
      const { name, builtinId, disconnected } = slot.hint;
      Object.assign(row, slot.config, { providerId: integration, providerName: name || integration,
        builtinId, baseUrl: [...urls][0],
        refUrl: expected, bindingId: record?.bindingId, origin: record?.origin });
      if (disconnected) row.disconnected = true;
      row.keyId = keyIdOf(JSON.stringify([row.keyId, row.file, row.mask]), secret);
      return row;
    }
    row.readOnly = !row.capabilities.write;
    const provider = providers.length === 1 && providers[0];
    if (provider && provider.id === slot.integration && urls.size === 1 &&
        urls.has(source.serviceCatalogue?.get(provider.id))) row.builtinId = integration;
    for (const cfg of app.configs) for (const key of cfg.keys) {
      if (key.root !== source.registrations[0].root || key.context !== slot.integration + '.key' ||
          key.file !== source.serviceAuthFile) continue;
      key.serviceDuplicate = !!slot.valueId && key.keyId === slot.valueId && key.kind === row.kind;
      if (key.serviceDuplicate) {
        key.overrideReason = 'service-read-only';
        row.provenance += ' · Also in ' + key.rel;
      }
      else key.provenance += ' · Separate file credential';
    }
    const layout = app.providerLayout;
    const auth = provider?.auth;
    const oneKey = auth?.key?.active === 1 && !auth.key.inactive &&
      !auth.oauth.active && !auth.oauth.inactive && !auth.external.active && !auth.external.inactive;
    const singleRoute = urls.size === 1 && routes.length && routes.every(r =>
      r.provider === slot.integration && r.protocol === routes[0].protocol) &&
      view.routes?.filter(r => r.integration === slot.integration).length === routes.length;
    const conflict = app.configs.some(c => c.keys.some(k => k.serviceDuplicate && k.context === slot.integration + '.key'));
    const limit = serviceBlocked(view, slot.integration) ? 'Incomplete provider data'
      : !provider ? 'Shared provider integration'
      : !oneKey ? 'Multiple credentials or sign-in methods'
      : conflict ? 'The same key also exists in a configuration file'
      : !routes.length ? 'No supported model endpoint'
      : !singleRoute ? 'Conflicting model routes'
      : !layout?.desktop || layout.error ? 'Configuration layout could not be verified'
      : app.needsApproval || app.accountOnly ? 'Configuration access unavailable' : null;
    if (!limit && slot.valueId &&
        provider.id === slot.integration && !provider.canonical && /^[a-z0-9][a-z0-9_-]*$/i.test(provider.id) &&
        !['constructor','prototype'].includes(provider.id) && !layout.providers.has(provider.id) &&
        (row.status === 'raw' && routes[0].baseUrl.startsWith('https://') ||
         (record?.bindingId && expected) || (proxied && !ref && expected && saved?.bindings?.length))) {
      Object.assign(row, { file: layout.file, root: layout.registration.root, context: 'service:' + provider.id,
        format: 'service', providerId: provider.id, declaredProtocol: routes[0].protocol, apiProtocol: routes[0].protocol,
        baseUrl: routes[0].baseUrl, refUrl: expected, bindingId: record?.bindingId, origin: record?.origin });
      Object.defineProperty(row, 'slot', { value: slot });
      const { integrationPlan, matchesBinding } = require('../integrationPlan');
      const slotId = integrationPlan(app, row, saved?.id, row.baseUrl).bindingId;
      const existing = saved?.bindings?.find(b => b.id === slotId);
      if (ref ? matchesBinding(app, row, record) : !proxied || (existing && !existing.disconnected)) {
        row.readOnly = false;
        row.capabilities.write = true;
        row.capabilities.restore = !!ref && row.origin === 'consumer';
        row.cloakEligibility = { ready: !ref };
        row.keyId = keyIdOf(JSON.stringify([row.keyId, row.file, slot.id, slot.valueId, row.baseUrl]), secret);
      }
    }
    if (row.readOnly) row.managementReason = limit || 'Cannot verify the provider slot or restore path';
    Object.defineProperty(row, 'routes', { value: routes });
    return row;
  });
}

function providerBlocks(file) {
  if (!file.blocks) file.blocks = require('../consumerOverride').hermesBindings(file.text);
  return file.blocks;
}

function matchingOverride(layout, files, keyFile, format, context, root) {
  if (!layout) return [];
  if (layout.keyFile && keyFile !== path.resolve(root, layout.keyFile)) return [];
  if (layout.kind === 'env-yaml' && format === 'env') {
    return files.filter(f => f.format === 'yaml' && path.dirname(f.path) === path.dirname(keyFile)
      && (!layout.endpointFile || f.path === path.resolve(root, layout.endpointFile)))
      .flatMap(f => providerBlocks(f)
        .filter(block => block.envs.includes(context))
        .map(block => ({ target: f, apiMode: block.apiMode, descriptor: { kind: 'env-yaml', id: block.id, env: context } })));
  }
  if (layout.kind === 'inline-json' && format === 'json'
    && (!layout.keyFiles || layout.keyFiles.some(file => keyFile === path.resolve(root, file)))) {
    const id = /^provider\.(builtin:[\w-]+)\.options\.apiKey$/.exec(context)?.[1];
    if (!id) return [];
    return files.filter(f => f.format === 'json'
      && (f.path === keyFile || layout.keyFiles?.some(file => f.path === path.resolve(root, file)))
      && (() => {
        try { return extractJson(f.text).some(k => k.context === context); } catch { return false; }
      })())
      .map(target => ({ target, descriptor: { kind: 'inline-json', id } }));
  }
  return [];
}

// Only already-approved files participate. Keep empty slots out of the key inventory.
function builtinSlots(files, layout, root, catalogue, versions, sources) {
  if (layout?.kind !== 'env-yaml' || !catalogue?.size) return [];
  const slots = [];
  for (const yaml of files.filter(f => f.format === 'yaml')) {
    for (const block of providerBlocks(yaml)) {
      const url = catalogue.get(block.id.toLowerCase());
      if (!url || block.urls.length) continue;
      for (const env of files.filter(f => f.format === 'env' && path.dirname(f.path) === path.dirname(yaml.path))) {
        const context = block.envs[0];
        if (!/^[A-Za-z_]\w*$/.test(context || '')) continue;
        const matches = matchingOverride(layout, files, env.path, 'env', context, root);
        if (!matches.some(m => m.target === yaml)) continue;
        const slot = { context, file: env.path, format: 'env', baseUrl: url, endpointSource: 'catalogue',
          provider: block.id, emptySlot: true, value: '', configVersions: [...new Set([env.path, yaml.path, ...sources])]
            .map(file => versions.get(file)).filter(Boolean) };
        if (block.apiMode) slot.declaredProtocol = hermesProtocol(block.apiMode);
        slots.push(slot);
        if (matches.length !== 1) continue;
        try {
          const { descriptor } = matches[0];
          require('../consumerOverride').plan(yaml.text, descriptor, 'http://localhost');
          emptyEnvValue(env.text, context, '');
          setOverride(slot, yaml, descriptor);
          slot.overrideSupported = true;
        } catch { /* An occupied or unsupported slot must not fall through to custom creation. */ }
      }
    }
  }
  return slots;
}

function setOverride(rec, target, descriptor) {
  Object.defineProperties(rec, {
    overrideFile: { value: target.path },
    overridePlan: { value: descriptor },
    overrideStamp: { value: configStamp(target.text) },
  });
}

function configStamp(text) {
  return crypto.createHash('sha256').update(text).digest('hex');
}

function openCodeLayoutGuard(root, file, registration) {
  const service = ['service.json', 'service-local.json'].map(name => path.join(root, '.local', 'state', 'opencode', name));
  if (!registration && service.some(sourceMayExist)) return { file, error: 'unsupported-layout' };
  const local = [root, path.join(root, '.opencode')].flatMap(dir => ['opencode.json', 'opencode.jsonc'].map(name => path.join(dir, name)));
  const competing = [...service.filter(p => p !== registration?.file), file + 'c', path.join(path.dirname(file), 'config'), ...local].filter(p => p !== file);
  if (competing.some(sourceMayExist)) return { file, error: 'provider-override' };
  return { file, competing, registration };
}

function providerLayout(files, layout, root, facts, guard, discovery) {
  if (guard?.error) return guard;
  const config = files.find(f => f.path === path.resolve(root, layout.endpointFile));
  if (!config && !guard?.registration) return guard;
  if (!config && sourceMayExist(guard.file)) return { file: guard.file, error: 'unsupported-layout' };
  if (guard?.registration && !config) return require('../openCodeOverride').desktopLayout({}, discovery, guard);
  const authFile = path.resolve(root, layout.keyFile);
  let doc;
  try { doc = JSON.parse(config.text); } catch { return { file: config.path, error: 'unsupported-layout' }; }
  if (guard?.registration) return require('../openCodeOverride').desktopLayout(doc, discovery, guard);
  const object = value => value && typeof value === 'object' && !Array.isArray(value);
  if (!object(doc) || 'providers' in doc || ('provider' in doc && !object(doc.provider))) {
    return { file: config.path, error: 'unsupported-layout' };
  }
  const providers = new Map();
  const hasOverride = obj => Array.isArray(obj) ? obj.some(hasOverride) : object(obj) && Object.keys(obj).some(key =>
    /^(api|base_?url|endpoint|apiKey|npm)$/i.test(key) || hasOverride(obj[key]));
  for (const [id, entry] of Object.entries(doc.provider || {})) {
    const error = !object(entry) || 'settings' in entry || ('options' in entry && !object(entry.options))
      ? 'unsupported-layout' : hasOverride(entry.models) || hasOverride(entry.variants)
        ? 'provider-override' : undefined;
    providers.set(id, { declared: entry?.npm, endpoint: entry?.options?.baseURL, error });
  }
  const model = typeof doc.model === 'string' && /^[-\w]+\/[\w./:@-]+$/.test(doc.model) ? doc.model : null;
  return { ...guard, file: config.path, authFile, catalogue: facts?.endpoints, catalogueFacts: facts, providers, custom: !!doc.provider, model,
    enabled: doc.enabled_providers, disabled: doc.disabled_providers,
    error: hasOverride(doc.project) || hasOverride(doc.models) ? 'provider-override' : undefined };
}

function splitJsonOverride(layout, files, root, facts) {
  if (layout?.kind !== 'split-json') return null;
  const config = files.find(f => f.format === 'json' && f.path === path.resolve(root, layout.endpointFile));
  if (!config) return null;
  let doc;
  try { doc = JSON.parse(config.text); } catch { return null; }

  const keyFile = path.resolve(root, layout.keyFile);
  const authFile = files.find(f => f.path === keyFile);
  let auth;
  try { auth = authFile && JSON.parse(authFile.text); } catch { auth = null; }
  return (rec, includeValues, proxyUrl) => {
    if (rec.file !== keyFile || !/^[a-z0-9][a-z0-9_-]*\.key$/.test(rec.context)) return;
    const id = rec.context.slice(0, -4);
    const explicit = doc?.provider?.[id]?.options?.baseURL;
    const sdk = facts?.sdks.get(id);
    if (includeValues && auth?.[id]?.type === 'api' && facts?.endpoints.has(id)) {
      Object.defineProperty(rec, 'catalogueSlot', { value: id });
    }
    if (rec.reference && (!rec.baseUrl || rec.endpointSource === 'catalogue')
      && typeof explicit === 'string' && isProxyUrl(explicit, proxyUrl)) {
      rec.baseUrl = explicit;
      rec.boundFile = config.path;
      rec.endpointSource = 'config';
      rec.urlPresent = true;
    }
    if (rec.endpointSource !== 'catalogue') return;
    const compatible = CATALOGUE_SDKS.has(sdk)
      || (id === 'openrouter' && rec.baseUrl === 'https://openrouter.ai/api/v1');
    if (compatible && require('../openCodeOverride').canOverride(doc, id)) {
      rec.overrideSupported = true;
      if (includeValues) setOverride(rec, config, { kind: 'split-json', id });
    }
  };
}

// D8 stage 5: the structural join enriches extractor rows, it never adds one. Rows match on
// the two identifiers a key row already carries: its file and its context path.
function structureJoin(files, catalogue) {
  const byContext = new Map();
  if (!files || !files.length) return byContext;
  for (const r of matchStructure({ files, catalogue })) {
    const key = r.keyFile + '\u0000' + r.context;
    if (!byContext.has(key)) byContext.set(key, r);
  }
  return byContext;
}

function attachStructureJoin(rec, join, root) {
  if (!rec || !join) return;
  rec.pairing = join.pairing;
  const sources = [];
  const add = (p) => {
    if (!p) return;
    const rel = relOf(root, p);
    if (rel && !sources.includes(rel)) sources.push(rel);
  };
  add(join.keyFile);
  add(join.endpointFile);
  if (sources.length) rec.sources = sources;
  // a real reachable endpoint fills a gap; the extractor's own URL is never overridden.
  if (!rec.baseUrl && join.endpoint) {
    rec.baseUrl = join.endpoint;
    rec.endpointSource = join.endpointSource;
    if (!rec.provider) rec.provider = providerFromUrl(join.endpoint);
    if (join.endpointFile && path.resolve(join.endpointFile) !== path.resolve(rec.file)) {
      rec.boundFile = join.endpointFile;
    }
  }
}

module.exports = {
  openCodeLayoutGuard, providerBlocks, structureJoin, providerLayout, builtinSlots, splitJsonOverride,
  configStamp, attachStructureJoin, matchingOverride, setOverride, savedServiceSlots, serviceKeyRows,
};

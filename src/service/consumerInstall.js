'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const { builtinMatches, customProviderId, sameEndpoint, consumerProtocol, CLOAK_PROTOCOLS, CLOAK_PROTOCOL_NAMES } = require('../cloak-core/endpointProtocol');
const { AGENT_CATALOG } = require('../cloak-core/agentCatalog');
const { isProviderConfig } = require('../cloak-core/agentDiscovery');
const { insertProviderEntry, fileHoldsReference, encCloakWrite, encHomeOf, resolveEncKey } = require('../cloak-core/appInventory');
const { integrationPlan, matchesBinding, runGroup } = require('../cloak-core/integrationPlan');
const { configVersionsMatch, currentFileStamp } = require('./appCloak');

function insertionTarget(app, providerId, envVar) {
  const enc = app.configs.find(c => c.format === 'enc-chromium');
  const family = AGENT_CATALOG.find(e => e.id === app.id);
  const configs = family?.configs?.length
    ? family.configs.filter(c => isProviderConfig(c.rel)).map(c => ({ ...c, root: app.root, path: path.join(app.root, c.rel) }))
    : app.configs.filter(c => isProviderConfig(c.rel || c.path));
  const find = format => configs.find(c => c.format === format);
  const env = find('env');
  const yaml = find('yaml');
  const custom = family?.overrideLayout?.customFile;
  const target = custom ? configs.find(c => c.rel === custom) : enc || (env && yaml ? env : find('json') || find('toml'));
  if (!target) return null;
  const files = target === env ? [env, yaml] : [target];
  const context = target === env ? envVar : providerId;
  const layout = app.providerLayout;
  const catalogueVersion = layout?.catalogueFacts?.version;
  return { file: target.path, format: target.format, boundFile: files[1]?.path, context, providerId, files,
    layoutKind: family?.overrideLayout?.kind,
    configVersions: [...files.map(c => ({ file: c.path, stamp: currentFileStamp(c.path) })),
      ...(layout?.registration ? [layout.registration] : []),
      ...(layout?.competing || []).map(file => ({ file, absent: true })),
      ...(catalogueVersion ? [catalogueVersion] : [])] };
}

function createInstaller({ ctx, keyIdSecret, scan, computeRouting, cloakOneKey, queueEncSeeds }) {
  async function insert(app, rec, supplied, wantedName, changes, protocol, requestedModel, requestedReference, builtin, options) {
    if (!supplied || !rec.upstream) return { status: 'skipped', error: 'needs-endpoint' };
    const providerId = builtin?.id || options.approvedProviderId || customProviderId(options.legacyName, supplied);
    if (!providerId || (!builtin && options.approvedProviderId && !/^[a-z0-9][a-z0-9-]{0,79}$/.test(providerId))) {
      return { status: 'skipped', error: 'invalid-provider-name' };
    }
    const envVar = builtin?.env || providerId.toUpperCase().replace(/[^A-Z0-9]+/g, '_') + '_API_KEY';
    const k = insertionTarget(app, providerId, envVar);
    if (!k) return { status: 'skipped', error: 'insert-shape-unknown' };
    if (builtin?.env && !builtin.endpointEnv) return { status: 'skipped', error: 'slot-unavailable' };
    if (builtin?.endpointEnv) k.boundFile = undefined;
    if (builtin && app.builtinVersion) k.configVersions.push(app.builtinVersion);
    const plan = integrationPlan(app, k, rec.id, rec.upstream.baseUrl);
    plan.reference = requestedReference;
    const layout = app.providerLayout;
    if ((k.layoutKind === 'split-json' || (protocol && layout)) && (!layout?.custom || layout.file !== k.file)) {
      return { status: 'skipped', error: 'unsupported-layout', detail: 'Cannot verify this provider configuration.' };
    }
    const pairedYaml = k.layoutKind === 'env-yaml' && k.format === 'env' && k.files[1]?.format === 'yaml';
    const customShape = !layout?.desktop && app.configs.find(c => c.path === k.file)?.customShape;
    if (k.layoutKind === 'inline-json' && !customShape && k.configVersions[0].stamp != null) {
      return { status: 'skipped', error: 'config-changed' };
    }
    const rules = customShape === 'provider-rules';
    if (builtin && !(pairedYaml || rules)) return { status: 'skipped', error: 'slot-unavailable' };
    if (protocol === 'anthropic' && !layout && !pairedYaml && !rules) {
      return { status: 'skipped', error: 'unsupported-protocol',
        detail: 'CredLoop cannot verify that this app supports the selected API for a new provider.' };
    }
    if (layout?.desktop && !requestedModel) return { status: 'skipped', error: 'model-required', detail: 'Choose a model before installing.' };
    if (protocol && layout && !layout.desktop && !layout.model) {
      return { status: 'skipped', error: 'model-required', detail: 'Set a model for this provider in OpenCode before installing.' };
    }
    if (protocol && layout && !layout.desktop && !layout.model.startsWith(providerId + '/')) {
      return { status: 'skipped', error: 'model-provider-mismatch', detail: 'The current model uses another provider. Its settings were kept.' };
    }
    const check = protocol && consumerProtocol(app, k, supplied, protocol);
    if (check?.error) return { status: 'skipped', error: check.error };
    const effectiveProtocol = check?.protocol || protocol;
    const apiMode = rules ? ({ openai: 'openai-chat-completions', anthropic: 'anthropic-messages' })[effectiveProtocol]
      : pairedYaml && effectiveProtocol === 'anthropic' ? 'anthropic_messages'
      : pairedYaml && requestedReference && effectiveProtocol === 'openai' ? 'chat_completions' : undefined;
    const desktopPackage = layout?.desktop && require('../cloak-core/openCodeOverride').desktopPackages[effectiveProtocol];
    if (layout?.desktop && !desktopPackage) return { status: 'skipped', error: 'protocol-required' };
    const sdk = layout && !desktopPackage ? CLOAK_PROTOCOLS.get(effectiveProtocol) : undefined;
    const modelId = sdk ? layout.model.slice(providerId.length + 1) : (desktopPackage || pairedYaml || rules ? requestedModel : undefined);
    if (requestedModel && requestedModel !== modelId) return { status: 'skipped', error: 'model-unsupported',
      detail: 'Leave Model ID blank and choose the model in this app.' };
    if (desktopPackage) {
      const error = await ctx.checkDesktop(app, providerId);
      if (ctx?.consumerLocks?.has(app.id)) return { status: 'skipped', error: 'consumer_locked' };
      if (error) return { status: 'skipped', error };
    }
    plan.action = 'install';
    plan.origin = 'cloak';
    plan.protocol = effectiveProtocol;
    plan.templateApi = builtin?.apiType;
    const proxyUrl = ctx.proxyBaseUrl + new URL(rec.upstream.baseUrl).pathname;
    const result = runGroup(ctx, plan, reference => {
      if (!configVersionsMatch(k)) return { ok: false, error: 'config-changed' };
      const shape = { desktopPackage, customShape, sdk, modelId, apiMode, providerId,
        templateId: builtin?.apiType ? builtin.id : undefined, providerName: builtin?.name || wantedName || providerId,
        reference, envVar, endpointEnv: builtin?.endpointEnv, proxyUrl };
      let writes, encKey;
      if (k.format === 'enc-chromium') {
        encKey = resolveEncKey(encHomeOf(k.file));
        if (!encKey) { queueEncSeeds(); return { ok: false, error: 'owner-session-required' }; }
        const write = encCloakWrite({ ...shape, file: k.file, key: encKey, refUrl: proxyUrl, appProcessName: app.name });
        if (!write.ok) return write;
        writes = [{ app: app.id, file: k.file, backupPath: write.backupPath, created: write.appended === true, enc: true }];
      } else {
        const ins = insertProviderEntry(k.files, shape);
        if (!ins.ok) return { ok: false, error: ins.reason };
        writes = ins.changes;
      }
      if (!fileHoldsReference(k.file, reference, { format: k.format, encKey, expectedUrl: proxyUrl,
        boundFile: k.boundFile, sdk, providerId, modelId, apiMode, observe: context => { plan.observedContext = context; } })) {
        return { ok: false, error: 'insert-verify-failed' };
      }
      return { ok: true, status: 'inserted', connectionStatus: 'awaiting-connection', file: k.file, verified: true, reference, protocol: effectiveProtocol, changes: writes };
    });
    if (result.ok && desktopPackage) await ctx.refreshDesktop(app, providerId, proxyUrl);
    if (result.ok) changes.push(...result.changes);
    else result.status = 'skipped';
    return result;
  }

  async function installOne(app, options, changes) {
    const { rec, value, supplied, wantedName, confirmReplacement, referenceByApp } = options;
    const skip = (error, detail) => ({ status: 'skipped', error, detail });
    if (app?.providerLayout?.error) return skip(app.providerLayout.error, 'CredLoop cannot safely edit these provider settings.');
    if (!app || app.missing || app.needsApproval || app.accountOnly || app.tier === 'uncloak') {
      return skip('config-not-editable', app?.tierReason);
    }
    const keys = app.configs.flatMap(c => c.keys);
    const existing = keys.filter(k => k.kind === 'ref' && k.credentialId === rec.id);
    const matches = keys.filter(k => k.kind !== 'ref' && k.value === value);
    const service = (app.serviceKeys || []).filter(key => {
      const endpoint = key.kind === 'ref' && key.credentialId
        ? ctx.registry.get(key.credentialId)?.upstream?.baseUrl : key.baseUrl;
      return endpoint && sameEndpoint(endpoint, supplied || rec.upstream?.baseUrl);
    });
    if (service.length) {
      if (service.length !== 1 || existing.length || matches.length || keys.some(k => sameEndpoint(k.baseUrl, service[0].baseUrl)))
        return skip('ambiguous-endpoint');
      const k = service[0];
      if (!k.capabilities?.write) return skip('service-read-only');
      if (k.kind === 'ref') {
        if (k.credentialId !== rec.id || k.disconnected) return skip(k.disconnected ? 'disconnected' : 'slot-unavailable');
        await ctx.serviceWriter.read(app, k);
        return { keyId: k.keyId, status: 'already-cloaked', reference: k.reference, verified: true };
      }
      const routing = computeRouting(app, k, supplied);
      routing.origin = 'cloak';
      routing.protocol = options.protocol;
      return cloakOneKey({ app, k, routing, credentialId: rec.id, changes, preferredReference: referenceByApp?.[app.id] });
    }
    const layout = app.providerLayout;
    const catalogueMatches = [...(layout?.catalogue || [])].filter(([id, endpoint]) =>
      sameEndpoint(layout.providers?.get(id)?.endpoint || endpoint, supplied));
    const candidates = builtinMatches(app, supplied);
    if (candidates.length > 1) return skip('ambiguous-endpoint');
    const fixed = candidates[0];
    const slots = [...(app.installSlots || []), ...keys.filter(k =>
      (k.builtinId && !app.installSlots?.some(s => s.file === k.file && s.context === k.context)) ||
      catalogueMatches.some(([id]) => id === k.catalogueSlot))]
      .filter(k => sameEndpoint(k.baseUrl, supplied));
    if (existing.length + matches.length > 1 || slots.length > 1 || catalogueMatches.length > 1) return skip('ambiguous-endpoint');
    if (!existing.length && !matches.length && !slots.length && catalogueMatches.length) {
      return skip(app.configs.some(cfg => cfg.path === layout.authFile) ? 'slot-unavailable' : 'source-not-approved');
    }
    const target = existing[0] || matches[0] || slots[0];
    if (target?.serviceDuplicate || (!target && app.serviceKeys?.some(key => key.readOnly &&
        key.routes?.some(route => sameEndpoint(route.baseUrl, supplied || rec.upstream?.baseUrl))))) {
      return skip('service-read-only', 'This provider already has a service key. Manage it in ' + app.name + '. No new provider was added.');
    }
    if (fixed && target && (target.builtinId || (target.emptySlot && target.provider)) !== fixed.id) return skip('ambiguous-endpoint');
    if (fixed && !target && keys.some(k => k.builtinId === fixed.id)) return skip('slot-unavailable');
    const previous = existing.length > 0 && ctx.registry.getByReference(target.reference)?.protocol;
    const { protocol, error } = consumerProtocol(app, target || (fixed && { declaredProtocol: fixed.protocol }), supplied || rec.upstream?.baseUrl || target?.baseUrl,
      options.protocol === 'auto' && previous ? previous : options.protocol);
    if (error === 'protocol-required') return skip(error, 'Choose the API protocol next to the endpoint.');
    if (error === 'protocol-conflict' || (previous && protocol && previous !== protocol)) {
      const name = CLOAK_PROTOCOL_NAMES.get(target?.apiProtocol || previous);
      return skip('protocol-conflict', name ? `This app is set to use ${name}. Its settings were kept.`
        : 'The selected API does not match this app’s settings.');
    }
    if (error) return skip(error, 'Check this app’s provider settings and API protocol.');
    if (existing.length) {
      const k = existing[0];
      if (k.disconnected) return skip('disconnected', 'Use Reconnect in Vault.');
      if (!matchesBinding(app, k, ctx.registry.getByReference(k.reference))) return skip('binding-changed');
      if (k.status !== 'cloaked' || !sameEndpoint(k.baseUrl, k.refUrl)) return skip('endpoint-changed');
      return { keyId: k.keyId, file: k.file, status: 'already-cloaked', reference: k.reference, verified: true };
    }
    let k = matches[0];
    if (!k && slots.length) {
      const slot = slots[0];
      const occupants = keys.filter(row => row.file === slot.file && row.context === slot.context);
      if (occupants.length > 1) return skip('ambiguous-endpoint');
      k = occupants[0] || slot;
      if (!k.overrideSupported || !k.overridePlan || k.overrideReason || k.kind === 'ref'
        || !sameEndpoint(k.baseUrl, supplied)) return skip('slot-unavailable');
      if (!k.emptySlot) {
        const providerId = k.overridePlan.id;
        const token = crypto.createHmac('sha256', keyIdSecret)
          .update(JSON.stringify([app.id, rec.id, providerId, k.context, k.configVersions, k.value, value, supplied, protocol]))
          .digest('hex');
        if (confirmReplacement?.app !== app.id || confirmReplacement.providerId !== providerId ||
          confirmReplacement.token !== token) {
          return { ...skip('confirmation-required', 'Confirm replacement of the existing provider key.'),
            providerId, confirmationToken: token };
        }
      }
    }
    if (confirmReplacement && (!k || k.emptySlot || matches.length)) return skip('config-changed');
    if (!k) {
      if (supplied && keys.some(row => sameEndpoint(row.baseUrl, supplied))) {
        return skip('no-matching-key', 'This endpoint is already configured with another key. Its settings were kept.');
      }
      if (keys.length && !app.cloakEligibility?.createShape) {
        return skip('no-matching-key', 'No matching provider slot was found and CredLoop cannot safely add one in this app.');
      }
      if (!keys.length && app.cloakEligibility?.installable === false && !app.cloakEligibility.createShape) {
        return skip('insert-shape-unknown', 'Cannot verify where this app accepts a new provider.');
      }
      return insert(app, rec, supplied, wantedName, changes, protocol, options.modelId, referenceByApp?.[app.id], fixed, options);
    }
    if (!k.emptySlot && !k.cloakEligibility.ready) return skip(k.cloakEligibility.reason);
    const routing = computeRouting(app, k, supplied);
    if (!routing.ok) return skip(routing.reason);
    routing.protocol = protocol;
    if (!matches.length) routing.origin = 'cloak';
    if (rec.upstream && !sameEndpoint(rec.upstream.baseUrl, routing.upstream?.baseUrl)) return skip('dest-mismatch');
    if (!k.baseUrl && !routing.baseReplacement && !routing.yamlReplacement) return skip('no-base-url-in-config');
    return cloakOneKey({ app, k, credentialId: rec.id, routing, changes, preferredReference: referenceByApp?.[app.id] });
  }

  return async function installApps(options) {
    const inventory = scan(options.appIds);
    const changes = [], results = [];
    for (const id of new Set(options.appIds)) {
      if (ctx?.consumerLocks?.has(id)) {
        results.push({ app: id, status: 'skipped', error: 'consumer_locked' });
        continue;
      }
      const app = inventory.apps.find(a => a.id === id);
      try {
        const result = await installOne(app, options, changes);
        if (result.error === 'request-active') result.detail = 'Wait for the current request to finish, then retry.';
        if (result.error === 'activity-unknown') result.detail = 'Could not verify session activity. Check the running app and retry.';
        results.push({ app: id, appName: app?.name, ...result });
      } catch {
        results.push({ app: id, appName: app?.name, status: 'failed', error: 'integration-write-failed' });
      }
    }
    return { results, changes };
  };
}

module.exports = { createInstaller };

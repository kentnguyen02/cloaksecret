'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { isDeepStrictEqual } = require('node:util');
const { integrationPlan, runServicePlan, matchesBinding } = require('../cloak-core/integrationPlan');
const { generateReference } = require('../cloak-core/reference');
const { serviceKeyMetadata } = require('../cloak-core/appInventory');
const { scanRegistration, checkActivity } = require('./serviceDiscovery');

function requireState(ok, reason = 'service-changed') {
  if (!ok) throw Error(reason);
}

function configure(bytes, id, url, restore) {
  const text = bytes?.toString('utf8') ?? '{}';
  const doc = JSON.parse(text);
  const object = v => v && typeof v === 'object' && !Array.isArray(v);
  requireState(object(doc) && (!bytes || Buffer.from(text).equals(bytes)) &&
    (!('providers' in doc) || object(doc.providers)) && !doc.provider?.[id] &&
    (!('disabled_providers' in doc) || Array.isArray(doc.disabled_providers)) &&
    !doc.disabled_providers?.includes(id), 'unsupported-layout');
  const entry = { settings: { baseURL: url } };
  const existing = doc.providers?.[id];
  const paused = JSON.stringify({ ...doc, disabled_providers: [...(doc.disabled_providers || []), id] });
  if (restore) {
    requireState(isDeepStrictEqual(existing, entry), 'config-changed');
    if (restore.previousUrl) doc.providers[id].settings.baseURL = restore.previousUrl;
    else delete doc.providers[id];
    if (!Object.keys(doc.providers).length && restore.createdMap) delete doc.providers;
    return { paused, final: restore.createdFile && !Object.keys(doc).length ? null : JSON.stringify(doc, null, 2) };
  }
  const previousUrl = existing?.settings?.baseURL;
  requireState(existing === undefined || (typeof previousUrl === 'string' &&
    isDeepStrictEqual(existing, { settings: { baseURL: previousUrl } })), 'unsupported-layout');
  const createdMap = !doc.providers;
  doc.providers ||= {};
  doc.providers[id] = entry;
  return { paused, final: JSON.stringify(doc, null, 2), previousUrl, createdMap, createdFile: !bytes };
}

function createServiceWriter({ ctx, identity, keyIdSecret, deepScan }) {
  function access(app, k) {
    const { registration, competing } = app.providerLayout;
    const parent = path.dirname(k.file);
    requireState(path.relative(parent, fs.realpathSync(parent)) === '' && k.file === app.providerLayout.file &&
      !path.relative(registration.root, k.file).startsWith('..') &&
      !path.isAbsolute(path.relative(registration.root, k.file)), 'unsupported-layout');
    const { id, integration } = k.slot;
    return async (action = {}) => {
      requireState(app.scopeRevision === ctx.scopeRevision() && !competing.some(p => fs.existsSync(p)) &&
        deepScan.discoveryFor(app.id, registration, app.scopeRevision));
      return scanRegistration(registration, identity, AbortSignal.timeout(5000),
        { approveCredentials: true, serviceAction: { id, integration, ...action } });
    };
  }

  async function read(app, k) {
    requireState(k.capabilities.write);
    const row = await access(app, k)();
    requireState(row && serviceKeyMetadata(row.value.key, keyIdSecret).valueId === k.slot.valueId &&
      Object.keys(row.value).length === 2 && Object.keys(row).every(key =>
        ['id', 'active', 'integrationID', 'value', 'label'].includes(key)));
    return row;
  }

  async function apply(app, k, credentialId, proxy, origin, preferred, remove = false) {
    const { registry } = ctx;
    const registration = app.providerLayout.registration;
    const rec = registry.get(credentialId);
    const upstream = rec?.upstream?.baseUrl;
    const plan = integrationPlan(app, k, credentialId, upstream);
    const existing = rec?.bindings?.find(b => b.id === plan.bindingId);
    const erase = remove === 'delete';
    const rawDelete = erase && !existing;
    const repairing = !remove && k.kind === 'ref' && k.status === 'mismatch-ref-url';
    const ref = remove || repairing ? existing?.reference || null : preferred || existing?.reference || generateReference(rec.provider);
    plan.action = rawDelete ? 'delete' : remove ? 'remove' : 'install';
    plan.reference = ref;
    plan.revision = require('node:crypto').randomUUID();
    const original = await read(app, k);
    const raw = ctx.secretsById.get(credentialId);
    if (!rawDelete) {
      requireState(raw && rec?.status === 'active' && upstream);
      if (repairing || (remove && k.kind === 'ref')) {
        requireState(original.value.key === ref && matchesBinding(app, k, registry.getByReference(ref)));
      } else {
        requireState(original.value.key === raw && (!existing ? !registry.getByReference(ref) : existing.reference === ref));
      }
    } else requireState(k.kind === 'raw');
    const id = k.providerId;
    const ownership = existing ? rec.consumerOverrides?.find(item => item.file === k.file && item.context === k.context) :
      { file: k.file, context: k.context, keyFile: registration.file, slotId: original.id };
    requireState(ownership?.keyFile === registration.file && ownership.slotId === original.id);
    const op = access(app, k);
    const next = erase ? null : remove ? raw : ref;
    const check = async () => {
      const activity = await checkActivity(() => scanRegistration(registration, identity, AbortSignal.timeout(2500), { activityOnly: true }));
      requireState(activity === 'clear', activity === 'busy' ? 'request-active' : 'activity-unknown');
    };
    await check();
    const view = await deepScan.refreshService(app.id, registration, app.scopeRevision);
    const matches = (data, dest) => {
      const routes = data?.routes.filter(r => r.integration === id);
      return routes?.length && !require('../cloak-core/structureMatch').serviceBlocked(data, id) && routes.every(r => r.provider === id &&
        r.baseUrl === dest && r.protocol === k.declaredProtocol && r.support === 'supported');
    };
    requireState(matches(view, k.baseUrl));
    async function swap(from, to, recovering) {
      const current = await op();
      requireState(!current || current.label === original.label);
      if (!recovering) requireState(!ctx.requestActive(plan.bindingId, credentialId), 'request-active');
      if ((recovering || from === to) && current?.value.key === to) return;
      requireState((recovering && !current) || current?.value.key === from);
      if (!recovering) requireState(!ctx.consumerLocks?.has(app.id), 'consumer_locked');
      if (current) await op({ method: 'DELETE', value: from, label: original.label });
      if (to === null) {
        requireState((await op()) === null);
        return;
      }
      const body = { id: original.id, integrationID: id, label: original.label, activate: true, value: { type: 'key', key: to } };
      await op({ method: 'POST', body });
      const saved = await op();
      requireState(saved?.value.key === to && saved.label === original.label);
    }
    const result = await runServicePlan(ctx, plan, {
      recovery: { id: original.id, label: original.label, ref, remove },
      prepare(bytes) {
        if (rawDelete) return { paused: configure(bytes, id, k.baseUrl, false).paused, final: bytes };
        const config = configure(bytes, id, proxy, remove && ownership);
        if (config.previousUrl) requireState(config.previousUrl === k.baseUrl);
        if (!remove && !existing) Object.assign(ownership, { previousUrl: config.previousUrl, createdFile: config.createdFile, createdMap: config.createdMap });
        return config;
      },
      async wait(state) {
        for (let i = 0; i < 16; i++) {
          await new Promise(resolve => setTimeout(resolve, 200));
          const data = await scanRegistration(registration, identity, AbortSignal.timeout(3000));
          if (erase && state === 'final') {
            requireState((await op()) === null);
            return;
          }
          if (state === 'paused' ? !data.providerDetails.some(p => p.integration === id)
            : matches(data, state === 'original' ? k.baseUrl : remove ? upstream : proxy)) {
            if (state === 'paused') await check();
            else requireState((await op())?.value.key === (state === 'original' ? original.value.key : next));
            return;
          }
        }
        throw Error('service-changed');
      },
      replace: () => swap(original.value.key, next, false),
      restore: () => swap(next, original.value.key, true),
      commit() {
        if (rawDelete) {
          if (k.disconnected) requireState(registry.rememberSlot(credentialId, plan.bindingId, false));
          return;
        }
        requireState(ctx.secretsById.get(credentialId) === raw && registry.get(credentialId)?.status === 'active');
        if (remove) requireState(registry.revokeBinding(credentialId, plan.bindingId, ref, ownership, remove === 'disconnect'));
        else registry.ensureBinding(credentialId, plan.bindingId, { reference: ref, ownership, upstream, metadata: {
          origin, revision: plan.revision, appId: app.id, configurationId: plan.configurationId, providerId: id, context: k.context,
          protocol: k.declaredProtocol, verifiedAt: new Date().toISOString(),
        } });
      },
    });
    await deepScan.refreshService(app.id, registration, app.scopeRevision);
    return { ...result, reference: ref };
  }
  return { read, apply };
}

module.exports = { createServiceWriter };

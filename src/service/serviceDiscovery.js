'use strict';

const path = require('node:path');
const { resolveServiceRoutes } = require('../cloak-core/structureMatch');
const { approvedDeepFile, readApprovedDeepFile } = require('../cloak-core/agentDiscovery');

const AUTH_KINDS = ['key', 'oauth', 'external'];
const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const isNonemptyString = value => typeof value === 'string' && value.length > 0;

function validInfo(info) {
  return isRecord(info) && Number.isSafeInteger(info.pid) && info.pid > 0;
}

function validIntegration(row) {
  return isRecord(row) && isNonemptyString(row.id);
}

function validProvider(row) {
  return isRecord(row) && isNonemptyString(row.id) &&
    ['auto', 'enabled', 'disabled'].includes(row.activation) && typeof row.package === 'string' &&
    (row.integrationID === undefined || typeof row.integrationID === 'string') &&
    (row.canonical === undefined || typeof row.canonical === 'string') &&
    (row.settings === undefined || (isRecord(row.settings) &&
      (row.settings.baseURL === undefined || typeof row.settings.baseURL === 'string')));
}

function validLocation(location) {
  return isRecord(location) && typeof location.directory === 'string';
}

function validModel(row) {
  return isRecord(row) && isNonemptyString(row.id) && isNonemptyString(row.providerID) &&
    (row.modelID === undefined || isNonemptyString(row.modelID)) &&
    typeof row.enabled === 'boolean' &&
    (row.package === undefined || typeof row.package === 'string') &&
    (row.settings === undefined || (isRecord(row.settings) &&
      (row.settings.baseURL === undefined || typeof row.settings.baseURL === 'string')));
}

function validCredential(row) {
  if (!isRecord(row) || !isNonemptyString(row.id) || !isNonemptyString(row.integrationID) ||
      typeof row.active !== 'boolean' || !isRecord(row.value)) return false;
  if (row.value.type === 'key') return isNonemptyString(row.value.key);
  return row.value.type === 'oauth' || row.value.type === 'external';
}

function protocolForPackage(pkg) {
  if (typeof pkg !== 'string') return { protocol: null, apiMode: null };
  const known = {
    '@opencode/ai/providers/anthropic': ['anthropic', 'messages'],
    '@opencode/ai/providers/anthropic/messages': ['anthropic', 'messages'],
    '@opencode/ai/providers/openai': ['openai', 'responses'],
    '@opencode/ai/providers/openai/chat': ['openai', 'chat-completions'],
    '@opencode/ai/providers/openai/responses': ['openai', 'responses'],
    '@opencode/ai/providers/openai-compatible': ['openai', 'chat-completions'],
    '@opencode/ai/providers/openai-compatible/responses': ['openai', 'responses'],
  }[pkg];
  return known ? { protocol: known[0], apiMode: known[1] } : { protocol: null, apiMode: null };
}

function emptyAuthCounts(integration) {
  return { integration, ...Object.fromEntries(AUTH_KINDS.map(kind => [kind, { active: 0, inactive: 0 }])) };
}

async function discoverService(reg, identity, signal, read = fetch, { approveCredentials = false, keyIdSecret, activityOnly = false, serviceAction } = {}) {
  if (!reg || typeof reg.url !== 'string' || !URL.canParse(reg.url)) throw new Error('service-registration');
  const url = new URL(reg.url);
  if (!Number.isSafeInteger(reg.pid) || reg.pid <= 0 ||
      !/^http:\/\/127\.0\.0\.1:\d+\/?$/.test(reg.url) || !url.port ||
      typeof reg.password !== 'string' || !reg.password) throw new Error('service-registration');
  let image;
  try { image = await identity.localListener(Number(url.port), reg.pid); }
  catch { throw new Error('service-owner'); }
  if (image === undefined) throw new Error('service-unavailable');
  if (!image || !/^opencode(?:-cli)?\.exe$/i.test(path.win32.basename(image))) throw new Error('service-owner');
  const headers = { authorization: 'Basic ' + Buffer.from('opencode:' + reg.password).toString('base64') };
  async function get(name) {
    let res;
    try { res = await read(new URL('/api/' + name, url), { headers, signal, redirect: 'error' }); }
    catch { throw new Error('service-unavailable'); }
    if (res.status === 401 || res.status === 403) throw new Error('service-permission');
    if (res.status === 404) throw new Error('service-api');
    if (!res.ok) throw new Error('service-unavailable');
    const chunks = [];
    let bytes = 0;
    for await (const chunk of res.body) {
      if ((bytes += chunk.length) > 8 * 1024 * 1024) throw new Error('service-limit');
      chunks.push(chunk);
    }
    let body;
    try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); }
    catch { throw new Error('service-api'); }
    if (!isRecord(body)) throw new Error('service-api');
    return body;
  }
  const info = await get('info');
  if (!validInfo(info)) throw new Error('service-api');
  if (info.pid !== reg.pid) throw new Error('service-changed');
  if (serviceAction) {
    const { id, integration, method, body, value, label } = serviceAction;
    if (approveCredentials !== true || !isNonemptyString(id) || !/^[a-zA-Z0-9_-]+$/.test(id)) throw Error('service-permission');
    const data = (await get('credential')).data;
    if (!Array.isArray(data) || data.some(row => !isNonemptyString(row?.integrationID) ||
      (row.integrationID === integration && !validCredential(row)) ||
      (row.id === id && row.integrationID !== integration))) throw Error('service-api');
    const rows = data.filter(item => item.integrationID === integration);
    if (rows.length > 1 || rows.some(item => item.id !== id || !item.active || item.value.type !== 'key')) throw Error('service-changed');
    if (!method) return rows[0] || null;
    if (method === 'POST' ? rows.length || body.id !== id || body.integrationID !== integration
      : method !== 'DELETE' || !value || rows[0]?.value.key !== value || rows[0].label !== label) throw Error('service-changed');
    const activity = (await get('session/active')).data;
    if (!isRecord(activity) || Object.keys(activity).length) throw Error('request-active');
    const target = method === 'POST' ? 'credential' : 'credential/' + id;
    const result = await read(new URL('/api/' + target, url), { method, signal, redirect: 'error',
      headers: { ...headers, 'content-type': 'application/json' }, body: JSON.stringify(body) });
    await result.body?.cancel();
    if (!result.ok) throw Error('service-write-failed');
    return true;
  }
  if (activityOnly) {
    // A clear result covers only sessions owned by this service process.
    const { data } = await get('session/active');
    if (!isRecord(data)) return 'unknown';
    const sessions = Object.values(data);
    if (sessions.some(session => session?.type === 'running')) return 'busy';
    return sessions.length ? 'unknown' : 'clear';
  }
  let skippedRows = 0;
  const blocked = new Set();
  let unscoped = false;
  let directory;
  function requireData(body, validateRow, located = false) {
    if (!isRecord(body) || !Array.isArray(body.data) ||
        (located && !validLocation(body.location))) throw new Error('service-api');
    if (located) {
      directory ??= body.location.directory;
      if (body.location.directory !== directory) throw new Error('service-changed');
    }
    const rows = body.data.filter(row => {
      if (validateRow(row)) return true;
      const owner = validateRow === validModel ? row?.providerID
        : validateRow === validCredential ? row?.integrationID : row?.id;
      if (!isNonemptyString(owner)) unscoped = true;
      else blocked.add(owner);
      if (isNonemptyString(row?.integrationID)) blocked.add(row.integrationID);
      return false;
    });
    if (body.data.length && !rows.length) throw new Error('service-api');
    skippedRows += body.data.length - rows.length;
    return rows;
  }
  const integrations = new Set(requireData(await get('integration'), validIntegration, true).map(row => row.id));
  const providerRows = requireData(await get('provider'), validProvider, true);
  const providers = new Map(providerRows.map(provider => [provider.id, provider]));
  if (providers.size !== providerRows.length) throw new Error('service-api');
  const models = requireData(await get('model'), validModel, true);
  for (const provider of providerRows) {
    if (blocked.has(provider.id)) blocked.add(provider.integrationID || provider.id);
  }
  const routes = [];
  for (const model of models) {
    const provider = providers.get(model.providerID);
    if (!provider || provider.activation === 'disabled' || model.enabled === false) continue;
    const integration = provider.integrationID || provider.id;
    if (!integrations.has(integration)) continue;
    const modelBase = model.settings?.baseURL;
    const providerBase = provider.settings?.baseURL;
    const base = modelBase ?? providerBase;
    const endpointSource = modelBase !== undefined ? 'model' : providerBase !== undefined ? 'provider' : 'package';
    const pkg = model.package || provider.package;
    const { protocol, apiMode } = protocolForPackage(pkg);
    let host = null, baseUrl = null;
    try {
      const parsed = new URL(base);
      if (/^https?:$/.test(parsed.protocol) && !parsed.username && !parsed.password && !parsed.search && !parsed.hash) {
        host = parsed.hostname;
        baseUrl = parsed.href;
      }
    } catch { /* dynamic destination */ }
    routes.push({ provider: provider.id, model: model.modelID || model.id, integration, endpointSource, host, baseUrl, protocol, apiMode });
  }
  const providerIntegrations = new Set(providerRows.map(provider => provider.integrationID || provider.id)
    .filter(integration => integrations.has(integration)));
  const { resolved, routeViews } = resolveServiceRoutes(routes);
  // A nonempty model list entirely unrelated to this scope cannot authorize a global read.
  const consistent = !models.length || models.some(model => providers.has(model.providerID));
  const credentialBlock = approveCredentials !== true ? 'approval-required'
    : !providerIntegrations.size ? 'integration-mismatch'
    : !consistent ? 'model-mismatch' : null;
  const canRead = !credentialBlock;
  const credentials = canRead
    ? requireData(await get('credential'), validCredential) : [];
  const credentialIds = new Set();
  const authByIntegration = new Map([...providerIntegrations].map(integration => [integration, emptyAuthCounts(integration)]));
  for (const credential of credentials) {
    if (credentialIds.has(credential.id)) throw new Error('service-api');
    credentialIds.add(credential.id);
    if (!providerIntegrations.has(credential.integrationID)) continue;
    authByIntegration.get(credential.integrationID)[credential.value.type][credential.active ? 'active' : 'inactive']++;
  }
  const active = credentials.filter(row => row.active && row.value.type === 'key');
  for (const counts of authByIntegration.values()) {
    if (counts.key.active > 1) throw new Error('service-changed');
  }
  const slots = active.filter(row => providerIntegrations.has(row.integrationID)).map(row => ({
    ...(keyIdSecret && require('../cloak-core/appInventory').serviceKeyMetadata(row.value.key, keyIdSecret)),
    integration: row.integrationID, id: row.id, routes: resolved.get(row.integrationID) || [],
  }));
  const providerDetails = providerRows.map(provider => {
    const integration = provider.integrationID || provider.id;
    return {
      id: provider.id, name: isNonemptyString(provider.name) ? provider.name : provider.id, integration, canonical: provider.canonical || null,
      package: provider.package, activation: provider.activation,
      origin: 'unverified', auth: canRead ? authByIntegration.get(integration) || null : null,
    };
  });
  return {
    ...(credentialBlock && { credentialBlock }), skippedRows, serviceVersion: isNonemptyString(info.version) ? info.version : null, credentials: canRead ? 'verified' : 'unverified',
    ...(skippedRows && !unscoped && { blockedIntegrations: [...blocked] }),
    routes: routeViews, slots, activeKeys: slots.length, unmatchedKeys: active.length - slots.length,
    providers: providers.size, providerDetails,
  };
}

// Only integration names leave SQLite during offline discovery.
function savedSelection(root) {
  const fs = require('node:fs');
  const file = path.resolve(root, '.local/share/opencode/opencode.db');
  let db;
  try {
    for (const suffix of ['', '-wal', '-shm', '-journal']) {
      const name = file + suffix;
      if (suffix && !fs.existsSync(name)) continue;
      const stat = fs.lstatSync(name);
      if (!stat.isFile() || stat.nlink !== 1 || path.relative(name, fs.realpathSync.native(name))) throw Error();
    }
    db = new (require('node:sqlite').DatabaseSync)(file, { readOnly: true });
    db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON;');
    const rows = db.prepare(`SELECT integration_id AS integration FROM credential
      WHERE active = 1 AND integration_id IS NOT NULL AND json_valid(value)
        AND json_extract(value, '$.type') = 'key'
        AND length(json_extract(value, '$.key')) > 0 LIMIT 513`).all();
    if (rows.length > 512) throw Error();
    return { offline: true, credentials: 'saved', slots: [], routes: [], providers: rows.length,
      providerDetails: rows.map(({ integration }) => ({ integration, id: integration, name: integration })),
      activeKeys: rows.length, unmatchedKeys: 0 };
  } catch { throw Error('saved-selection-unavailable'); }
  finally { db?.close(); }
}

async function scanRegistration(item, identity, signal, options) {
  const current = () => approvedDeepFile(item.file, item.root, true);
  if (!item.stamp || current()?.stamp !== item.stamp || item.size > 16384) throw new Error('config-changed');
  const text = readApprovedDeepFile(item.file, item.stamp);
  if (!text) throw new Error('service-permission');
  let reg;
  try { reg = JSON.parse(text.replace(/^\uFEFF/, '')); }
  catch { throw new Error('service-registration'); }
  const view = await discoverService(reg, identity, signal, fetch, options);
  if (current()?.stamp !== item.stamp) throw new Error('config-changed');
  return view;
}

async function checkActivity(read) {
  const state = await read().catch(() => 'unknown');
  if (state !== 'busy') return state;
  await new Promise(resolve => setTimeout(resolve, 300));
  return read().catch(() => 'unknown');
}

module.exports = { savedSelection, discoverService, scanRegistration, checkActivity };

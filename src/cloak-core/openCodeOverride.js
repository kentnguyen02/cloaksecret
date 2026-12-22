'use strict';

// OpenCode 1.x accepts provider.<id>.options.baseURL. Insert only absent fields.
const object = v => v && typeof v === 'object' && !Array.isArray(v);
const fail = () => { throw new Error('opencode-config-changed-or-unsupported'); };

function canOverride(doc, id) {
  if (!object(doc) || Object.hasOwn(doc, 'providers') || !/^[a-z0-9][a-z0-9_-]*$/.test(id) || id in Object.prototype) return false;
  if (doc.disabled_providers && (!Array.isArray(doc.disabled_providers) || doc.disabled_providers.includes(id))) return false;
  if (doc.enabled_providers && (!Array.isArray(doc.enabled_providers) || !doc.enabled_providers.includes(id))) return false;
  if (!Object.hasOwn(doc, 'provider')) return true;
  if (!object(doc.provider)) return false;
  if (!Object.hasOwn(doc.provider, id)) return true;
  const provider = doc.provider[id];
  if (!object(provider) || provider.npm || provider.api || provider.apiKey || provider.baseURL) return false;
  return !Object.hasOwn(provider, 'options') || (object(provider.options) &&
    !Object.keys(provider.options).some(k => /^(?:api_?key|base_?url|endpoint)$/i.test(k)));
}

function plan(text, id, url, remove = null) {
  const doc = JSON.parse(text);
  if (!remove && !canOverride(doc, id)) fail();
  if (remove && (!Number.isInteger(remove.depth) || remove.depth < 0 || remove.depth > 3)) fail();
  const keys = ['provider', id, 'options', 'baseURL'];
  let parent = doc;
  let at = text.indexOf('{') + 1;
  let depth = 0;
  while (depth < (remove?.depth ?? keys.length) && Object.hasOwn(parent, keys[depth])) {
    const key = keys[depth++];
    parent = parent[key];
    if (!object(parent) || (depth === 3 && (parent.apiKey != null || parent.baseUrl != null))) fail();
    const match = new RegExp('"' + key + '"\\s*:\\s*\\{').exec(text.slice(at));
    if (!match) fail();
    at += match.index + match[0].length;
  }
  if (depth >= keys.length || (remove && depth !== remove.depth)) fail();
  let value = url;
  for (let i = keys.length - 1; i > depth; i--) value = { [keys[i]]: value };
  const name = keys[depth];
  const fragment = JSON.stringify(name) + ':' + JSON.stringify(value);
  let next;
  if (remove) {
    if (JSON.stringify(parent[name]) !== JSON.stringify(value)) fail();
    const offset = text.indexOf(fragment, at);
    if (offset < 0) fail();
    const end = offset + fragment.length;
    next = text.slice(0, offset) + text.slice(end + (text[end] === ',' ? 1 : 0));
    delete parent[name];
  } else {
    next = text.slice(0, at) + fragment + (Object.keys(parent).length ? ',' : '') + text.slice(at);
    parent[name] = value;
  }
  if (!require('node:util').isDeepStrictEqual(JSON.parse(next), doc)) fail();
  return { next, depth };
}

const desktopPackages = {
  openai: '@opencode/ai/providers/openai-compatible',
  anthropic: '@opencode/ai/providers/anthropic',
};

function inlineProtocol(view, id, url) {
  if (require('./structureMatch').serviceBlocked(view, id)) return null;
  const p = view.providerDetails.find(provider => provider.id === id);
  if (!p?.auth || p.id !== p.integration || p.canonical || p.activation === 'disabled' ||
      p.auth.key.active || p.auth.oauth.active || p.auth.external.active) return null;
  const routes = view.routes.filter(route => route.provider === id);
  if (!routes.length || routes.some(r => r.support !== 'supported' || r.integration !== id ||
      r.protocol !== routes[0].protocol || r.baseUrl !== url)) return null;
  return routes[0].protocol;
}

// Desktop accepts inline auth on an independent custom provider. Never shadow a selected account.
function desktopLayout(doc, view, guard) {
  if (!object(doc) || ['provider', 'providers'].some(key => key in doc && !object(doc[key]))) {
    return { file: guard.file, error: 'unsupported-layout' };
  }
  const providers = new Map();
  for (const p of view.providerDetails) {
    const entry = doc.providers?.[p.id];
    if (!entry?.settings?.apiKey || Object.hasOwn(doc.provider || {}, p.id)) continue;
    const declared = inlineProtocol(view, p.id, entry.settings.baseURL);
    if (declared && desktopPackages[declared] === entry.package) providers.set(p.id, { declared });
  }
  return { ...guard, desktop: true, custom: true, providers,
    enabled: doc.enabled_providers, disabled: doc.disabled_providers };
}

function insertDesktop(doc, { providerId, providerName, proxyUrl, reference, modelId, desktopPackage }) {
  if (!object(doc) || ('providers' in doc && !object(doc.providers)) ||
      !Object.values(desktopPackages).includes(desktopPackage) || !modelId) return { reason: 'unsupported-layout' };
  const providers = doc.providers ??= {};
  if (providerId in providers || Object.hasOwn(doc.provider || {}, providerId)) return { exists: true };
  providers[providerId] = {
    name: providerName, package: desktopPackage, activation: 'enabled',
    settings: { baseURL: proxyUrl, apiKey: reference, transport: 'http', encoding: 'none' },
    models: { [modelId]: { modelID: modelId } },
  };
  return { next: JSON.stringify(doc, null, 2) + '\n' };
}

module.exports = { plan, canOverride, desktopLayout, inlineProtocol, desktopPackages, insertDesktop };

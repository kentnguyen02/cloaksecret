'use strict';

// D8 stage 1: provider id -> endpoint from an app's shipped catalogue (the reverted C2
// idea, rebuilt under B). Data only: the caller parses the catalogue, this module reads
// endpoint-bearing entries. No file reads, no network.

const HTTP_RE = /^https?:\/\//i;
const ENDPOINT_FIELDS = ['api', 'baseUrl', 'baseURL', 'base_url', 'endpoint', 'url'];

function* endpointsOfObject(obj) {
  for (const entry of [obj, obj.options]) {
    if (!entry || typeof entry !== 'object') continue;
    for (const field of ENDPOINT_FIELDS) {
      const v = entry[field];
      if (typeof v === 'string' && HTTP_RE.test(v.trim())) yield v.trim();
    }
  }
}

// Accepts the catalogue shapes the apps ship: a top-level provider map, a { providers }
// or { provider } wrapper, or an array of entries carrying an id. One id with two
// different endpoints is ambiguous and answers null (fail closed).
function endpointsFromCatalogue(doc, onEntry) {
  const map = new Map();
  const add = (id, url, entry) => {
    if (id == null || !url) return;
    const key = String(id).trim().toLowerCase();
    if (!key) return;
    if (onEntry) onEntry(key, entry);
    if (map.has(key) && map.get(key) !== url) map.set(key, null);
    else if (!map.has(key)) map.set(key, url);
  };
  const readEntries = (obj) => {
    if (Array.isArray(obj)) {
      for (const item of obj) {
        if (!item || typeof item !== 'object') continue;
        const id = item.id ?? item.provider ?? item.name;
        for (const url of endpointsOfObject(item)) add(id, url, item);
      }
      return;
    }
    if (!obj || typeof obj !== 'object') return;
    for (const [key, val] of Object.entries(obj)) {
      if (!val || typeof val !== 'object' || Array.isArray(val)) continue;
      const id = typeof val.id === 'string' ? val.id : (typeof val.provider === 'string' ? val.provider : key);
      for (const url of endpointsOfObject(val)) add(id, url, val);
    }
  };
  if (!doc || typeof doc !== 'object') return map;
  const rules = doc.config?.providerConfigRules;
  if (Array.isArray(rules?.templateRules)) {
    for (const rule of rules.templateRules) {
      const id = rule?.templateId;
      const api = rule?.config?.api;
      if (typeof id !== 'string' || !/^[\w-]+$/.test(id) || rule.config?.access?.type !== 'api-key'
        || !['openai-chat-completions', 'openai-responses', 'anthropic-messages'].includes(api?.type)
        || typeof api.baseUrl !== 'string' || !/^https:\/\//i.test(api.baseUrl)) continue;
      add(id, api.baseUrl, rule);
      add('builtin:' + id, api.baseUrl);
    }
    return map;
  }
  readEntries(doc);
  for (const wrapper of ['providers', 'provider']) {
    if (doc[wrapper] && typeof doc[wrapper] === 'object') readEntries(doc[wrapper]);
  }
  return map;
}

function endpointForProvider(catalogue, providerId) {
  const map = catalogue instanceof Map ? catalogue : endpointsFromCatalogue(catalogue);
  const hit = map.get(String(providerId == null ? '' : providerId).trim().toLowerCase());
  return hit || null;
}

module.exports = { endpointsFromCatalogue, endpointForProvider };

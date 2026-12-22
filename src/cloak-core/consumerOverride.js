'use strict';

// Only extend a provider block the app already owns. Never edit its shipped catalogue.
function refuse() { throw new Error('override-target-changed-or-ambiguous'); }

function hermesBindings(text) {
  const lines = text.split(/\r?\n/);
  const rows = [];
  let section = false, current, sections = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/\s+#.*$/, '').trimEnd();
    if (!line || line.trimStart().startsWith('#')) continue;
    if (/^\S/.test(line)) {
      section = line === 'providers:';
      if (section) sections++;
      current = null;
      continue;
    }
    if (!section) continue;
    const block = /^  ([\w.-]+):$/.exec(line);
    if (!block && !line.startsWith('    ')) return [];
    if (block) {
      current = { id: block[1], envs: [], urls: [], line: i };
      rows.push(current);
    } else if (current) {
      const env = /^    key_env:\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1$/.exec(line);
      if (/^    api_mode:/.test(line)) {
        const mode = /^    api_mode:\s*(['"]?)(\w+)\1$/.exec(line);
        current.apiMode = current.apiMode === undefined && mode ? mode[2] : 'unsupported';
      }
      if (env) current.envs.push(env[2]);
      else if (/^    (?:key_env:|['"])/.test(line)) current.unsafe = true;
      if (/^    (?:base_url|baseURL|endpoint|url):/.test(line)) current.urls.push(i);
      if (/^    (?:<<|api_key|apiKey):/.test(line)) current.unsafe = true;
    }
  }
  return sections === 1 ? rows : [];
}

function providerMapEndpoint(text, { id, context, reference }, url, remove = false) {
  const object = value => value && typeof value === 'object' && !Array.isArray(value);
  if (remove || typeof id !== 'string' || !id || typeof context !== 'string' ||
      typeof reference !== 'string' || !/^CLOAK_REF_/.test(reference)) refuse();
  const doc = JSON.parse(text);
  const providers = doc?.providers;
  if (!object(providers) || !Object.prototype.hasOwnProperty.call(providers, id)) refuse();
  const row = providers[id];
  if (!object(row)) refuse();
  const optionsMode = Object.prototype.hasOwnProperty.call(row, 'options');
  const data = optionsMode ? row.options : row;
  const expectedContext = `providers.${id}${optionsMode ? '.options' : ''}.apiKey`;
  if (!object(data) || context !== expectedContext || data.apiKey !== reference) refuse();
  const validUrl = value => typeof value === 'string' && /^https?:\/\//.test(value);
  for (const [providerId, provider] of Object.entries(providers)) {
    if (!object(provider) || Object.prototype.hasOwnProperty.call(provider, 'options') !== optionsMode) refuse();
    const values = optionsMode ? provider.options : provider;
    if (!object(values) || typeof values.apiKey !== 'string') refuse();
    if (optionsMode) {
      if (Object.keys(provider).some(key => !['name', 'options'].includes(key)) ||
          Object.keys(values).some(key => !['apiKey', 'baseURL'].includes(key))) refuse();
    } else if (Object.keys(provider).some(key => !['name', 'baseUrl', 'apiKey', 'model'].includes(key)) ||
        (provider.model !== undefined && typeof provider.model !== 'string')) refuse();
    if (providerId !== id && !validUrl(optionsMode ? values.baseURL : values.baseUrl)) refuse();
  }
  const endpoint = optionsMode ? 'baseURL' : 'baseUrl';
  if (Object.prototype.hasOwnProperty.call(data, endpoint) ||
      Object.keys(data).some(key => /^(?:base_?url|endpoint|url)$/i.test(key))) refuse();
  data[endpoint] = url;
  return JSON.stringify(doc, null, 2) + '\n';
}

function plan(text, { kind, id, env, providerId, apiType, context, reference }, url, remove = false) {
  if (!/^https?:\/\/[^\s#"'\\]+$/.test(url)) refuse();
  if (kind === 'provider-map-json') return providerMapEndpoint(text, { id, context, reference }, url, remove);
  if (kind === 'hermes' || kind === 'env-yaml') {
    const matches = hermesBindings(text).filter(b => b.id === id || b.envs.includes(env));
    const row = matches[0];
    if (matches.length !== 1 || row.unsafe || row.id !== id || row.envs.length !== 1 || row.envs[0] !== env) refuse();
    const nl = text.includes('\r\n') ? '\r\n' : '\n';
    const lines = text.split(nl);
    const value = '    base_url: ' + url;
    if (remove) {
      if (row.urls.length !== 1 || lines[row.line + 1] !== value) refuse();
      lines.splice(row.line + 1, 1);
    } else {
      if (row.urls.length) refuse();
      lines.splice(row.line + 1, 0, value);
    }
    return lines.join(nl);
  }
  if (!['zcode', 'inline-json'].includes(kind) || !/^(?:builtin:)?[\w-]+$/.test(id)) refuse();
  const doc = JSON.parse(text);
  if (providerId) {
    const rules = doc.config?.providerConfigRules?.providerRules;
    if (doc.schemaVersion !== 1 || !Array.isArray(rules)) refuse();
    const rows = rules.filter(r => r.providerId === providerId || r.templateId === id);
    const row = rows[0];
    if (rows.length !== 1 || row.templateId !== id || row.providerId !== providerId ||
        row.config?.access?.type !== 'api-key' || typeof row.config.access.apiKey !== 'string') refuse();
    const api = row.config.api;
    if (remove) {
      if (api?.baseUrl !== url || api.type !== apiType || Object.keys(api).length !== 2) refuse();
      delete row.config.api;
    } else {
      if (api !== undefined) refuse();
      row.config.api = { type: apiType, baseUrl: url };
    }
    return JSON.stringify(doc, null, 2) + '\n';
  }
  const options = doc?.provider?.[id]?.options;
  if (!options || typeof options.apiKey !== 'string' || Array.isArray(options)) refuse();
  const match = new RegExp('"' + id + '"\\s*:\\s*\\{[^{}]*?"options"\\s*:\\s*\\{', 'g');
  const hits = [...text.matchAll(match)];
  if (hits.length !== 1) refuse();
  const pos = hits[0].index + hits[0][0].length;
  const fragment = '"baseURL":' + JSON.stringify(url) + ',';
  if (remove) {
    if (options.baseURL !== url || !text.startsWith(fragment, pos)) refuse();
    delete options.baseURL;
  } else {
    if (Object.keys(options).some(k => /^(?:base_?url|endpoint|url)$/i.test(k))) refuse();
    options.baseURL = url;
  }
  const next = text.slice(0, pos) + (remove ? text.slice(pos + fragment.length) : fragment + text.slice(pos));
  if (!require('node:util').isDeepStrictEqual(JSON.parse(next), doc)) refuse();
  return next;
}

module.exports = { plan, hermesBindings };

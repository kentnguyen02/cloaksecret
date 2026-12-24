'use strict';

const { extractEnv } = require('../inventory/parsers');

function envAssignmentRegex(name, flags = '') {
  if (typeof name !== 'string' || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
    throw new Error('invalid-env-slot');
  }
  const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp('^[ \\t]*(?:export[ \\t]+)?' + escaped + '[ \\t]*=', flags);
}

function emptyEnvValue(text, context, reference) {
  if (!/^[A-Za-z_]\w*$/.test(context)) throw new Error('invalid-env-slot');
  const lines = text.split('\n');
  const marker = envAssignmentRegex(context);
  const hits = lines.filter(line => marker.test(line));
  if (hits.length > 1 || (hits.length && hits[0].replace(marker, '').trim())) throw new Error('slot-occupied');
  if (hits.length) return lines.map(line => marker.test(line) ? line.replace('=', '=' + reference) : line).join('\n');
  const nl = text.includes('\r\n') ? '\r\n' : '\n';
  return text + (text && !text.endsWith('\n') ? nl : '') + context + '=' + reference + nl;
}

function planProviderRemoval(text, key) {
  const reject = () => { throw new Error('unsafe-provider-removal'); };
  if (!key.value || !['raw', 'raw copy'].includes(key.status) || key.bindingId || key.boundFile ||
      key.overrideFile || key.providerBlock || key.overrideReason === 'ambiguous-endpoint') reject();
  if (key.format === 'env' && /^[A-Za-z_]\w*$/.test(key.context)) {
    const lines = text.split('\n');
    const marker = envAssignmentRegex(key.context);
    const hits = lines.filter(line => marker.test(line));
    if (hits.length !== 1 || hits[0].replace(marker, '').trim() !== key.value) reject();
    return lines.filter(line => !marker.test(line)).join('\n');
  }
  if (key.format !== 'json') reject();
  const doc = JSON.parse(text);
  const shape = customJsonShape(doc);
  const id = key.providerId;
  if (!id || id.startsWith('builtin:')) reject();
  if (shape === 'provider-rules') {
    const rules = doc.config.providerConfigRules.providerRules;
    const i = rules.findIndex(r => r.providerId === id);
    if (key.context !== `config.providerConfigRules.providerRules[${i}].config.access.apiKey`) reject();
    const config = rules[i]?.config;
    if (config?.group !== 'standard-personal' || config.access?.apiKey !== key.value ||
        config.access.type !== 'api-key' || config.api?.baseUrl !== key.baseUrl) reject();
    rules.splice(i, 1);
    doc.config.providerOrder = doc.config.providerOrder.filter(item => item !== id);
  } else if (shape === 'flat-json' || shape === 'options-json') {
    if (key.context !== 'providers.' + id + (shape === 'options-json' ? '.options.apiKey' : '.apiKey')) reject();
    const row = doc.providers[id];
    const data = row?.options || row;
    if (data?.apiKey !== key.value || (data.baseURL || data.baseUrl) !== key.baseUrl) reject();
    delete doc.providers[id];
  } else reject();
  return JSON.stringify(doc, null, 2) + '\n';
}

function countOccurrences(text, needle) {
  return needle ? text.split(needle).length - 1 : 0;
}

function replaceEnvKey(text, envContext, pair) {
  const lines = text.split('\n');
  const indexes = [];
  for (let i = 0; i < lines.length; i++) {
    if (/^\s*([A-Za-z_]\w*)\s*=/.exec(lines[i])?.[1] === envContext) indexes.push(i);
  }
  const row = extractEnv(text).find(k => k.context === envContext);
  if (indexes.length !== 1 || row?.value !== pair.from) throw new Error('override-key-changed');
  const i = indexes[0];
  const split = lines[i].indexOf('=') + 1;
  lines[i] = lines[i].slice(0, split) + lines[i].slice(split).replace(pair.from, () => pair.to);
  return lines.join('\n');
}

function envEndpoint(text, name, url, remove = false) {
  if (!/^[A-Z_][A-Z0-9_]+$/.test(name)) throw new Error('invalid-env-slot');
  const hits = text.match(new RegExp('^[ \\t]*(?:export[ \\t]+)?' + name + '[ \\t]*=.*$', 'gm')) || [];
  const line = name + '=' + url + (text.includes('\r\n') ? '\r\n' : '\n');
  if (remove && hits.length === 1 && text.startsWith(line)) return text.slice(line.length);
  if (remove || hits.length) throw new Error('override-target-changed');
  return line + text;
}

function planYamlBlocks(text, list) {
  const blocks = [];
  const lines = text.split('\n');
  const stack = [];
  const candidates = []; // { lineIdx, envName, fromUrl, block }
  const drain = () => {
    while (stack.length) {
      const done = stack.pop();
      if (done.envName && done.baseUrlLine !== undefined) {
        candidates.push({ lineIdx: done.baseUrlLine, envName: done.envName, fromUrl: done.baseUrlVal, block: done.name });
      }
    }
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/\s+$/, '');
    const trim = line.trim();
    if (!trim || trim.startsWith('#')) continue;
    const m = /^(\s*)([A-Za-z0-9_.-]+):\s*(.*)$/.exec(line);
    if (!m) continue; // array items, multiline scalars, etc. - not bindings
    const indent = m[1].length;
    let value = (m[3] ?? '').trim();
    while (stack.length && stack[stack.length - 1].indent >= indent) {
      const done = stack.pop();
      if (done.envName && done.baseUrlLine !== undefined) {
        candidates.push({ lineIdx: done.baseUrlLine, envName: done.envName, fromUrl: done.baseUrlVal, block: done.name });
      }
    }
    if (value === '') {
      stack.push({ indent, name: m[2], baseUrlLine: undefined, baseUrlVal: null, envName: null });
      continue;
    }
    value = value.replace(/\s+#.*$/, '').replace(/^['"]|['"]$/g, '').trim();
    const cur = stack[stack.length - 1] || null;
    if (!cur) continue; // top-level scalar - nothing binds here
    if (/^base_url$/i.test(m[2])) {
      if (cur.baseUrlLine === undefined) { cur.baseUrlLine = i; cur.baseUrlVal = value; }
      continue;
    }
    if (/^key_env$/i.test(m[2])) {
      const env = value.replace(/^\$/, '').replace(/^\{|\}$/g, '');
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(env) && !cur.envName) cur.envName = env;
    }
  }
  drain();
  const edits = new Map(); // lineIdx -> { fromUrl, toUrl }
  for (const b of list) {
    let hits = 0;
    for (const t of candidates) {
      if (t.envName !== b.envVar || t.fromUrl !== b.fromUrl || edits.has(t.lineIdx)) continue;
      edits.set(t.lineIdx, { fromUrl: t.fromUrl, toUrl: b.toUrl, block: t.block });
      hits++;
    }
    blocks.push({ envVar: b.envVar, blocks: hits });
    if (hits === 0) return { updated: null, blocks, edits: 0, error: 'yaml-block-not-found' };
  }
  let missing = null;
  const updatedLines = lines.map((line, i) => {
    const edit = edits.get(i);
    if (!edit) return line;
    if (!line.includes(edit.fromUrl)) { missing = edit.fromUrl; return line; }
    return line.split(edit.fromUrl).join(edit.toUrl);
  });
  if (missing) return { updated: null, blocks, edits: edits.size, error: 'url-line-not-found' };
  const updated = updatedLines.join('\n');
  if (updated === text) return { updated, blocks, edits: edits.size, error: 'replacement-is-noop' };
  return { updated, blocks, edits: edits.size, error: null };
}

// Only extend a uniform custom map. Built-in templates do not prove custom support.
function customJsonShape(doc) {
  const rules = doc?.config?.providerConfigRules?.providerRules;
  if (doc?.config?.providerConfigRules !== undefined) {
    if (doc.schemaVersion !== 1 || !Array.isArray(rules) || !Array.isArray(doc.config.providerOrder) ||
        ['providers', 'provider', 'model_providers', 'custom_providers'].some(key => key in doc) ||
        !rules.every(r => typeof r?.providerId === 'string' && r.providerId && r.config &&
          typeof r.config === 'object' && !Array.isArray(r.config))) return null;
    return new Set(rules.map(r => r.providerId)).size === rules.length ? 'provider-rules' : null;
  }
  const map = doc?.providers;
  if (!map || typeof map !== 'object' || Array.isArray(map) ||
      ['provider', 'model_providers', 'custom_providers'].some(key => key in doc)) return null;
  let shape = null;
  for (const [id, row] of Object.entries(map)) {
    if (!id || id.startsWith('builtin:') || !row || typeof row !== 'object') return null;
    const options = row.options || row;
    const url = row.options ? options.baseURL : options.baseUrl;
    if (typeof url !== 'string' || !/^https?:\/\//.test(url) || typeof options.apiKey !== 'string') return null;
    const next = row.options ? 'options-json' : 'flat-json';
    const fields = row.options ? ['name', 'options'] : ['name', 'baseUrl', 'apiKey'];
    if (Object.keys(row).some(k => !(fields.includes(k) || (k === 'model' && typeof row.model === 'string'))) || (row.options &&
        Object.keys(options).some(k => k !== 'baseURL' && k !== 'apiKey'))) return null;
    if (shape && shape !== next) return null;
    shape = next;
  }
  return shape || 'empty-json';
}

function planJsonInsert(text, { templateId, desktopPackage, customShape, apiMode, sdk, modelId, created, providerId, providerName, proxyUrl, reference }) {
  let doc;
  try { doc = JSON.parse(!text.trim() && created ? '{}' : text); } catch { return { reason: 'json-parse-failed' }; }
  if (desktopPackage) return require('../openCodeOverride').insertDesktop(doc,
    { providerId, providerName, proxyUrl, reference, modelId, desktopPackage });
  if (customShape && customJsonShape(doc) !== customShape) return { reason: 'config-changed' };
  if (customShape === 'provider-rules') {
    const { providerOrder, providerConfigRules: { providerRules } } = doc.config;
    if (!apiMode) return { reason: 'protocol-required' };
    if (providerRules.some(r => r.providerId === providerId) || providerOrder.includes(providerId)) return { reason: 'provider-exists' };
    const models = modelId ? [modelId] : [];
    providerRules.push({ providerId, providerName, ...(templateId ? { templateId } : {}), enabled: true, config: {
      group: 'standard-personal', access: { type: 'api-key', apiKey: reference },
      api: { type: apiMode, baseUrl: proxyUrl }, personalModelIds: models, modelOrder: models,
    } });
    providerOrder.push(providerId);
    return { next: JSON.stringify(doc, null, 2) + '\n' };
  }
  const CONTAINER_NAMES = ['providers', 'provider', 'model_providers', 'custom_providers'];
  let holder = CONTAINER_NAMES.map(k => doc && doc[k]).find(v => v && typeof v === 'object' && !Array.isArray(v)) || null;
  if (!holder) {
    // a json app without a providers container gains one instead of being refused.
    // refusal survives only for a container name the app already uses, or a non-object document root.
    if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return { reason: 'insert-shape-unknown' };
    const taken = CONTAINER_NAMES.some(k => doc[k] !== undefined && (!doc[k] || typeof doc[k] !== 'object' || Array.isArray(doc[k])));
    if (taken) return { reason: 'insert-shape-unknown' };
    doc.providers = {};
    holder = doc.providers;
  }
  if (holder[providerId]) return { next: text, exists: true };
  if (sdk && (holder !== doc.provider || 'providers' in doc)) return { reason: 'unsupported-layout' };
  if (sdk && (!modelId || doc.model !== `${providerId}/${modelId}`)) return { reason: 'config-changed' };
  holder[providerId] = customShape === 'flat-json' ? { name: providerName, baseUrl: proxyUrl, apiKey: reference }
    : { name: providerName, ...(sdk ? { npm: sdk, models: { [modelId]: { name: modelId } } } : {}),
    options: { baseURL: proxyUrl, apiKey: reference } };
  return { next: JSON.stringify(doc, null, 2) + '\n' };
}

function planTomlInsert(text, { providerId, providerName, proxyUrl, reference }) {
  const table = /(^|\n)\s*\[model_providers\]\s*(\n|$)/.test(text) ? 'model_providers' : 'providers';
  const header = `[${table}.${providerId}]`;
  const esc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  if (new RegExp('^\\s*\\[' + esc(table) + '\\.' + esc(providerId) + '\\]\\s*$', 'm').test(text)) {
    return { next: text, exists: true, header };
  }
  const lines = [
    header,
    'name = "' + String(providerName).replace(/["\\]/g, '') + '"',
    'base_url = "' + proxyUrl + '"',
    'api_key = "' + reference + '"',
  ];
  return { next: text.replace(/\s*$/, '') + '\n' + lines.join('\n') + '\n', header };
}

module.exports = {
  emptyEnvValue, countOccurrences, customJsonShape, envEndpoint, replaceEnvKey, planProviderRemoval,
  planYamlBlocks, envAssignmentRegex, planJsonInsert, planTomlInsert,
};

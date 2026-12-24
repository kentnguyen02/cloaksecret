'use strict';

const fs = require('node:fs');
const { REF_PATTERN } = require('../reference');
const { extractYamlBindings, EXTRACTORS, jsonProviderUrls } = require('../inventory/parsers');
const { slotShape } = require('../inventory/matching');
const { encChromiumDecrypt, encExtract } = require('../inventory/chromium');

function writeProof(format, text) {
  try {
    if (format === 'yaml') {
      return {
        pair: false,
        pairSample: null,
        envKeys: [],
        binds: extractYamlBindings(text).filter(b => !!b.baseUrl)
          .map(b => ({ envName: b.envName, baseUrl: b.baseUrl })),
        slots: slotShape('yaml', text),
        provKeys: [],
        provUrls: [],
        parseOk: true,
      };
    }
    const rows = (EXTRACTORS[format] || (() => []))(text);
    const hit = rows.find(r => !!r.value && !!r.baseUrl) || null;
    const isJson = format === 'json';
    return {
      pair: !!hit,
      pairSample: hit ? { name: hit.name || hit.context || null, value: hit.value, url: hit.baseUrl } : null,
      envKeys: format === 'env' ? rows.map(r => r.context) : [],
      slots: slotShape(format, text),
      binds: [],
      provKeys: isJson ? rows.filter(r => !!r.value).map(r => ({ id: r.providerId || r.providerName || null, ref: REF_PATTERN.test(String(r.value)) })) : [],
      provUrls: isJson ? jsonProviderUrls(text) : [],
      parseOk: true,
    };
  } catch {
    return { pair: false, pairSample: null, envKeys: [], binds: [], provKeys: [], provUrls: [], slots: { key: false, url: false }, parseOk: false };
  }
}

// targeted verify for one written file: the same per-file extraction the scan uses, answered
// for one reference instead of walking every profile root. enc stores decrypt first, so the
// bytes alone never count as proof. yaml carries no key rows in the scan either, so it is false.
function fileHoldsReference(file, reference, { format = null, encKey = null, expectedUrl, boundFile, sdk, providerId, modelId, apiMode, observe } = {}) {
  let buf;
  try { buf = fs.readFileSync(file); } catch { return false; }
  if (encKey) {
    const payload = encChromiumDecrypt(buf, encKey);
    if (!payload) return false;
    const { rows } = encExtract(payload);
    const hit = rows.find(r => r.value === reference && (!expectedUrl || r.baseUrl === expectedUrl));
    if (hit) observe?.(hit.context);
    return !!hit;
  }
  const text = buf.toString('utf8');
  const fmt = format && format !== 'enc-chromium' ? format
    : (/\.json$/i.test(file) ? 'json' : /\.toml$/i.test(file) ? 'toml' : 'env');
  let rows;
  try { rows = (EXTRACTORS[fmt] || (() => []))(text); } catch { return false; }
  const row = rows.find(r => r?.value === reference);
  if (!row) return false;
  if (sdk) {
    const doc = JSON.parse(text);
    const provider = doc.provider?.[providerId];
    if (provider?.npm !== sdk || provider.options?.apiKey !== reference || provider.options.baseURL !== expectedUrl) return false;
    if (doc.model !== `${providerId}/${modelId}` || provider.models?.[modelId]?.name !== modelId) return false;
  }
  if (fmt === 'json' && apiMode) {
    const rules = JSON.parse(text).config?.providerConfigRules?.providerRules;
    const entry = rules?.find(r => r.providerId === providerId)?.config;
    if (entry?.access?.apiKey !== reference || entry.api?.type !== apiMode || entry.api.baseUrl !== expectedUrl ||
        (modelId && entry.personalModelIds?.[0] !== modelId)) return false;
  }
  observe?.(row.context);
  if (!expectedUrl || !boundFile) return !expectedUrl || row.baseUrl === expectedUrl;
  const targets = extractYamlBindings(fs.readFileSync(boundFile, 'utf8')).filter(b => b.envName === row.context);
  return targets.length === 1 && (!modelId || targets[0].modelId === modelId) && targets[0].baseUrl === expectedUrl && (!apiMode || targets[0].apiMode === apiMode);
}

module.exports = { writeProof, fileHoldsReference };

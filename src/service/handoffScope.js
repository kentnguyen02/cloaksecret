'use strict';

const crypto = require('node:crypto');
const { customProviderId, CLOAK_PROTOCOLS } = require('../cloak-core/endpointProtocol');
const { generateReference, isReference } = require('../cloak-core/reference');

const HANDOFF_TTL_MS = 30 * 60 * 1000;
const APP_ID_RE = /^[a-z0-9][a-z0-9_-]{0,63}$/;
const CREDENTIAL_ID_RE = /^cred_[0-9a-f]{24}$/;
const HANDOFF_ID_RE = /^handoff_[0-9a-f]{32}$/;
const SECRET_FIELD_RE = /^(?:value|secret|token|api[_-]?key|credential(?:value|secret)?|plaintext)$/i;

function text(value, max = 200) {
  return typeof value === 'string' && value.length > 0 && value.length <= max && !/[\r\n]/.test(value)
    ? value
    : null;
}

function safeUrl(value) {
  if (typeof value !== 'string' || value.length > 2048) return null;
  try {
    const parsed = new URL(value);
    if (!['http:', 'https:'].includes(parsed.protocol) || parsed.username || parsed.password || parsed.search || parsed.hash) return null;
    return parsed.href.replace(/\/$/, '');
  } catch { return null; }
}

function uniqueIds(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 64) return null;
  const ids = [...new Set(value)];
  return ids.length === value.length && ids.every(id => typeof id === 'string' && APP_ID_RE.test(id)) ? ids : null;
}

function rejectSecretFields(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return false;
  return Object.keys(payload).some(key => SECRET_FIELD_RE.test(key));
}

function normalizeHandoffInput(payload) {
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return { error: 'invalid-handoff' };
  if (rejectSecretFields(payload)) return { error: 'raw-secret-not-accepted' };
  if (typeof payload.credentialId !== 'string' || !CREDENTIAL_ID_RE.test(payload.credentialId)) return { error: 'invalid-credential' };
  const apps = uniqueIds(payload.apps);
  if (!apps) return { error: 'invalid-app-scope' };
  const protocol = payload.protocol === undefined || payload.protocol === '' ? 'auto' : payload.protocol;
  if (typeof protocol !== 'string' || (protocol !== 'auto' && !CLOAK_PROTOCOLS.has(protocol))) return { error: 'unsupported-protocol' };
  const upstreamUrl = payload.upstreamUrl === undefined ? null : safeUrl(payload.upstreamUrl);
  if (payload.upstreamUrl !== undefined && !upstreamUrl) return { error: 'invalid-url' };
  const proxyUrl = payload.proxyUrl === undefined ? null : safeUrl(payload.proxyUrl);
  if (payload.proxyUrl !== undefined && !proxyUrl) return { error: 'invalid-proxy-url' };
  const providerId = payload.providerId === undefined ? null : text(payload.providerId, 80);
  if (payload.providerId !== undefined && !providerId) return { error: 'invalid-provider' };
  const providerName = payload.providerName === undefined ? null : text(payload.providerName, 120);
  if (payload.providerName !== undefined && !providerName) return { error: 'invalid-provider-name' };
  const modelId = payload.modelId === undefined || payload.modelId === '' ? null : text(payload.modelId, 200);
  if (payload.modelId !== undefined && payload.modelId !== '' && !modelId) return { error: 'invalid-model' };
  return { value: { credentialId: payload.credentialId, apps, protocol, upstreamUrl, proxyUrl, providerId, providerName, modelId } };
}

function makeHandoffScope({ payload, record, appCatalog, proxyUrl, now = Date.now(), usedReferences = new Set() }) {
  const normalized = normalizeHandoffInput(payload);
  if (normalized.error) return normalized;
  if (!record || record.id !== normalized.value.credentialId || record.status !== 'active' || record.decoy) {
    return { error: 'credential-unavailable' };
  }
  const upstreamUrl = record.upstream?.baseUrl || normalized.value.upstreamUrl;
  if (!upstreamUrl || !safeUrl(upstreamUrl)) return { error: 'destination-required' };
  if (normalized.value.upstreamUrl && normalized.value.upstreamUrl !== upstreamUrl) return { error: 'destination-mismatch' };
  const actualProxyUrl = safeUrl(proxyUrl);
  if (!actualProxyUrl) return { error: 'proxy-unavailable' };
  if (normalized.value.proxyUrl && normalized.value.proxyUrl !== actualProxyUrl) return { error: 'proxy-mismatch' };
  const providerId = normalized.value.providerId || customProviderId(normalized.value.providerName, upstreamUrl) || record.provider;
  if (!text(providerId, 80)) return { error: 'provider-unavailable' };
  const apps = [];
  for (const id of normalized.value.apps) {
    const app = appCatalog.get(id);
    if (!app || app.pickable === false || app.write === 'unsupported') return { error: 'app-not-approved', app: id };
    let reference;
    do { reference = generateReference(providerId); } while (usedReferences.has(reference) || !isReference(reference));
    usedReferences.add(reference);
    apps.push({ id, name: app.name || id, reference, protocol: normalized.value.protocol, modelId: normalized.value.modelId });
  }
  return {
    value: {
      handoffId: 'handoff_' + crypto.randomBytes(16).toString('hex'),
      credentialId: record.id,
      providerId,
      providerName: normalized.value.providerName || providerId,
      protocol: normalized.value.protocol,
      modelId: normalized.value.modelId,
      upstreamUrl,
      proxyUrl: actualProxyUrl,
      apps,
      createdAt: new Date(now).toISOString(),
      expiresAt: now + HANDOFF_TTL_MS,
    },
  };
}

function isHandoffId(value) { return typeof value === 'string' && HANDOFF_ID_RE.test(value); }

function selectHandoffApps(scope, requested) {
  const ids = requested === undefined ? scope.apps.map(app => app.id) : uniqueIds(requested);
  if (!ids) return { error: 'invalid-app-scope' };
  const selected = ids.map(id => scope.apps.find(app => app.id === id));
  if (selected.some(app => !app)) return { error: 'approval-scope' };
  return { value: selected };
}

function scopeExpired(scope, now = Date.now()) {
  return !scope || typeof scope.expiresAt !== 'number' || now > scope.expiresAt;
}

module.exports = {
  HANDOFF_TTL_MS, HANDOFF_ID_RE, normalizeHandoffInput, makeHandoffScope,
  isHandoffId, selectHandoffApps, scopeExpired, safeUrl,
};

'use strict';

const crypto = require('node:crypto');
const { getProvider } = require('../../cloak-core/policy');
const { sameEndpoint } = require('../../cloak-core/endpointProtocol');

function createCapture({ registry, secretsById, syncSecrets, customProviders, resolveUpstreamBinding }) {
  const saveProofs = new Map();
  const clipboard = { latestCopy: null, copyOrder: 0 };

  const copied = new Map();
  function currentCopy() {
    if (!clipboard.latestCopy) return null;
    const rec = registry.get(clipboard.latestCopy.id);
    if (!rec || rec.status !== 'active' || rec.reference !== clipboard.latestCopy.reference ||
        !secretsById.has(rec.id) || crypto.createHmac('sha256', secretsById.get(rec.id)).update(rec.reference).digest('hex') !== clipboard.latestCopy.proof) return null;
    const { id, reference, captureId, order } = clipboard.latestCopy;
    return { id, reference, captureId, order };
  }
  function composerValue(payload, scope) {
    if (!payload?.captureId) return payload?.value;
    if (scope !== 'page' && scope !== 'admin') return null;
    syncSecrets();
    const copy = currentCopy();
    if (!copy || copy.captureId !== payload.captureId || payload.value !== undefined) return null;
    const rec = registry.get(copy.id);
    const provider = getProvider(rec.provider, customProviders());
    const url = resolveUpstreamBinding(payload.upstreamUrl);
    if (!url.ok || (rec.upstream && !sameEndpoint(rec.upstream.baseUrl, url.upstream.baseUrl))) return null;
    if (provider?.host && new URL(url.upstream.baseUrl).origin !==
        new URL(provider.scheme + '://' + provider.host + (provider.port ? ':' + provider.port : '')).origin) return null;
    if (provider?.baseUrl && !sameEndpoint(provider.baseUrl, url.upstream.baseUrl)) return null;
    return secretsById.get(copy.id);
  }
  function savedForSetup(id) {
    const saveProof = crypto.randomBytes(24).toString('hex');
    saveProofs.set(id, { saveProof, at: Date.now(),
      fingerprint: crypto.createHmac('sha256', secretsById.get(id)).update(saveProof).digest('hex') });
    return { saveProof };
  }
  return { saveProofs, clipboard, copied, currentCopy, composerValue, savedForSetup };
}

module.exports = { createCapture };

'use strict';

const crypto = require('node:crypto');
const { getProvider } = require('../../cloak-core/policy');
const { sameEndpoint } = require('../../cloak-core/endpointProtocol');

function createCapture({ registry, secretsById, syncSecrets, customProviders, resolveUpstreamBinding, assertPublicDestination }) {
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
  function capturedRecord(payload, scope) {
    if (scope !== 'page' && scope !== 'admin') return null;
    syncSecrets();
    const copy = currentCopy();
    if (!copy || copy.captureId !== payload.captureId || payload.value !== undefined) return null;
    return registry.get(copy.id);
  }
  function composerValue(payload, scope) {
    if (!payload?.captureId) return payload?.value;
    const rec = capturedRecord(payload, scope);
    if (!rec) return null;
    const provider = getProvider(rec.provider, customProviders());
    const url = resolveUpstreamBinding(payload.upstreamUrl);
    if (!url.ok || (rec.upstream && !sameEndpoint(rec.upstream.baseUrl, url.upstream.baseUrl))) return null;
    if (provider?.host && new URL(url.upstream.baseUrl).origin !==
        new URL(provider.scheme + '://' + provider.host + (provider.port ? ':' + provider.port : '')).origin) return null;
    if (provider?.baseUrl && !sameEndpoint(provider.baseUrl, url.upstream.baseUrl)) return null;
    return secretsById.get(rec.id);
  }
  async function repairCapturedEndpoint(payload, scope) {
    if (!payload?.captureId) return;
    const rec = capturedRecord(payload, scope);
    if (!rec?.upstream || rec.label !== 'swapped from clipboard' || getProvider(rec.provider, customProviders())) return;
    const binding = resolveUpstreamBinding(payload.upstreamUrl);
    if (!binding.ok) return;
    const previous = new URL(rec.upstream.baseUrl);
    const supplied = new URL(binding.upstream.baseUrl);
    // Older Shield versions removed the API version during clipboard pairing.
    if (previous.protocol !== 'https:' || previous.origin !== supplied.origin || previous.search || previous.hash ||
        supplied.pathname !== previous.pathname.replace(/\/$/, '') + '/v1') return;
    const destination = await assertPublicDestination(binding.upstream.baseUrl);
    if (!destination.ok || !capturedRecord(payload, scope)) return;
    registry.setUpstream(rec.id, binding.upstream, { expectedBaseUrl: rec.upstream.baseUrl });
  }
  function savedForSetup(id) {
    const saveProof = crypto.randomBytes(24).toString('hex');
    saveProofs.set(id, { saveProof, at: Date.now(),
      fingerprint: crypto.createHmac('sha256', secretsById.get(id)).update(saveProof).digest('hex') });
    return { saveProof };
  }
  return { saveProofs, clipboard, copied, currentCopy, composerValue, repairCapturedEndpoint, savedForSetup };
}

module.exports = { createCapture };

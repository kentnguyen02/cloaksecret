'use strict';

const { getProvider } = require('./policy');
const { REF_PATTERN } = require('./reference');

// provider follows the detected pattern only when the proxy can reach that vendor, else 'generic'
// (the proxy refuses with unknown_provider). customByName (audit 2026-11-20): pass the same table you resolved with.
function storeDetectedSecret({ registry, store, value, provider, label, reference, upstream, customByName = null }) {
  // owner #3 (2026-12-09): a reference is never a secret. the Shield once vaulted a copied file
  // PATH as a generic key; from then on any copy carrying its ref re-swapped forever. every
  // writer funnels through here, so refusing a ref-shaped value at the choke point keeps the
  // vault from ever holding one. fail closed: nothing is created, nothing left behind.
  if (typeof value === 'string' && REF_PATTERN.test(value.trim())) {
    throw new Error('ref-shaped value rejected: a CLOAK_REF is not a secret');
  }
  const real = provider !== 'mock-provider' && getProvider(provider, customByName || null);
  const created = registry.create({
    reference,
    provider: real ? provider : 'generic',
    referenceTag: provider,
    label,
    // WP2 2026-12-07: copy, never alias the provider table's array into stored record state.
    policy: { allowedPathPrefixes: real ? [...real.allowedPathPrefixes] : [] },
    upstream: real ? null : (upstream || null),
  });
  try {
    store.put(created.id, value);
  } catch (e) {
    registry.remove(created.id); // never leave a reference that points at nothing
    throw e;
  }
  return created;
}

module.exports = { storeDetectedSecret };

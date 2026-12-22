'use strict';

// P3b server scan cache. The 3-way diagnosis measured /admin/apps/scan
// running a 1.1-1.7s synchronous fs walk per request on a single-threaded service; the SSE
// scan-changed feed (4x/12s) kept re-triggering it and every tab click / History fetch queued
// behind it. Cache contract: TTL freshness, force=1 (the owner's Rescan) is NEVER a hit and
// re-seeds the slot, mutations invalidate. The scan is a dashboard VIEW — auth decisions never
// read this cache; staleness bounds to ttlMs and the Rescan is always truth.
function makeScanCache({ ttlMs = 12000, now = () => Date.now() } = {}) {
  const slots = new Map();
  let generation = 0;

  function get(key, force, walk) {
    const slot = slots.get(key);
    if (!force && slot && now() - slot.at < ttlMs) {
      return { hit: true, value: slot.value };
    }
    const value = walk();
    slots.set(key, { at: now(), value });
    return { hit: false, value };
  }

  async function getAsync(key, force, walk) {
    const slot = slots.get(key);
    if (!force && slot && now() - slot.at < ttlMs) {
      return { hit: true, value: slot.value };
    }
    const started = generation;
    const isCurrent = () => generation === started && slots.get(key) === slot;
    const value = await walk(isCurrent);
    if (value === null || !isCurrent()) return null;
    slots.set(key, { at: now(), value });
    return { hit: false, value };
  }

  function invalidate() {
    generation++;
    slots.clear();
  }

  return { get, getAsync, invalidate };
}

module.exports = { makeScanCache };
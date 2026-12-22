'use strict';

// long-lived state maps kept expired entries forever (grants,
// attestations, used proofs, pid/image caches and strikes). Every writer sweeps first,
// so the maps hold live entries plus whatever expired since the last write.
function pruneExpired(map, expiryOf, now = Date.now()) {
  let removed = 0;
  for (const [key, value] of map) {
    const expiresAt = expiryOf(value);
    if (typeof expiresAt === 'number' && expiresAt <= now) { map.delete(key); removed++; }
  }
  return removed;
}

module.exports = { pruneExpired };

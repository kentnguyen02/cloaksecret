'use strict';

// fixed-window per-caller rate limiter (audit 2026-11-10). the open lanes are local-only by
// design but must not be unbounded. in memory: a restart resets it.

function createRateLimiter({ windowMs = 60000, max = 240 } = {}) {
  let windowStart = 0;
  let counts = new Map();

  return function take(key, now = Date.now()) {
    if (now - windowStart >= windowMs) {
      windowStart = now;
      counts = new Map();
    }
    const n = (counts.get(key) || 0) + 1;
    counts.set(key, n);
    if (n > max) {
      return { allowed: false, count: n, retryAfterMs: Math.max(0, windowMs - (now - windowStart)) };
    }
    return { allowed: true, count: n };
  };
}

module.exports = { createRateLimiter };

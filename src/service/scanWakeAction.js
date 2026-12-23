'use strict';

// O2 (perf note 2026-12-08): a wake has two jobs — ping the listeners and report the last known
// count. The invalidate that follows an eager scan threw its result away, so every change on disk
// cost two full walks. The walk now runs on the next read, once.
//
// `scan` is accepted only so a test can prove a wake never calls it.
function makeWakeAction({ broadcast, lastApps, scan } = {}) {
  return function onScanWake() {
    try {
      if (typeof broadcast === 'function') broadcast();
    } catch { /* one dead listener must not stop the wake */ }
    const apps = (typeof lastApps === 'function' && (lastApps() || 0)) || 0;
    return { apps };
  };
}

module.exports = { makeWakeAction };

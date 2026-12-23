'use strict';

// wake-on-change scanner: no polling, no timers. one non-recursive
// fs.watch per root (create/delete/rename of the children the walk reads) plus one per catalog
// home dir, so a known app's config edit lands too. bursts coalesce into one debounced wake.
// every handle is unref'd, so tests and short-lived processes stay free to exit.
const fs = require('node:fs');

function createScanWatcher({ roots, onChange, debounceMs = 800, logger, retryMs = 30000 } = {}) {
  const watchers = new Map(); // root -> FSWatcher
  const pendingRetry = new Set(); // roots awaiting re-arm (F7)
  const requested = new Set();
  const changes = new Map();
  let timer = null;
  let closed = false;

  function fire() {
    timer = null;
    if (closed) return;
    const batch = [...changes.values()];
    changes.clear();
    try {
      if (typeof onChange === 'function') onChange(batch);
    } catch (err) {
      if (logger && typeof logger.warn === 'function') logger.warn('scan-watch-cb-failed', { error: String(err) });
    }
  }

  function touch(root, event, name) {
    if (closed) return;
    const filename = typeof name === 'string' && name ? name : null;
    changes.set(root + '\0' + (filename || ''), { root, event, filename });
    if (timer) clearTimeout(timer);
    timer = setTimeout(fire, debounceMs);
    if (timer.unref) timer.unref();
  }

  // F7 (external scan audit 2026-12-04): a watcher whose root blips (unmounted drive,
  // renamed dir) was closed and NEVER re-armed — that root stopped waking the scan until a
  // service restart. every loss path now schedules one re-arm attempt; a root that
  // reappears gets its watcher back.
  function scheduleRetry(root) {
    if (closed || !root || pendingRetry.has(root)) return;
    pendingRetry.add(root);
    const t = setTimeout(() => {
      pendingRetry.delete(root);
      if (requested.has(root)) watch(root);
    }, retryMs);
    if (t.unref) t.unref();
  }

  function watch(root) {
    if (closed || !root || watchers.has(root)) return;
    let w;
    try {
      w = fs.watch(root, { persistent: false, recursive: false }, (event, name) => touch(root, event, name));
    } catch {
      scheduleRetry(root); // vanished or unwatchable root: re-arm when it returns
      return;
    }
    if (w.unref) w.unref();
    w.on('error', () => {
      try { w.close(); } catch { /* already closed */ }
      watchers.delete(root);
      touch(root, 'rename', null);
      scheduleRetry(root);
    });
    watchers.set(root, w);
  }

  function addRoot(root) {
    requested.add(root);
    watch(root);
  }

  for (const r of roots || []) addRoot(r);

  return {
    addRoot,
    setRoots(roots) {
      for (const root of requested) {
        if (roots.has(root)) continue;
        requested.delete(root);
        const watcher = watchers.get(root);
        if (watcher) watcher.close();
        watchers.delete(root);
      }
      for (const root of roots) addRoot(root);
    },
    has: (root) => watchers.has(root), // test seam + honest introspection
    close() {
      closed = true;
      if (timer) clearTimeout(timer);
      timer = null;
      for (const w of watchers.values()) {
        try { w.close(); } catch { /* already closed */ }
      }
      watchers.clear();
      pendingRetry.clear();
      requested.clear();
      changes.clear();
    },
  };
}

module.exports = { createScanWatcher };

'use strict';

const createComposerScanEvents = ({
  state, scanReload, refreshShieldState, acLoadDeepJobs, acFacts, toast, confirmedKey,
  ignoredKeys, ignoreId, renderMatrix, showModelCall, trackDeepScan, refreshDeepScan, loadClientToken,
}) => {
  // §9: one SSE stream, one re-render per change, the scan
  // sleeps and pings here when something changed on disk. The token rides the query
  // string (EventSource cannot send headers).
  let scanEvents = null, opened = false;
  function connectScanEvents() {
    if (scanEvents || !state.apiToken || typeof EventSource === 'undefined') return;
    try {
      scanEvents = new EventSource('/admin/apps/scan-events?token=' + encodeURIComponent(state.apiToken));
      scanEvents.addEventListener('shield-copy', () => void refreshShieldState());
      scanEvents.addEventListener('scan-changed', event => {
        let completed = false;
        try { completed = JSON.parse(event.data)?.deepScanComplete === true; } catch { /* regular refresh */ }
        if (completed) void scanReload.requestFreshView();
        else scanReload.request();
      });
      scanEvents.addEventListener('open', () => {
        if (opened) void scanReload.requestFreshView();
        opened = true;
        state.acDeepJobs = new Map();
        void acLoadDeepJobs();
      });
      scanEvents.addEventListener('model-call', event => {
        if (!state.scan) return;
        const { id, at, firstCall } = JSON.parse(event.data);
        if (!id) return;
        (state.scan.firstCalls ||= {})[id] = firstCall;
        for (const slot of document.querySelectorAll('.conn-slot[data-binding-id]')) {
          if (slot.dataset.bindingId === id) showModelCall(slot.firstElementChild, firstCall);
        }
        if (!at) return;
        if (!state.scan.connectedBindings?.[id]) {
          const app = state.scan.apps?.find(a => acFacts(a).keys.some(k => k.bindingId === id && !k.disconnected));
          if (app) toast(app.name + ' connected. A model response came through CredLoop.', 'ok');
        }
        (state.scan.connectedBindings ||= {})[id] = at;
        for (const app of state.scan.apps || []) {
          const key = acFacts(app).keys.find(k => k.bindingId === id && confirmedKey(k));
          if (key && ignoredKeys.has(ignoreId(app.id, key))) renderMatrix();
        }
        for (const row of document.querySelectorAll('#dash-body .dash-detail')) {
          if (row.providerSlot?.bindingId !== id) continue;
          for (const button of row.querySelectorAll('.k-menu button')) if (button.textContent === 'Ignore this key') button.remove();
        }
      });
      scanEvents.addEventListener('deep-scan', (event) => {
        let job;
        try { job = JSON.parse(event.data).job; } catch { return; }
        if (!trackDeepScan(job)) return;
        refreshDeepScan(job.appId);
      });
      // One clean reconnect after the token is re-minted (owner incident 2026-11-28). The
      // NATIVE EventSource retry re-fires the SAME stale token every few seconds, after a
      // service restart every retry hit the admin gate tokenless and tripped the honeypot
      // door. Close on error, re-mint once, then reconnect with the fresh token.
      let retries = 0;
      scanEvents.addEventListener('error', () => {
        const dead = scanEvents;
        scanEvents = null;
        try { if (dead) dead.close(); } catch { /* already closed */ }
        const retry = async () => {
          await Promise.resolve().then(() => loadClientToken()).catch(() => {});
          if (state.apiToken) return connectScanEvents();
          if (++retries < 3) setTimeout(retry, 15000);
        };
        setTimeout(retry, 5000);
      });
    } catch { scanEvents = null; }
  }

  return { connectScanEvents };
};

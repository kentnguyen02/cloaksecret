'use strict';

const createComposerScan = ({
  $, state, api, authHeaders, createScanViewRefresh, makeReloadScheduler,
  renderMatrix, renderAppConnect, updateActionButtons, currentAppScan, trackDeepScan,
  saveScanCache, scannedSuffix, sameScanContent, toast,
}) => {
  async function loadCreds() {
    try {
      const { ok, body } = await api('/admin/credentials', { headers: authHeaders() });
      if (ok) state.creds = body.credentials || [];
      return ok;
    } catch {
      return false;
    }
  }

  let iconRescanTries = 0;
  // The storm gate: one throttled reload pipeline for everything that
  // refreshes the matrix. SSE path → request() = scan only, credentials OFF the storm path,
  // min-interval 10s; the owner's Rescan → requestNow() = full refresh, never throttled.
  let scanActiveTab = 'home';
  const scanViewRefresh = createScanViewRefresh({ renderMatrix, renderAppConnect, activeTab: () => scanActiveTab });
  function markScanViewsDirty() {
    if (!scanViewRefresh.markDirty()) updateActionButtons();
  }
  function flushScanViews(tab) {
    scanActiveTab = tab;
    scanViewRefresh.flush(tab);
  }

  const scanReload = makeReloadScheduler({
    minIntervalMs: 10000,
    run: (bypass) => loadMatrix({ creds: !!bypass, force: !!bypass }),
  });
  let iconRescanTimer = null;
  function scheduleIconRescan() {
    if (iconRescanTries >= 2 || iconRescanTimer) return;
    iconRescanTimer = setTimeout(() => {
      iconRescanTimer = null;
      iconRescanTries += 1;
      scanReload.request(); // through the gate — an icon retry never stacks on a live reload
    }, 3000);
    if (iconRescanTimer.unref) iconRescanTimer.unref();
  }
  async function loadMatrix({ creds = true, force = false, scan = null } = {}) {
    const jobs = state.acDeepJobs;
    const previousScan = state.scan;
    const previousError = state.scanError;
    const previousCreds = JSON.stringify(state.creds);
    const pending = [scan && !force ? { ok: true, body: scan } : api('/admin/apps/scan' + (force ? '?force=1' : ''), { headers: authHeaders() })];
    if (creds) pending.push(api('/admin/credentials', { headers: authHeaders() }));
    const [scanRes, credRes] = await Promise.allSettled(pending);
    if (scanRes.status === 'fulfilled' && scanRes.value.ok) {
      state.scan = currentAppScan(scanRes.value.body);
      if (jobs === state.acDeepJobs) {
        for (const job of state.scan?.deepScanJobs || []) trackDeepScan(job);
      }
      state.scanError = null;
      if (state.scan && state.scan.iconsPending > 0) scheduleIconRescan();
      else iconRescanTries = 0;
    } else {
      state.scanError = scanRes.status === 'fulfilled'
        ? (scanRes.value.body?.error || `HTTP ${scanRes.value.status}`)
        : 'service unreachable';
    }
    if (credRes && credRes.status === 'fulfilled' && credRes.value.ok) {
      state.creds = credRes.value.body.credentials || [];
    }
    if (state.scan && !state.scanError) saveScanCache(localStorage, state.scan, state.creds);
    const panel = $('stored-panel');
    panel.classList.toggle('hidden', false);
    const health = $('svc-health');
    const suffix = scannedSuffix(state.scan);
    if (state.scanError) health.textContent = `scan failed: ${state.scanError}${state.scan ? ' · showing last successful scan' : ''}${suffix}`;
    else if (state.scan && state.scan.summary) {
      const sum = state.scan.summary;
      const apps = sum.apps || 0;
      const appsTxt = `${apps} app${apps === 1 ? '' : 's'} scanned`;
      const issues = (sum.raw || 0) + (sum.stale || 0) + (sum.mismatch || 0);
      health.textContent = issues > 0
        ? `${issues} key issue${issues === 1 ? '' : 's'} in app configs · ${appsTxt}${suffix}`
        : `No key issues found · ${appsTxt}${suffix}`;
    } else {
      health.textContent = `vault state unknown${suffix}`;
    }
    const changed = !sameScanContent(previousScan, state.scan) || previousError !== state.scanError
      || previousCreds !== JSON.stringify(state.creds);
    if (changed) markScanViewsDirty();
    else updateActionButtons();
  }

  // Both manual buttons share the forced scan. Background requests stay throttled.
  async function rescanAll() {
    const scan = $('btn-scan-apps');
    const vault = $('btn-refresh-stored');
    if (scan.disabled) return;
    scan.disabled = vault.disabled = true;
    scan.textContent = 'Scanning…';
    try {
      await scanReload.requestNow();
      if (state.scanError || !state.scan) {
        toast('Scan failed. Check the service and try again.', 'err');
        return;
      }
      const apps = state.scan.summary?.apps || 0;
      toast(['Rescanned — ', apps, ` app${apps === 1 ? '' : 's'}`], 'ok');
    } finally {
      scan.disabled = vault.disabled = false;
      scan.textContent = 'Scan apps';
    }
  }
  $('btn-refresh-stored').addEventListener('click', () => void rescanAll());
  $('btn-scan-apps').addEventListener('click', () => void rescanAll());

  return { loadCreds, loadMatrix, scanReload, markScanViewsDirty, flushScanViews };
};

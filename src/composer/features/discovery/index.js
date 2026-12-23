'use strict';

const createComposerDiscovery = ({
  $, state, authHeaders, api, mkBtn, acRememberDeepScanJob, acDeepScanUi, acDeepScanDetails,
  acOpenAddPopup, updateDiscoveryBadge, askConfirm, toast, openHistoryReceipt,
}) => {
  function trackDeepScan(job) {
    const jobs = state.acDeepJobs;
    const previous = jobs.get(job?.appId);
    if (!acRememberDeepScanJob(jobs, job)) return false;
    const tracked = previous?.operationId === job.operationId
      ? previous?.status === 'running'
      : state.acDeepRequests.has(job.appId);
    if (tracked && job.status !== 'running') {
      const app = state.scan?.apps?.find(a => a.id === job.appId);
      const level = job.status === 'failed' ? 'err' : job.skippedFiles || job.status === 'cancelled' ? 'warn' : 'ok';
      toast((app?.name || job.appId) + ' · ' + acDeepScanUi(job).text, level, job.historyEventId
        ? { actionLabel: 'History → details', actionFn: () => void openHistoryReceipt(job.historyEventId) } : undefined);
    }
    return true;
  }

  async function acLoadDeepJobs() {
    if (!state.apiToken) return;
    const jobs = state.acDeepJobs;
    try {
      const res = await api('/admin/apps/deep-scan', { headers: authHeaders() });
      if (!res.ok || !Array.isArray(res.body?.jobs) || jobs !== state.acDeepJobs) return;
      for (const job of res.body.jobs) trackDeepScan(job);
      for (const id of jobs.keys()) refreshDeepScan(id);
    } catch { /* the next scan event can still supply job state */ }
  }

  async function acToggleDeepScan(appId, cancel) {
    if (state.acDeepRequests.has(appId)) return;
    const approveService = !cancel && state.scan?.apps?.find(app => app.id === appId)?.serviceDiscovery;
    if (approveService && !await new Promise(resolve => askConfirm(
      'Read credentials locally and remember this app for future scans? Its service returns all credentials, including secrets. Cloak stores an encrypted list of active providers for this profile. Offline, only selected provider IDs are read. No app settings will change.',
      () => resolve(true), () => resolve(false)))) return;
    state.acDeepRequests.add(appId);
    state.acDiscoveryErrors.delete(appId);
    const jobs = state.acDeepJobs;
    refreshDeepScan(appId);
    const fallback = cancel ? 'Could not cancel Deep Scan.' : 'Could not start Deep Scan.';
    try {
      const res = await api('/admin/apps/deep-scan', {
        method: cancel ? 'DELETE' : 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ appId, approveService, approveSaved: approveService, rememberService: approveService }),
      });
      if (!res.ok || !res.body?.job) state.acDiscoveryErrors.set(appId,
        res.body?.error === 'service-approval-required' ? 'Select a single running service before scanning.' : fallback);
      else if (jobs === state.acDeepJobs) trackDeepScan(res.body.job);
    } catch {
      state.acDiscoveryErrors.set(appId, fallback + ' Run diagnostics to check the Cloak service.');
    } finally {
      if (state.acDiscoveryErrors.has(appId)) toast(state.acDiscoveryErrors.get(appId), 'err');
      state.acDeepRequests.delete(appId);
      refreshDeepScan(appId);
    }
  }

  // Update scan progress without rebuilding the grid or closing details.
  function discoveryDetails(app) {
    const details = acDeepScanDetails(state.acDeepJobs.get(app.id));
    const issues = (app.serviceKeys || []).filter(k => k.managementReason)
      .map(k => k.providerName + ' · ' + k.managementReason);
    return [details, ...issues].filter(Boolean).join('\n');
  }

  function refreshDeepScan(id) {
    const app = state.scan?.apps?.find(a => a.id === id);
    if (!app) return;
    const badge = document.querySelector('.keycap-pick[data-app="' + CSS.escape(id) + '"] .ac-tally b');
    if (badge) updateDiscoveryBadge(app, badge);
    if (state.acOpenApp !== id) return;
    const scan = $('ac-deep-scan');
    const status = $('ac-deep-status');
    if (!scan || !status) return;
    const actions = acDiscoveryActions(app);
    if (!actions) return;
    const next = actions.querySelector('#ac-deep-scan');
    if (scan.textContent !== next.textContent) {
      const focused = scan === document.activeElement;
      scan.replaceWith(next);
      if (focused && !next.disabled) next.focus({ preventScroll: true });
    } else scan.disabled = next.disabled;
    status.textContent = actions.querySelector('#ac-deep-status').textContent;
    const providerDetails = $('ac-deep-provider-details');
    if (providerDetails) {
      providerDetails.textContent = discoveryDetails(app);
      providerDetails.hidden = !providerDetails.textContent;
      const summary = $('ac-technical-summary');
      if (summary) summary.textContent = 'Detail';
    }
  }

  function acDiscoveryActions(app) {
    if (!app || app.missing) return null;
    const job = state.acDeepJobs.get(app.id);
    const error = state.acDiscoveryErrors.get(app.id);
    const ui = acDeepScanUi(job);
    const locate = !app.accountOnly && (app.state === 'detected' || app.tier === 'uncloak');
    const actions = document.createElement('div');
    actions.className = 'deck-discovery-actions';
    const unavailable = !ui.running && !app.deepScanAvailable;
    const scan = mkBtn(ui.running ? 'Cancel' : 'Deep Scan', 'btn-oled', () => void acToggleDeepScan(app.id, ui.running),
      (ui.running ? 'Cancel Deep Scan for ' : 'Deep Scan ') + app.name);
    scan.id = 'ac-deep-scan';
    scan.disabled = unavailable || state.acDeepRequests.has(app.id);
    actions.append(scan);
    if (locate) {
      if (app.needsApproval) {
        actions.append(mkBtn('Review folder', 'btn-oled', () => acOpenAddPopup(null, app.setupDir)));
      }
      const choose = mkBtn('Locate config', 'btn-oled', () => acOpenAddPopup(app));
      choose.id = 'ac-locate-config';
      actions.append(choose);
    }
    let hint = '';
    if (unavailable) {
      if (app.accountOnly) hint = 'This app uses account sign-in only.';
      else if (app.needsApproval) hint = 'Review the config folder before scanning.';
      else if (locate && !app.configs?.length) hint = 'Locate a configuration file to continue.';
      else if (app.cloakEligibility?.total === 0) hint = 'Save a provider key in the app, then scan again.';
      else hint = 'No additional files to scan in approved locations.';
    }
    const status = document.createElement('span');
    status.id = 'ac-deep-status';
    status.setAttribute('role', 'status');
    status.textContent = [error || ui.text, hint].filter(Boolean).join(' ') || (app.serviceDiscovery ? 'Check the running local service. Read only.' : 'Check larger config files for this app.');
    scan.setAttribute('aria-label', scan.title);
    scan.setAttribute('aria-describedby', status.id);
    actions.append(status);
    return actions;
  }

  return { trackDeepScan, acLoadDeepJobs, discoveryDetails, refreshDeepScan, acDiscoveryActions };
};

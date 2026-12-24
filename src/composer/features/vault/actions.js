'use strict';

const createComposerVaultActions = ({
  $, state, api, authHeaders, fixUnavailableReason, currentAppScan,
  loadMatrix, loadCreds, markScanViewsDirty, acFacts, renderMatrix, renderAppConnect, askConfirm,
  beginActionEditor, submitActionEditor, extraRow, clearInlineReveal, closeActionPanel, actionTargets, cloakableCount,
  updateActionButtons, updateWarnStrip, msFromSteps, renderConn, toast, showNeedsAdminHint, toastHistoryAction,
}) => {
  // ---- cloak-all / one-click repair ------------------------------------------------------

  // Single and bulk actions use the same consumer-scoped targets.
  // Results surface ONLY as a toast (owner spec 2026-11-07: the persistent status line died);
  // full per-key detail stays on the History tab via the server's cloak-run event.
  async function runCloakAll(keyIds) {
    try {
      const targets = keyIds || actionTargets('cloak');
      if (keyIds?.length === 1 && (state.scan?.apps || []).some(app => acFacts(app).keys.some(k =>
        k.targetId === keyIds[0] && k.status === 'raw copy' && k.credentialId))) {
        await runCloakAllRequest(targets);
        return;
      }
      const names = (state.scan?.apps || []).filter(app => acFacts(app).keys.some(k => targets.includes(k.targetId))).map(app => app.name);
      const accepted = await new Promise(resolve => askConfirm([
        'Cloak ' + targets.length + (targets.length === 1 ? ' key in ' : ' keys in ') + names.join(', ') + '?',
        'Keys → Vault references', 'Endpoints → Cloak proxy',
        'Undo supported file changes in Settings within 10 minutes in this tab.',
      ].join('\n'), () => resolve(true), () => resolve(false)));
      if (accepted) await runCloakAllRequest(targets);
    } catch {
      toast('Connection lost. Rescan to check which keys were protected.', 'err');
    }
  }

  async function refreshVaultActionScan(scan) {
    if (!scan) {
      await loadMatrix();
      return;
    }
    state.scan = currentAppScan(scan);
    await loadCreds();
    markScanViewsDirty();
  }

  async function runCloakAllRequest(keyIds) {
    const res = await api('/admin/apps/cloak-all', {
      method: 'POST',
      headers: authHeaders({ 'content-type': 'application/json' }),
      body: JSON.stringify({ targets: keyIds || actionTargets('cloak') }),
    });
    if (res.status === 403) {
      showNeedsAdminHint('cloak all keys', 'err');
      return;
    }
    if (res.status === 429) {
      toast('A cloak or repair run is already in progress — try again in a moment.', 'warn');
      return;
    }
    if (res.status !== 200 || !res.body || !res.body.scan) {
      toast(`Cloak failed (${res.body?.error || res.status}). Rescan to check the current configuration.`, 'err');
      return;
    }
    const results = res.body.results || [];
    const failed = results.filter(r => r.status === 'failed');
    const skipped = results.filter(r => r.status === 'skipped');
    const ok = results.filter(r => r.status === 'cloaked').length;
    state.lastRun = skipped.length
      ? { skipped: skipped.length, reasons: [...new Set(skipped.map(s => s.error || 'not routable'))],
        historyEventId: res.body.historyEventId }
      : null;
    updateWarnStrip();
    if (!results.length) {
      toast('No new keys are ready to cloak. Review keys in Vault.', 'ok');
      await refreshVaultActionScan(res.body.scan);
      return;
    }
    const parts = [];
    if (ok > 0) {
      parts.push(ok, ` key${ok === 1 ? '' : 's'} cloaked → replaced with safe references. Apps keep working via the proxy.`);
    }
    if (failed.length) {
      parts.push(` ${failed.length} failed: `, failed.map(f => f.mask).join(', '), '.');
    }
    if (skipped.length) {
      const reasons = [...new Set(skipped.map(s => s.error || 'not routable'))].join(', ');
      parts.push(` ${skipped.length} skipped (${reasons}) - the plain-text keys were kept in place.`);
    }
    toast(parts, failed.length ? 'err' : (skipped.length ? 'warn' : 'ok'), toastHistoryAction(res.body?.historyEventId));
    await refreshVaultActionScan(res.body.scan);
  }

  // Global head button: cloak every actionable key when unvaulted raw keys exist, otherwise rescan.
  // Single count source (owner spec 2026-11-08 + crash review 2026-11-09): the click gates on
  // the same count the label shows, countByGroup's 'raw' bucket (raw + raw copy) is NOT the
  // cloak-all job, and letting the two disagree meant "Cloak all N" could act as a rescan.
  $('btn-cloak-all').addEventListener('click', () => {
    const raw = cloakableCount();
    if (raw > 0) void runCloakAll();
    else void loadMatrix();
  });

  // ---- per-key FIX ("make this key cloaked, or explain honestly why not") ---------------

  function fixClick(k, row, connSlot) {
    if (k.action === 'manual') {
      const app = state.scan.apps.find(a => a.id === row.dataset.app);
      const why = k.status === 'stale ref'
        ? 'The reference has no key in Vault. Enter the original key again in ' + app.name + ', then rescan and choose Cloak key.'
        : k.kind === 'ref' && !k.baseUrl && k.refUrl
          ? 'Set the endpoint in ' + app.name + ' to ' + k.refUrl + ', then rescan.'
          : (fixUnavailableReason(k) || 'Cloak could not verify a unique key and endpoint.') +
          ' Check the provider settings in ' + app.name + (app.deepScanAvailable ? ' and run Deep Scan.' : ' and rescan.');
      askConfirm(why + ' No settings changed.', () => {});
      $('btn-ac-confirm').textContent = 'Got it';
      return;
    }
    return askConfirm('Repair ' + (k.providerName || k.provider || 'this provider') +
      ' in ' + (row.dataset.app || 'this app') + '? Cloak will restore the saved Vault endpoint and reference in this configuration.',
      () => void runFix(k, row, connSlot, null));
  }

  function startFixEditor(k, row, connSlot) {
    clearInlineReveal({ id: k.credentialId }, row); // the Fix panel switches from an active reveal like every other panel
    const td = extraRow(row, 0, true); // span derived from the table (the Vault table has 6 columns)
    if (!td) return;
    const editor = beginActionEditor(row, td, 'fix');
    if (!editor) return;
    td.textContent = '';
    const wrap = document.createElement('div');
    wrap.className = 'refresh-box fix-box';
    const note = document.createElement('p');
    note.textContent = 'Enter the API base URL for this key. Cloak checks the destination before saving. A successful model call confirms the connection.';
    const input = document.createElement('input');
    input.type = 'url';
    input.placeholder = 'https://api.vendor.io';
    if (k.baseUrl && k.status !== 'mismatch-raw-proxy') input.value = k.baseUrl;
    const ok = document.createElement('button');
    ok.className = 'primary small';
    ok.textContent = 'Save and cloak';
    const cancel = document.createElement('button');
    cancel.className = 'secondary small';
    cancel.textContent = 'Cancel';
    cancel.addEventListener('click', () => closeActionPanel(row, td));
    ok.addEventListener('click', async () => {
      const url = input.value.trim();
      if (!url) { toast('Paste the vendor base URL first.', 'warn'); return; }
      if (!submitActionEditor(editor)) return;
      ok.disabled = input.disabled = true;
      if (await runFix(k, row, connSlot, url)) closeActionPanel(row, td);
      else if (editor.phase !== 'closed') {
        editor.phase = 'editing';
        ok.disabled = input.disabled = false;
      }
    });
    const fieldRow = document.createElement('div');
    fieldRow.className = 'refresh-field-row';
    fieldRow.appendChild(input);
    const actions = document.createElement('div');
    actions.className = 'refresh-actions';
    actions.append(ok, cancel);
    fieldRow.appendChild(actions);
    wrap.append(note, fieldRow);
    td.appendChild(wrap);
    input.focus();
  }

  async function runFix(k, row, connSlot, baseUrl) {
    let chip = null;
    if (connSlot) {
      connSlot.textContent = '';
      chip = document.createElement('span');
      chip.className = 'conn';
      chip.textContent = 'Repairing…';
      connSlot.appendChild(chip);
    }
    const payload = { app: row.dataset.app, file: k.file, context: k.context, keyId: k.keyId, targetId: k.targetId };
    if (baseUrl) payload.baseUrl = baseUrl;
    try {
      const res = await api('/admin/apps/fix', {
        method: 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify(payload),
      });
      if (res.status === 429) { toast('A cloak or repair run is already in progress — try again in a moment.', 'warn'); return; }
      if (res.status === 403) { showNeedsAdminHint('repair this key', 'err'); return; }
      if (res.status !== 200 || !res.body) {
        toast(`Repair (${k.mask}) failed (${res.body?.error || res.status}). ${res.body?.detail || ''}`.trim(), 'err');
        return;
      }
      const b = res.body;
      if (!baseUrl && k.status === 'mismatch-raw-proxy' && b.reason?.startsWith('no-vendor-destination-known')) {
        startFixEditor(k, row, connSlot);
        return;
      }
      if (b.status === 'already-cloaked') {
        toast(`Repair (${k.mask}): already cloaked — nothing to repair.`, 'ok');
        return true;
      }
      if (b.test && b.credentialId) state.conn.set(k.targetId, { verdict: b.test.verdict, ms: msFromSteps(b.steps) });
      const line = `${b.status}${b.reason ? `: ${b.reason}` : ''}${b.test ? ` · connection test: ${b.test.verdict}` : ''}${b.fixHint ? ` — ${b.fixHint}` : ''}`;
      state.fixMsg.set(k.targetId, line);
      // The result is a toast (owner spec 2026-11-07): transient, colored by outcome, never a
      // persistent line under the composer. Full detail stays on the History tab.
      if (b.status === 'cloaked') {
        const okTest = !b.test || b.test.verdict === 'working' || b.test.verdict === 'reachable';
        const reloadHint = payload.app === 'hermes' ? ' Restart Hermes and start a new chat to use the saved endpoint.' : '';
        toast(`Repair (${k.mask}): configuration saved.` + reloadHint +
          (b.fixHint ? ' ' + b.fixHint : b.test ? ` Cloak probe: ${b.test.verdict}.` : ''), okTest && !b.fixHint ? 'ok' : 'warn', toastHistoryAction(res.body?.historyEventId));
      } else if (b.status === 'failed') {
        toast(`Repair (${k.mask}) failed: ${b.reason || 'unknown reason'}. Check History before retrying.` +
          (b.fixHint ? ` ${b.fixHint}` : ''), 'err', toastHistoryAction(res.body?.historyEventId));
      } else {
        toast(`Repair (${k.mask}) skipped — ${b.reason || 'not routable'}. Check the key settings in Vault.` +
          (b.fixHint ? ` — ${b.fixHint}` : ''), 'warn', toastHistoryAction(res.body?.historyEventId));
      }
      await refreshVaultActionScan(b.scan);
      return b.status === 'cloaked';
    } catch {
      toast(`Repair (${k.mask}) failed — the Cloak service is unreachable. Rescan to check the key.`, 'err');
    } finally {
      // Every exit path (429/403/non-200/throw) must kill the chip; success re-renders the
      // matrix, which detaches it, so a still-attached chip means an early return happened.
      if (chip && chip.isConnected) {
        connSlot.textContent = '';
        renderConn(connSlot, k);
      }
    }
  }

  // Global REPAIR (owner-ratified, 2026-11-07 naming 2026-11-09): one click runs the shared
  // per-key repair pipeline over EVERY broken cloak (raw copy values + the 401
  // mismatch-ref-url class, the URL re-point never vaults anything new). Results surface
  // as a toast; full detail lands on the History tab.
  async function runFixAll() {
    const btns = [$('btn-fix-all'), $('btn-fix-all-vault')].filter(Boolean);
    for (const btn of btns) { btn.dataset.busy = '1'; btn.disabled = true; btn.textContent = 'Repairing…'; }
    try {
      const res = await api('/admin/apps/fix-all', {
        method: 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ targets: actionTargets('repair') }),
      });
      if (res.status === 401) {
        toast('Repair was refused — reload the composer page and try again.', 'err');
        return;
      }
      if (res.status === 403) {
        showNeedsAdminHint('repair broken cloaks', 'err');
        return;
      }
      if (res.status === 429) {
        toast('A cloak or repair run is already in progress — try again in a moment.', 'warn');
        return;
      }
      if (res.status !== 200 || !res.body || !res.body.results) {
        toast(`Repair failed (${res.body?.error || res.status}). Rescan to check the current configuration.`, 'err');
        return;
      }
      if (res.body.scan) {
        state.scan = currentAppScan(res.body.scan);
        await loadCreds();
        renderMatrix();
        renderAppConnect();
      }
      const s = res.body.summary || { success: 0, failed: 0, skipped: 0, needsUrl: 0 };
      state.lastRun = (s.skipped || 0) > 0
        ? { skipped: s.skipped, reasons: s.needsUrl ? ['needs URL'] : ['not routable'],
          historyEventId: res.body.historyEventId }
        : null;
      updateWarnStrip();
      const bits = [`${s.success || 0} cloaked`];
      if (s.failed) bits.push(`${s.failed} refused`);
      if (s.needsUrl) bits.push(`${s.needsUrl} needs URL`);
      const otherSkips = (s.skipped || 0) - (s.needsUrl || 0);
      if (otherSkips > 0) bits.push(`${otherSkips} skipped`);
      toast(`Repair: ` + bits.join(' · '), s.failed ? 'err' : (s.success ? 'ok' : 'warn'), toastHistoryAction(res.body?.historyEventId));
    } catch {
      toast('Repair failed — the Cloak service is unreachable.', 'err');
    } finally {
      for (const btn of btns) { delete btn.dataset.busy; btn.disabled = false; }
      updateActionButtons();
    }
  }
  function bindRepairAll() {
    $('btn-fix-all').addEventListener('click', () => void runFixAll());
    $('btn-fix-all-vault').addEventListener('click', () => void runFixAll());
  }

  return { runCloakAll, fixClick, startFixEditor, bindRepairAll };
};

'use strict';

const createComposerVaultCredentials = ({
  state, authHeaders, api, keysOf, mkBtn, discoveryUi, invalidateDiscoveryMetadata, offerRollback,
  beginActionEditor, submitActionEditor, extraRow, closeActionPanel, clearInlineReveal,
  loadCreds, loadMatrix, toast, showNeedsAdminHint, openHistoryReceipt,
}) => {
  const VERDICT_LABEL = {
    'working': 'working',
    'auth-rejected': 'auth rejected',
    'not-routable': 'no destination',
    'reachable': 'reachable, auth unverified',
    'vendor-error': 'vendor error',
    'unreachable': 'unreachable',
  };

  // Connection state is OUR map, keyed by credentialId, the matrix renders from it after
  // Owner spec 2026-11-09: the status column says "not tested" or "tested", plain words,
  // latency kept as the suffix, never obscure verdict jargon. Default for vaulted keys:
  // "not tested". Raw keys: no lane at all.
  function msFromSteps(steps) {
    const vendor = (steps || []).find(s => s.step === 'vendor');
    const m = vendor && /(\d+)\s*ms/.exec(String(vendor.detail || ''));
    return m ? Number(m[1]) : null;
  }

  function connectionHealth(key, inVault, probe, connected) {
    const ready = inVault && key.status === 'cloaked' && !key.disconnected;
    const at = ready && connected?.[key.bindingId];
    return [
      'Configuration detected',
      inVault ? 'Key in Vault' : 'Key unavailable in Vault',
      ready ? 'Proxy configured' : key.disconnected ? 'Disconnected' : 'Configuration: ' + key.status,
      probe?.verdict === 'working' ? 'Probe passed · upstream reachable' :
        probe ? 'Key probe: ' + (probe.error || probe.verdict) : 'Key probe not run',
      at ? 'Last successful model call · ' + new Date(at).toLocaleString() : 'Awaiting a confirmed model call',
    ];
  }

  function showModelCall(label, at) {
    if (!label) return;
    label.className = at ? 'conn working' : 'conn';
    label.textContent = at ? 'Connected · ' + new Date(at).toLocaleTimeString() : 'Awaiting connection';
    label.title = 'Last successful model call through this connection during this service session.';
  }

  function renderConn(slot, k) {
    if (!k.credentialId) return; // raw / stale: nothing to test, lane stays empty
    const id = slot.dataset?.targetId || String(k.credentialId);
    if (k.bindingId) slot.dataset.bindingId = k.bindingId;
    if (slot.dataset?.bindingId) {
      const at = state.scan?.connectedBindings?.[slot.dataset.bindingId];
      const label = document.createElement('span');
      showModelCall(label, at);
      slot.appendChild(label);
      if (!state.conn.has(id) && !state.connTesting.has(id)) return;
      const details = document.createElement('details');
      const summary = document.createElement('summary');
      summary.textContent = 'Key probe';
      details.open = state.connTesting.has(id) || !!state.conn.get(id)?.error;
      details.appendChild(summary);
      slot.appendChild(details);
      slot = details;
    }
    const entry = state.conn.get(id);
    const span = document.createElement('span');
    if (state.connTesting.has(id)) {
      span.className = 'conn';
      span.textContent = 'testing…';
      slot.appendChild(span);
      return;
    }
    if (entry?.error) {
      span.className = 'test-hint fail';
      span.textContent = entry.error;
      slot.appendChild(span);
      return;
    }
    if (!entry) {
      span.className = 'conn';
      span.textContent = 'not tested';
    } else if (entry.verdict === 'working') {
      span.className = 'conn working';
      span.textContent = entry.ms ? `tested · ${entry.ms}ms` : 'tested';
      span.title = 'Cloak probe passed. This does not verify a request sent by the app.';
    } else if (entry.verdict === 'auth-rejected') {
      span.className = 'conn rejected';
      span.textContent = 'tested — auth rejected';
    } else {
      span.className = 'conn';
      span.textContent = VERDICT_LABEL[entry.verdict] || entry.verdict;
    }
    slot.appendChild(span);
    if (Array.isArray(entry?.steps) && entry.steps.length) {
      const chips = document.createElement('div');
      chips.className = 'test-steps';
      for (const step of entry.steps) {
        const chip = document.createElement('span');
        chip.className = `step-chip ${step.ok ? 'ok' : 'fail'}`;
        chip.textContent = `${step.ok ? '✓' : '✕'} ${step.step}: ${step.detail}`;
        chips.appendChild(chip);
      }
      slot.appendChild(chips);
      const hint = document.createElement('div');
      hint.className = `test-hint ${entry.verdict === 'working' ? 'ok' : 'fail'}`;
      hint.textContent = entry.hint || '';
      slot.appendChild(hint);
    }
  }

  function refreshConnectionSlots(credentialId, preferred) {
    const id = String(credentialId);
    const slots = new Set(preferred ? [preferred] : []);
    for (const slot of document.querySelectorAll('.conn-slot[data-credential-id]')) {
      if (slot.dataset.credentialId === id) slots.add(slot);
    }
    for (const slot of slots) {
      slot.textContent = '';
      renderConn(slot, { credentialId: id });
    }
    return Array.from(slots);
  }

  async function runConnectionTest(cred, connSlot) {
    if (!connSlot) return;
    if (!cred || !cred.id) { toast('This key is not in the vault yet — cloak it first to test it.', 'warn'); return; }
    const id = connSlot.dataset.targetId || String(cred.id);
    if (state.connTesting.has(id)) return;
    state.connTesting.add(id);
    state.conn.delete(id);
    connSlot.dataset.credentialId = id;
    refreshConnectionSlots(id, connSlot);
    toast('Testing the connection (this reaches the vendor through the proxy)…', 'warn');
    try {
      const { status, body } = await api(`/admin/credentials/${cred.id}/test`, { method: 'POST', headers: authHeaders() });
      if (status === 403) {
        state.conn.set(id, { error: showNeedsAdminHint('test this key', 'err') });
        return;
      }
      if (status !== 200 || !body.steps) {
        const message = body?.error === 'test_too_frequent' ? 'Tested too recently — wait a moment.' : `Test failed (${body?.error || status}).`;
        state.conn.set(id, { error: message });
        toast('Connection test could not run.', 'err');
        return;
      }
      const result = { verdict: body.verdict, ms: msFromSteps(body.steps), steps: body.steps, hint: body.hint || '' };
      state.conn.set(id, result);
      // F03-4: the destination answered, so the row's `unverified` chip is spent. Clear it in
      // place (the server cleared the flag on the same three verdicts) rather than re-rendering
      // the table mid-test.
      if (cred.upstreamVerified === false && body.verdict && body.verdict !== 'not-routable' && body.verdict !== 'unreachable') {
        cred.upstreamVerified = true;
        const stale = connSlot.parentElement && connSlot.closest('.dash-row');
        const chip = stale && stale.querySelector('.uchip');
        if (chip) chip.remove();
      }
      toast(body.verdict === 'working' ? 'This key works end to end.' : (body.hint || `Diagnosis: ${body.verdict}.`), body.verdict === 'working' ? 'ok' : 'warn', body.historyEventId ? { actionLabel: 'History → details', actionFn: () => void openHistoryReceipt(body.historyEventId) } : undefined);
    } catch {
      state.conn.set(id, { error: 'Connection test failed — the Cloak service is unreachable.' });
      toast('Connection test could not run.', 'err');
    } finally {
      state.connTesting.delete(id);
      refreshConnectionSlots(id, connSlot);
    }
  }

  // Inline panel error (audit: Rotate/Pair results went to #status, which lives only on
  // the Home tab, on Vault/Unassigned both success AND failure were invisible, and the
  // panel closed itself before the status check). Renders where the action happened.
  function panelError(wrap, msg, notice = msg) {
    if (notice) toast(notice, 'err');
    let el = wrap.querySelector('.panel-error');
    if (!el) {
      el = document.createElement('p');
      el.className = 'panel-error';
      wrap.appendChild(el);
    }
    el.textContent = msg;
  }

  function startRefresh(cred, row) {
    clearInlineReveal(cred, row);
    const td = extraRow(row, 0, true);
    if (!td) return;
    const editor = beginActionEditor(row, td, 'rotate');
    if (!editor) return;
    td.textContent = '';
    const wrap = document.createElement('div');
    wrap.className = 'refresh-box';
    const note = document.createElement('p');
    const app = state.scan?.apps?.find(item => item.id === row.dataset.app);
    const peers = (state.scan?.apps || []).flatMap(a => keysOf(a)
      .filter(k => k.credentialId === cred.id && k.canRotateBinding)
      .map(k => ({ id: k.targetId, name: a.name })));
    const group = document.createElement('input');
    group.type = 'checkbox';
    const scope = document.createElement('label');
    scope.className = 'rotation-scope';
    scope.append(group, 'Rotate together · ' + peers.map(p => p.name).join(', '));
    scope.hidden = !row.providerSlot || peers.length < 2;
    const updateNote = () => {
      note.textContent = (group.checked ? 'All listed connections will change.' : row.providerSlot
        ? 'Only ' + (app?.name || 'this app') + ' will change.' : 'This changes the unassigned Vault key.') +
        ' Cloak tests the new key with the provider before saving. Roll back in Settings within 10 minutes in this tab.';
    };
    group.addEventListener('change', updateNote);
    updateNote();
    const input = document.createElement('input');
    input.type = 'password';
    input.placeholder = 'New key to test with provider';
    input.autocomplete = 'off';
    const ok = document.createElement('button');
    ok.className = 'primary small';
    ok.textContent = 'Test and rotate';
    const cancel = document.createElement('button');
    cancel.className = 'secondary small';
    cancel.textContent = 'Cancel';
    cancel.addEventListener('click', () => closeActionPanel(row, td));
    ok.addEventListener('click', async () => {
      const value = input.value;
      if (!value) { panelError(wrap, 'Paste the new key first.'); return; }
      if (!submitActionEditor(editor)) return;
      ok.disabled = true;
      try {
        const together = group.checked;
        group.disabled = true;
        const { status, body } = await api(`/admin/credentials/${cred.id}/refresh`, {
          method: 'POST',
          headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify({ value, verify: true, targetId: row.providerSlot?.targetId, targets: together ? peers.map(p => p.id) : undefined }),
        });
        if (status === 200) {
          if (body.rollback) offerRollback(body.credentialId || cred.id, body.rollback,
            together ? peers.map(p => p.name).join(', ') : app?.name || cred.label || 'Vault');
          if (together) for (const peer of peers) state.conn.delete(peer.id);
          closeActionPanel(row, td); // close only this request's panel; it may already be filtered or replaced
          void loadMatrix(); // the row must show the NEW key's mask/usage, not the old one
          state.conn.delete(row.providerSlot?.targetId || String(cred.id));
          toast(body.note || 'Key saved. Test the connection before revoking an old key.', 'ok', body.historyEventId ? { actionLabel: 'History → details', actionFn: () => void openHistoryReceipt(body.historyEventId) } : undefined);
          return;
        }
        if (status === 403) { panelError(wrap, showNeedsAdminHint('rotate the key'), null); return; }
        const reason = body?.error === 'key-already-in-vault' ? 'This key is already in Vault.' : body?.detail || body?.error || status;
        panelError(wrap, `Rotate failed. ${reason}`, 'Rotate failed. The old key is still in place.');
      } catch {
        panelError(wrap, 'Cloak could not confirm the result. Rescan to check the current key.');
      } finally {
        group.disabled = false;
        if (editor.phase !== 'closed') { editor.phase = 'editing'; ok.disabled = false; }
      }
    });
    const fieldRow = document.createElement('div');
    fieldRow.className = 'refresh-field-row';
    fieldRow.appendChild(input);
    const actions = document.createElement('div');
    actions.className = 'refresh-actions';
    actions.append(ok, cancel);
    fieldRow.appendChild(actions);
    wrap.append(note, scope, fieldRow);
    td.appendChild(wrap);
    input.focus();
  }

  const deleteArmed = new Map();

  async function deleteCredential(id, row) {
    const btn = row && row.querySelector('button.delete');
    if (btn && !deleteArmed.has(id)) {
      deleteArmed.set(id, setTimeout(() => { btn.textContent = 'Delete'; deleteArmed.delete(id); }, 3000));
      btn.textContent = 'Confirm?';
      toast('Click Confirm to delete. Every app using this reference will stop working.', 'warn');
      return;
    }
    if (btn) { clearTimeout(deleteArmed.get(id)); deleteArmed.delete(id); }
    let res;
    try {
      res = await api(`/admin/credentials/${id}`, { method: 'DELETE', headers: authHeaders() });
    } catch {
      toast('Delete failed — the Cloak service is unreachable. The credential is untouched.', 'err');
      return;
    }
    if (res.ok) {
      // delete is confirm-click on this page, no admin hop.
      toast('Deleted locally. Revoke at the provider.', 'warn', res.body?.historyEventId ? { actionLabel: 'History → details', actionFn: () => void openHistoryReceipt(res.body.historyEventId) } : undefined);
    } else {
      toast(`Delete failed (${res.body?.error || res.status}).`, 'err');
      return;
    }
    state.storedSecrets = state.storedSecrets.filter(s => s.id !== id);
    state.conn.delete(id);
    loadMatrix();
  }

  function startPair(cred, row) {
    clearInlineReveal(cred, row);
    const td = extraRow(row, 0, true);
    if (!td) return;
    const editor = beginActionEditor(row, td, 'pair');
    if (!editor) return;
    td.textContent = '';
    const wrap = document.createElement('div');
    wrap.className = 'refresh-box';
    const note = document.createElement('p');
    note.textContent = 'Paste the vendor\'s API base URL (e.g. https://api.vendor.io — from their docs). It is validated and bound to this key; it cannot be changed afterwards through this page.';
    const input = document.createElement('input');
    input.type = 'url';
    input.placeholder = 'https://api.vendor.io';
    const ok = document.createElement('button');
    ok.className = 'primary small';
    ok.textContent = 'Pair this key';
    const cancel = document.createElement('button');
    cancel.className = 'secondary small';
    cancel.textContent = 'Cancel';
    cancel.addEventListener('click', () => closeActionPanel(row, td));
    ok.addEventListener('click', async () => {
      const url = input.value.trim();
      if (!url) { panelError(wrap, 'Paste the vendor base URL first.'); return; }
      if (!submitActionEditor(editor)) return;
      ok.disabled = true;
      try {
        const { status, body } = await api(`/admin/credentials/${cred.id}/bind`, {
          method: 'POST',
          headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify({ upstreamUrl: url, targetId: row.providerSlot?.targetId }),
        });
        if (status === 200 && body.upstreamHost) {
          closeActionPanel(row, td); // close only this request's panel; it may already be filtered or replaced
          void loadMatrix(); // the row's ⋯ menu carries the newly bound real base url
          toast(`Paired to ${body.upstreamHost}. Point the app at the proxy base URL with the reference as the key.`, 'ok', body.historyEventId ? { actionLabel: 'History → details', actionFn: () => void openHistoryReceipt(body.historyEventId) } : undefined);
          return;
        }
        if (status === 403) { panelError(wrap, showNeedsAdminHint('pair this key'), null); return; }
        panelError(wrap, `Pairing failed (${body?.error || status}). ${body?.hint || ''}`, 'Pairing failed. Check the vendor URL.');
      } catch {
        panelError(wrap, 'Pairing failed — the Cloak service is unreachable.');
      } finally {
        if (editor.phase !== 'closed') { editor.phase = 'editing'; ok.disabled = false; }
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

  // Model discovery panel (owner's 403 screenshots): per-credential switch that lets the
  // proxy answer the consumer app's discovery probes (/api/tags, /api/show, /api/v1/models,
  // /version) instead of refusing them with 403. The panel renders ONLY from the service's
  // own credentials metadata, the flip is sent, then confirmed by re-reading the metadata;
  // nothing is toggled optimistically.
  function startDiscovery(cred, row) {
    clearInlineReveal(cred, row);
    const td = extraRow(row, 0, true);
    if (!td) return;
    const editor = beginActionEditor(row, td, 'discovery');
    if (!editor) return;
    td.textContent = '';
    const wrap = document.createElement('div');
    wrap.className = 'refresh-box';
    const note = document.createElement('p');
    note.textContent = 'Model discovery paths (/api/tags, /api/show, /api/v1/models, /version) are refused for this key unless allowed here. The switch applies to THIS credential only.';
    const stateLine = document.createElement('div');
    stateLine.className = 'discovery-state';
    const errLine = document.createElement('p');
    errLine.className = 'panel-error hidden';
    const btn = document.createElement('button');
    btn.className = 'primary small';
    const cancel = mkBtn('Close', 'secondary small', () => closeActionPanel(row, td));
    const showError = (msg, notice = 'Could not update model discovery. Check the key settings.') => {
      errLine.textContent = msg;
      errLine.classList.remove('hidden');
      if (notice) toast(notice, 'err');
    };
    let readUnknown = false;
    let shown;
    const renderState = (clearError = true) => {
      if (editor.phase === 'closed' || editor.phase === 'submitting') return;
      const c = (state.creds || []).find(x => x.id === cred.id);
      const ui = discoveryUi(c && !readUnknown ? c.allowDiscovery : undefined);
      shown = ui;
      stateLine.textContent = ui.line;
      btn.textContent = ui.known ? ui.action : 'Reopen to read state';
      btn.disabled = !ui.known;
      if (clearError) {
        errLine.textContent = '';
        errLine.classList.add('hidden');
      }
    };
    editor.refreshMetadata = () => renderState(false);
    renderState();
    btn.addEventListener('click', async () => {
      const c = (state.creds || []).find(x => x.id === cred.id);
      const ui = discoveryUi(c && !readUnknown ? c.allowDiscovery : undefined);
      if (!ui.known || !shown?.known || ui.on !== shown.on) { renderState(); return; }
      if (!submitActionEditor(editor)) return;
      btn.disabled = true;
      try {
        const res = await api(`/admin/credentials/${cred.id}/discovery`, {
          method: 'POST',
          headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify({ enabled: !ui.on, targetId: row.providerSlot?.targetId }),
        });
        if (res.status === 403) {
          showError(showNeedsAdminHint('change model discovery', 'err'), null);
          return;
        }
        if (res.status !== 200) {
          showError(`Discovery update failed (${res.body?.error || res.status}).`);
          return;
        }
        const refreshed = await loadCreds();
        readUnknown = !refreshed;
        if (!refreshed) state.creds = invalidateDiscoveryMetadata(state.creds, cred.id);
        if (editor.phase !== 'closed') { editor.phase = 'editing'; renderState(); }
        toast(`Model discovery ${ui.on ? 'disabled' : 'enabled'} for this key.`, 'ok');
        if (!refreshed) showError('Changed on the service, but the state read back failed — reopen this panel to confirm.', 'Model discovery changed. Reopen the panel to confirm.');
      } catch {
        showError('Discovery update failed — the Cloak service is unreachable.');
      } finally {
        if (editor.phase !== 'closed') {
          editor.phase = 'editing';
          renderState(false);
        }
      }
    });
    const actions = document.createElement('div');
    actions.className = 'refresh-actions';
    actions.append(btn, cancel);
    wrap.append(note, stateLine, errLine, actions);
    td.appendChild(wrap);
  }

  function clearDeleteArming() {
    for (const [armedId, timer] of deleteArmed) {
      clearTimeout(timer);
      deleteArmed.delete(armedId);
    }
  }

  return {
    msFromSteps, showModelCall, connectionHealth, renderConn, runConnectionTest, startRefresh, deleteCredential,
    startPair, startDiscovery, clearDeleteArming,
  };
};

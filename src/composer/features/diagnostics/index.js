'use strict';

const bindComposerDiagnostics = ({
  $, document, api, authHeaders, mkBtn, toast, showNeedsAdminHint,
  setOverview, setService, setStatus, state, checkService, navbarCheck,
}) => {
  // ---------------------------------------------------------------- diagnostics + restart

  const SERVICE_ACTION_TIMEOUT_MS = 15000;

  async function serviceActionRequest(request, timeoutMs = SERVICE_ACTION_TIMEOUT_MS) {
    const controller = new AbortController();
    let timer;
    try {
      return await Promise.race([
        request(controller.signal),
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            controller.abort();
            reject(new Error('service-action-timeout'));
          }, timeoutMs);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }

  function diagnosticsPanel(card) {
    card.textContent = '';
    const head = document.createElement('div');
    head.className = 'diag-head';
    const title = document.createElement('span');
    title.textContent = 'Diagnostics';
    head.append(title, mkBtn('Close', 'secondary small', () => {
      setOverview('close');
      $('btn-diagnostics').focus({ preventScroll: true });
    }));
    card.appendChild(head);
    return card;
  }

  function plainDiagText(check) {
    const plain = {
      storage: check.status === 'ok'
        ? 'Vault storage: machine bound — the key is wrapped by Windows for this machine, so a copied vault folder does not open elsewhere.'
        : 'Vault storage: portable — the key is a plain file beside the encrypted data, so a copied vault folder decrypts on another machine.',
      vault: check.status === 'ok'
        ? 'Vault opens; every stored credential can be decrypted.'
        : 'Some stored credentials fail to decrypt or are missing — run "cloak doctor" for the full probe.',
    };
    const mapped = plain[check.id];
    if (mapped) return check.hint ? `${mapped} ${check.hint}` : mapped;
    return check.hint ? `${check.summary || check.id} — ${check.hint}` : (check.summary || check.id);
  }

  // A late report may update its content, never the user's panel choice.
  let diagnosticsPending = false;
  async function runDiagnostics() {
    setOverview('diagnostics');
    if (diagnosticsPending) return;
    diagnosticsPending = true;
    const card = $('diag-card');
    card.setAttribute('aria-busy', 'true');
    diagnosticsPanel(card);
    const loading = document.createElement('div');
    loading.className = 'diag-row';
    loading.textContent = 'Checking the Cloak service…';
    card.appendChild(loading);
    try {
      const { status, body } = await serviceActionRequest(signal => api('/admin/service/diagnostics', {
        method: 'POST',
        headers: authHeaders(),
        signal,
      }));
      if (status !== 200 || !body || !Array.isArray(body.checks) || !body.checks.length ||
          body.checks.some(check => !check || typeof check.id !== 'string' || !['ok', 'warn', 'fail'].includes(check.status))) {
        const err = document.createElement('div');
        err.className = 'diag-row';
        err.textContent = `Diagnostics failed (${body?.error || status}) — try again, or run cloak doctor in a terminal for the full probe.`;
        card.appendChild(err);
        const message = 'Diagnostics failed. Try again or run cloak doctor.';
        toast(message, 'err');
      } else {
        const issues = body.checks.filter(check => check.status !== 'ok');
        toast(issues.length ? 'Diagnostics found ' + issues.length + (issues.length === 1 ? ' issue.' : ' issues.') + ' Review the checks.'
          : 'Diagnostics complete. All checks passed.', issues.some(check => check.status === 'fail') ? 'err' : issues.length ? 'warn' : 'ok');
        for (const check of body.checks) {
          const row = document.createElement('div');
          row.className = 'diag-row';
          const dot = document.createElement('span');
          dot.className = `diag-dot diag-${check.status === 'ok' ? 'ok' : check.status === 'warn' ? 'warn' : 'fail'}`;
          const text = document.createElement('span');
          text.className = 'diag-text';
          text.textContent = plainDiagText(check);
          row.append(dot, text);
          card.appendChild(row);
        }
        if (body.note) {
          const note = document.createElement('div');
          note.className = 'diag-note';
          note.textContent = body.note;
          card.appendChild(note);
        }
      }
    } catch (error) {
      const err = document.createElement('div');
      err.className = 'diag-row';
      err.textContent = error.message === 'service-action-timeout'
        ? 'Diagnostics timed out. Try again, or run cloak doctor in a terminal.'
        : 'Diagnostics failed — the Cloak service is unreachable.';
      card.appendChild(err);
      toast(err.textContent, 'err');
    } finally {
      loading.remove();
      card.setAttribute('aria-busy', 'false');
      diagnosticsPending = false;
    }
  }
  const whyInfoBtn = $('overview-why-info');
  if (whyInfoBtn) whyInfoBtn.addEventListener('click', () => {
    const why = $('overview-why');
    const open = whyInfoBtn.getAttribute('aria-expanded') === 'true';
    whyInfoBtn.setAttribute('aria-expanded', String(!open));
    whyInfoBtn.setAttribute('aria-label', open ? 'Show the protection warning' : 'Hide the protection warning');
    if (why) why.classList.toggle('hidden', open);
  });
  $('btn-diagnostics').addEventListener('click', () => {
    if ($('tile-overview').dataset.open === 'diagnostics') setOverview('close');
    else void runDiagnostics();
  });

  // Reveal protection + decoy rotation moved BACK to the tray menu (
  // "bring it to the shield tray"). The tray click is the human act, so the service runs
  // these on the shield token directly. The dashboard keeps the READ side only (the mode
  // rides /admin/status and the tray-mode session banner).

  const RESTART_TIMEOUT_MS = 15000;

  function setServicePillRestarting() {
    setService('restarting', 'restarting the cloak service…');
  }

  async function restartReturn() {
    sessionStorage.removeItem('cloak-page-token');
    state.apiToken = null;
    await serviceActionRequest(() => checkService());
    return navbarCheck.dataset.state === 'ok';
  }

  async function doRestart() {
    const btn = $('btn-restart');
    if (btn.disabled) return;
    btn.disabled = true;
    btn.textContent = 'Restarting…';
    try {
      const res = await serviceActionRequest(signal => api('/admin/service/restart', { method: 'POST', headers: authHeaders(), signal }));
      if (res.status === 409) {
        toast('This service runs in inline mode — restart it from its own console window.', 'warn');
        return;
      }
      if (res.status === 403) {
        // M5 (audit 2026-11-12): restarting is admin-scoped now, say so in plain words
        // instead of "Restart failed (admin_only)".
        showNeedsAdminHint('restart the Cloak service');
        return;
      }
      if (res.status !== 202) {
        toast(`Restart failed (${res.body?.error || res.status}).`, 'err');
        return;
      }
      setServicePillRestarting();
      toast('Restarting the Cloak service — cloaked apps lose the proxy for a few seconds.', 'warn');
      const started = Date.now();
      let back = false;
      while (Date.now() - started < RESTART_TIMEOUT_MS) {
        await new Promise(resolve => setTimeout(resolve, Math.min(1000, RESTART_TIMEOUT_MS - (Date.now() - started))));
        const remaining = RESTART_TIMEOUT_MS - (Date.now() - started);
        if (remaining <= 0) break;
        try {
          const response = await serviceActionRequest(signal => fetch('/healthz', { signal, cache: 'no-store' }), remaining);
          if (response.ok) { back = true; break; }
        } catch { /* still down */ }
      }
      if (!back) {
        setService('error', 'cloak service unreachable');
        setStatus('error', 'The service did not come back within 15 s — it may still be starting. Use Retry restart.');
        toast('The service did not come back within 15 s. Check the service window; Retry restart is available.', 'err');
        btn.textContent = 'Retry restart'; // the one retry the contract promises
        return;
      }
      const secs = Math.max(1, Math.round((Date.now() - started) / 1000));
      btn.textContent = 'Restart service';
      if (!await restartReturn()) {
        toast('The service is responding, but dashboard reconnection failed. Reload the page to reconnect.', 'err');
        return;
      }
      toast(['Service back — reconnected in ', secs, 's'], 'ok');
    } catch (error) {
      toast(error.message === 'service-action-timeout'
        ? 'Restart timed out. The service may still be restarting; reload the page to reconnect.'
        : 'Restart failed — the Cloak service is unreachable.', 'err');
      btn.textContent = 'Restart service';
    } finally {
      btn.disabled = false;
      if (btn.textContent === 'Restarting…') btn.textContent = 'Restart service';
    }
  }

  const restartArmed = new Map();
  $('btn-restart').addEventListener('click', () => {
    const btn = $('btn-restart');
    if (btn.disabled) return;
    if (!restartArmed.has('restart')) {
      restartArmed.set('restart', setTimeout(() => {
        btn.textContent = 'Restart service';
        btn.title = 'Restart the Cloak service (asks to confirm)';
        restartArmed.delete('restart');
      }, 5000));
      btn.textContent = 'Restart service?';
      btn.title = 'All cloaked apps lose the proxy for a few seconds — click again to confirm';
      return;
    }
    clearTimeout(restartArmed.get('restart'));
    restartArmed.delete('restart');
    btn.title = 'Restart the Cloak service (asks to confirm)';
    void doRestart();
  });
};

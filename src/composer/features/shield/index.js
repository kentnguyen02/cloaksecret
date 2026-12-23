'use strict';

const createComposerShield = ({
  $, state, api, authHeaders, needsRehandshake, loadClientToken,
  receiveShieldCopy, noteDecoyHit, toast, showNeedsAdminHint,
}) => {
  let shieldRequest = 0;
  const nextShieldRequest = () => ++shieldRequest;

  // ---------------------------------------------------------------- shield master control

  // The switch is the MASTER control: ON starts the Shield
  // PROCESS in this user session (tray icon appears) and arms it; OFF disarms and stops
  // it (tray icon gone). Contract (Builder A):
  //   POST /admin/shield/toggle {on:true|false} → {status:'started'|'already-running'|
  //     'stopped'|'failed', hint?}
  //   /admin/status carries shieldConnected (LIVENESS heartbeat) + shieldArmed.
  // Display states (liveness always wins, never a lying ON): on / off / not-running
  // ("Shield OFF · not running") / starting… / stopping…. The arm/disarm green visuals
  // remain the state dressing, but only while the process is actually connected.

  function renderShield() {
    const btn = $('btn-shield');
    const on = state.shieldConnected === true && state.shieldArmed === true;
    let ds, label, title;
    if (state.shieldNeedsRetry || state.shieldBusy) {
      const retryWantedOn = state.shieldLastWant !== false;
      ds = state.shieldNeedsRetry ? 'retry' : (state.shieldBusy === 'starting' ? 'starting' : 'stopping');
      label = state.shieldNeedsRetry
        ? (retryWantedOn ? 'Needs attention — click to retry' : 'Stop uncertain — click to retry')
        : (state.shieldBusy === 'starting' ? 'Shield starting…' : 'Shield stopping…');
      title = state.shieldNeedsRetry
        ? (retryWantedOn
          ? 'The Shield did not report back in time — protection is uncertain. Click to run the Shield switch again, or open Run diagnostics first.'
          : 'The Shield stop did not settle — protection state is uncertain. Click to retry the stop, or open Run diagnostics first.')
        : (state.shieldBusy === 'starting'
          ? 'Starting the Shield process in this session — the tray icon appears when it is up.'
          : 'Stopping the Shield process — the tray icon disappears when it is down.');
    } else if (state.shieldConnected === false) {
      ds = 'not-running'; label = 'Shield OFF · not running';
      title = 'The Shield process is not running — click to start it in this session (tray icon appears).';
    } else if (state.shieldConnected === null || state.shieldConnected === undefined) {
      ds = 'unknown'; label = 'Shield state unknown';
      title = 'The Shield has not reported its state yet — click to check and start it if needed.';
    } else if (on) {
      ds = 'on';
      if (state.shieldPaused === true) {
        // Tray pause: the master is ON, the clipboard work is stopped. The
        // toggle stays ON because that is the truth about the master; the label carries the
        // pause so the switch never claims protection the Shield is not providing.
        label = 'Shield ON · paused';
        title = 'Clipboard cloak is PAUSED from the tray icon — copies are left untouched. Click to stop the Shield, or resume from the tray.';
      } else {
        label = 'Shield ON';
        title = 'Clipboard cloak is on — click to stop the Shield (tray icon disappears).';
      }
    } else {
      ds = 'off'; label = 'Shield OFF';
      title = 'Clipboard cloak is off (the Shield process keeps running) — click to turn clipboard cloak on, stop the Shield, or open the tray icon.';
    }
    btn.dataset.state = ds;
    if (ds === 'unknown') btn.removeAttribute('aria-pressed'); // never assert a state we do not know
    else btn.setAttribute('aria-pressed', String(on));
    btn.querySelector('.shield-label').textContent = label;
    btn.title = title;
    // Audit 2026-11-10 #2 ("offers Turn on"): the accessible name must say what clicking
    // does, not just the fact, in the unshielded states the name carries the action.
    const actionable = ds === 'off' || ds === 'not-running' || ds === 'unknown';
    btn.setAttribute('aria-label', actionable ? `${label} — click to turn the Shield on` : label);
  }

  async function refreshShieldState() {
    const request = nextShieldRequest();
    try {
      let { status, ok, body } = await api('/admin/status', { headers: authHeaders() });
      if (needsRehandshake(status, !!state.rehandshaking)) {
        state.rehandshaking = true;
        try {
          sessionStorage.removeItem('cloak-page-token');
          state.apiToken = null;
          await loadClientToken(true);
          if (state.apiToken) ({ status, ok, body } = await api('/admin/status', { headers: authHeaders() }));
        } finally {
          state.rehandshaking = false;
        }
      }
      if (ok && body) {
        receiveShieldCopy(body.shieldCapture, undefined, request);
        if (typeof body.shieldConnected === 'boolean') state.shieldConnected = body.shieldConnected;
        if (typeof body.shieldArmed === 'boolean') state.shieldArmed = body.shieldArmed;
        if (typeof body.shieldPaused === 'boolean') state.shieldPaused = body.shieldPaused;
        if (body.revealMode) state.revealMode = body.revealMode;
        if (typeof body.revealSessionActive === 'boolean') state.revealSessionActive = body.revealSessionActive;
        noteDecoyHit(body.lastDecoyHit, state.lastSeenDecoyHit === null);
      }
    } catch { /* keep the last known honest state */ }
    renderShield();
  }

  // After a toggle, wait for the Shield to AGREE with the command before the switch settles
  // (bounded poll; the honest state renders at every step). DEFECT (2026-11-08): ON settled
  // on shieldConnected alone, but the ARM ack rides the Shield's 750 ms command poll, so the
  // switch fell back to "Shield OFF" (running, cloak off) while the cloak was coming on, and
  // the owner had to click a second time to see ON. Full agreement now: ON waits for
  // connected+armed, OFF waits for not-connected; budget ~13 s (boot ~1-2 s + ack ≤750 ms,
  // generous for slow helper starts) with the busy label ("starting…") covering the whole
  // wait, never a lying OFF mid-toggle.
  async function pollShieldLiveness(target) {
    const agree = () => target
      ? state.shieldConnected === true && state.shieldArmed === true
      : state.shieldConnected === false;
    for (let tries = 0; tries < 26; tries++) {
      await refreshShieldState();
      if (agree()) return true;
      await new Promise((r) => setTimeout(r, 500));
    }
    return agree();
  }

  $('btn-shield').addEventListener('click', async () => {
    const btn = $('btn-shield');
    if (state.shieldBusy) return; // a transition is already in flight
    const wantOn = state.shieldNeedsRetry ? state.shieldLastWant === true : !(state.shieldConnected === true && state.shieldArmed === true);
    state.shieldNeedsRetry = null;  // re-running the switch clears the needs-attention state
    state.shieldLastWant = wantOn;
    state.shieldBusy = wantOn ? 'starting' : 'stopping';
    btn.disabled = true;
    renderShield();
    try {
      // the Shield switch NEVER asks, it is the master control
      // (the tray-confirm gate on this action was removed; the pentest proved the confirm
      // ack was possession-based, so the dialog was friction without security).
      const toggleRes = await api('/admin/shield/toggle', {
        method: 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ on: wantOn }),
      });
      const { status, body } = toggleRes;
      if (status === 409 && body?.error === 'toggle_in_progress') {
        toast(body.detail || 'A Shield switch is already settling — one moment.', 'warn');
        return;
      }
      if (status === 403) { showNeedsAdminHint('control the Shield', 'err'); return; }
      if (status !== 200 || !body) {
        toast(`Shield ${wantOn ? 'start' : 'stop'} failed (${body?.error || status}).`, 'err');
        return;
      }
      if (body.status === 'failed') {
        toast(`Shield could not be ${wantOn ? 'started' : 'stopped'}: ${body.hint || 'the service reported a failure'}`, 'err');
        return;
      }
      if (body.status === 'superseded') {
        await refreshShieldState();
        toast(body.note || 'The stop was replaced by a newer Shield command.', 'warn');
        return;
      }
      if (body.status === 'started' || body.status === 'already-running') {
        const live = await pollShieldLiveness(true);
        if (live) toast('Shield ON — the Shield process is running in this session (tray icon active).', 'ok');
        else {
          state.shieldNeedsRetry = true; state.shieldLastWant = wantOn;
          renderShield();
          toast('The Shield was started but has not reported back yet — protection is uncertain. Click the pill to retry, or open Run diagnostics.', 'warn');
        }
      } else if (body.status === 'stopped') {
        const live = await pollShieldLiveness(false);
        if (live) toast('Shield OFF — the Shield process is stopped (tray icon gone).', 'ok');
        else {
          state.shieldNeedsRetry = true; state.shieldLastWant = wantOn;
          renderShield();
          toast('The Shield stop was issued but it still reports in — protection state uncertain. Click the pill to retry, or open Run diagnostics.', 'warn');
        }
      } else {
        await refreshShieldState();
        toast(`Shield: unexpected response "${body.status}".`, 'warn');
      }
    } catch {
      toast('Shield command failed — the Cloak service is unreachable.', 'err');
    } finally {
      state.shieldBusy = null;
      btn.disabled = false;
      await refreshShieldState();
    }
  });

  return { nextShieldRequest, renderShield, refreshShieldState };
};

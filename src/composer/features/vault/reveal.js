'use strict';

const createComposerVaultReveal = ({
  state, authHeaders, api, loadClientToken, escSelector, toast,
}) => {
  function clearInlineReveal(cred, row) {
    const cell = row?.querySelector('[data-reveal-cred]');
    if (cell) maskReveal(cell);
  }

  function clearInlineRevealTimers() {
    for (const cell of document.querySelectorAll('[data-reveal-cred].revealed-inline')) maskReveal(cell);
    for (const t of inlineRevealTimers.values()) clearTimeout(t);
    inlineRevealTimers.clear();
    for (const t of revealCountdowns.values()) clearInterval(t);
    revealCountdowns.clear();
  }

  // Owner-only recovery: the service returns the plaintext to this page's token, and the
  // protection is the decoy layer (default) or the tray dialog (fallback). design decision
  // 2026-11-11 (audit H3): a reveal NEVER touches the clipboard — the plain Web Clipboard
  // API cannot set the Windows history/cloud exclusion formats (helper.ps1:286-289), so a
  // copy would outlive the mask in Win+V and the cloud clipboard. The value is SHOWN on
  // THIS screen, briefly, and re-masks itself.
  const REVEAL_MASK_MS = 15000;

  // Owner rule 2026-11-30: a revealed key shows its own expiry — the raw value, a small
  // gap, then [15]…[1] ticking down — so the 15 s window is visible, not remembered.
  const revealCountdowns = new Map();
  function startRevealCountdown(el, credId) {
    stopRevealCountdown(credId);
    const counter = document.createElement('span');
    counter.className = 'reveal-count';
    let left = Math.max(1, Math.round(REVEAL_MASK_MS / 1000));
    counter.textContent = `[${left}]`;
    el.appendChild(counter);
    const tick = setInterval(() => {
      left -= 1;
      if (left <= 0) { clearInterval(tick); revealCountdowns.delete(credId); return; }
      counter.textContent = `[${left}]`;
    }, 1000);
    revealCountdowns.set(credId, tick);
  }
  function stopRevealCountdown(credId) {
    const tick = revealCountdowns.get(credId);
    if (tick != null) { clearInterval(tick); revealCountdowns.delete(credId); }
  }

  // Owner design 2026-11-13: no passphrase prompt. The reveal is authorized by this page's
  // token; the PROTECTION is the decoy layer (default mode) or the tray balloon (fallback
  // mode). A 403 with reveal_needs_tray_confirm means the tray balloon is up: poll the
  // service until the session is granted or the confirm is denied, then retry once.
  // One reveal per credential at a time: clicking reveal again while the tray-Enter wait
  // is pending used to fire a parallel /broker/reveal request.
  const revealInFlight = new Set();

  async function postReveal(id) {
    if (revealInFlight.has(id)) {
      toast('A reveal for this key is already waiting — confirm or dismiss the tray prompt first.', 'warn');
      return null;
    }
    revealInFlight.add(id);
    try {
      return await postRevealRequest(id);
    } finally {
      revealInFlight.delete(id);
    }
  }

  async function postRevealRequest(id) {
    let res;
    try {
      res = await api(`/admin/credentials/${id}/reveal`, {
        method: 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({}),
      });
    } catch {
      toast('Reveal failed — the CredLoop service is unreachable.', 'err');
      return null;
    }
    if (res.status === 423) {
      toast('In Vault, unlock the associated app beside its name, then try Reveal again.', 'warn');
      return null;
    }
    if (res.status === 403 && res.body?.error === 'reveal_requires_shield') {
      toast(`Reveal needs the CredLoop Shield running (tray-confirm mode). ${res.body.hint || ''}`.trim(), 'err');
      return null;
    }
    // Protection core step 4: a REAL key never crosses TCP to
    // the page token, it crosses via the Shield broker, whose tray dialog (physical
    // Enter, once per session) is the human gate. The broker fetched the key from the
    // service over the secret pipe.
    if (res.status === 403 && res.body?.error === 'reveal_needs_broker') {
      toast('Real keys are revealed by the CredLoop Shield broker — confirm this reveal on the security card…', 'warn');
      try {
        // The broker needs this page's handshake ticket (audit 2026-11-23). A stale ticket
        // (service restarted since the tab loaded) self-heals: one re-handshake, one retry,
        // no visible error for the owner.
        const askBroker = async (ticket) => fetch(`http://127.0.0.1:8788/broker/reveal/${id}`, {
          method: 'POST',
          headers: ticket ? { 'x-cloak-broker-ticket': ticket } : {},
          body: JSON.stringify({ theme: document.documentElement.dataset.theme === 'dark' ? 'dark' : 'light' }),
          signal: AbortSignal.timeout(100000),
        });
        let br = await askBroker(state.brokerTicket);
        let bb = await br.json().catch(() => ({}));
        // Self-heal: an update restarts the service mid-session,
        // which kills the page ticket and re-keys the pipe under a pending click. One
        // re-handshake + retry on any recoverable class, instead of dead-ending the owner
        // behind a code word.
        const recoverable = (br.status === 403 && (bb.error === 'ticket_required' || bb.error === 'ticket_invalid'))
          || (br.status === 503 && (bb.error === 'vault_unavailable' || bb.error === 'attest_unavailable'));
        if (recoverable) {
          if (await loadClientToken(true)) {
            br = await askBroker(state.brokerTicket);
            bb = await br.json().catch(() => ({}));
          }
        }
        if (br.status === 200 && bb.value) return bb.value;
        if (bb.error === 'confirm_busy') { toast('A reveal is already pending for this key.', 'warn'); return null; }
        if (bb.error === 'confirm_expired') { toast('Confirmation expired. Nothing was revealed.', 'warn'); return null; }
        if (bb.error === 'confirm_cancelled') { toast('Confirmation cancelled. Nothing was revealed.', 'warn'); return null; }
        if (br.status === 403 && bb.error === 'denied_at_tray') { toast('The reveal was denied at the tray — nothing was shown.', 'err'); return null; }
        if (bb.error === 'ticket_required' || bb.error === 'ticket_invalid') {
          toast('Your dashboard session was refreshed — click reveal once more and it self-heals.', 'warn');
          return null;
        }
        if (bb.error === 'vault_unavailable' || bb.error === 'attest_unavailable') {
          toast('The CredLoop Shield could not reach the service — toggle the Shield off and on once, then reveal again.', 'warn');
          return null;
        }
        if (br.status === 403) { toast('The reveal was refused at the Shield — nothing was shown.', 'err'); return null; }
        toast(`The broker refused the reveal (${bb.error || br.status}).`, 'err');
        return null;
      } catch (e) {
        if (e && e.name === 'TimeoutError') toast('The tray confirm window timed out — nothing was revealed.', 'warn');
        else toast('The CredLoop Shield broker is not running — start the Shield, then reveal again.', 'err');
        return null;
      }
    }
    if (res.status !== 200) {
      toast(`Reveal denied (${res.body?.error || res.status}). Attempts are rate-limited and audited.`, 'err');
      return null;
    }
    return res.body.value;
  }

  // , 2026-11-30, C2 2026-12-02: one live cell and a 15 s countdown.
  const inlineRevealTimers = new Map();
  let revealEpoch = 0;
  function maskReveal(cell) {
    const id = cell.dataset.revealCred;
    clearTimeout(inlineRevealTimers.get(id));
    inlineRevealTimers.delete(id);
    stopRevealCountdown(id);
    cell.classList.remove('revealed-inline');
    cell.textContent = cell.dataset.keyTag;
    const button = cell.parentElement?.querySelector('.reveal-slot');
    if (button) button.textContent = 'Reveal key';
  }

  async function revealInline(cred, el, keyTag) {
    const id = el.dataset.revealCred;
    if (inlineRevealTimers.has(id)) return maskReveal(el);
    if (el.classList.contains('reveal-busy')) return;
    const epoch = revealEpoch;
    el.classList.add('reveal-busy');
    let value;
    try { value = await postReveal(cred.id); }
    finally { el.classList.remove('reveal-busy'); }
    if (!value || epoch !== revealEpoch) return;
    const live = document.querySelector('[data-reveal-cred="' + escSelector(id) + '"]');
    if (!live || live.dataset.keyTag !== keyTag || !live.getClientRects().length) return;
    live.classList.add('revealed-inline');
    live.textContent = value;
    const button = live.parentElement.querySelector('.reveal-slot');
    if (button) button.textContent = 'Hide key';
    startRevealCountdown(live, id);
    inlineRevealTimers.set(id, setTimeout(() => maskReveal(live), REVEAL_MASK_MS));
  }

  function resetInlineReveals() {
    revealEpoch++;
    clearInlineRevealTimers();
  }

  return {
    clearInlineReveal, clearInlineRevealTimers, resetInlineReveals, revealInline,
  };
};

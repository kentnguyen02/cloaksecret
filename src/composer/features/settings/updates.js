'use strict';

const createComposerUpdates = ({
  document, state, api, authHeaders, loadClientToken, refreshShieldState,
  toast, versionUi, updateRefusalText, updateFailureText,
}) => {
  // ONE update control: the version pill IS
  // the update button. Its labels are stacked in one cell; setUpdateState is the only
  // writer of the visible text, the measured width and the accessible announcement.
  // The fill is a timed sweep, never a percentage (the API exposes no progress value).
  let versionRequestInFlight = false;
  let versionLabel = null;
  const UPDATE_LABELS = Object.freeze({
    current: 'v—', staged: 'Update', requesting: 'Requesting…',
    installing: 'Installing…', done: 'Updated', error: 'Update failed',
  });

  function setUpdateState(pill, state) {
    if (!pill) return;
    pill.dataset.state = state;
    const label = state === 'current' ? (versionLabel || UPDATE_LABELS.current) : UPDATE_LABELS[state];
    const aria = state === 'current' ? 'Running version'
      : state === 'staged' ? 'Update available — click to install'
        : state === 'error' ? 'Update failed — see the notice'
          : label;
    pill.setAttribute('aria-label', aria);
    if (state === 'current') {
      const text = document.getElementById('version-pill-text');
      if (text && versionLabel) text.textContent = versionLabel;
    }
    // measure the ACTIVE label: the stack keeps every label in the same grid cell,
    // so the pill can reshape to the right width for the words actually showing.
    const visible = pill.querySelector(`.update-label[data-for="${state}"]`);
    const measure = () => {
      if (!visible) return;
      const w = Math.max(60, visible.offsetWidth + 42);
      pill.style.setProperty('--update-width', w + 'px');
    };
    requestAnimationFrame(measure);
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(measure);
  }

  function setPillState(pill, ui) {
    if (ui.label) {
      versionLabel = ui.label;
      pill.title = ui.showUpdate ? 'A newer build is staged — click to install' : 'Running version (up to date)';
    }
    if (versionRequestInFlight) return; // the click flow owns the state while it runs
    if (ui.showUpdate) {
      pill.classList.add('update-staged');
      setUpdateState(pill, 'staged');
    } else {
      pill.classList.remove('update-staged');
      setUpdateState(pill, 'current');
    }
  }

  async function loadVersion(fresh = false) {
    const pill = document.getElementById('version-pill');
    if (!pill) return;
    try {
      const { status, body } = await api(`/admin/version${fresh ? '?fresh=1' : ''}`, { headers: authHeaders() });
      if (status !== 200 || !body) return; // keep the last known version on a failed refresh
      setPillState(pill, versionUi(body));
    } catch { /* a transient failure is not a downgrade: keep the last known version */ }
  }

  const UPDATE_POLL_MS = 700;
  const UPDATE_WAIT_MS = 180000;

  async function waitForInstall() {
    const [id, onInstalling] = arguments;
    let acknowledged = false;
    const deadline = Date.now() + UPDATE_WAIT_MS;
    while (Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, UPDATE_POLL_MS));
      let response;
      try {
        response = await api('/admin/version?fresh=1', { headers: authHeaders(), signal: AbortSignal.timeout(5000) });
        if (response.status === 401) await loadClientToken(true, AbortSignal.timeout(5000));
      } catch { /* the service restarts mid-install */ }
      const body = response?.status === 200 ? response.body : null;
      if (body?.buildVerified === true && !body.updateAvailable && body.deployedVersion) return;
      if (id && body?.updateRequest?.id === id) {
        const phase = body.updateRequest.state;
        if (phase === 'cancelled' || phase === 'failed') throw new Error('install-' + phase);
        if (phase === 'installing' && !acknowledged) {
          acknowledged = true;
          onInstalling();
        }
      }
      if (id && !acknowledged && Date.now() >= deadline - UPDATE_WAIT_MS + 15000) throw new Error('install-unanswered');
    }
    throw new Error('install-timeout');
  }

  {
    /* Queue and verify the update through Shield. */
    const pill = document.getElementById('version-pill');
    if (pill) {
      pill.addEventListener('click', async () => {
        if (versionRequestInFlight || !pill.classList.contains('update-staged')) return;
        versionRequestInFlight = true;
        setUpdateState(pill, 'requesting');
        let refusal = '';
        try {
          // the Shield installs again with one UAC. this click only
          // queues the request on the shield command path; the Shield runs it.
          const { status, body } = await api('/admin/shield/update', {
            method: 'POST',
            signal: AbortSignal.timeout(10000),
            headers: authHeaders({ 'content-type': 'application/json' }),
          });
          if (status !== 200 || !body || !body.id) {
            refusal = updateRefusalText(status, body);
            throw new Error('update-request-refused');
          }
          await waitForInstall(body.id, () => setUpdateState(pill, 'installing'));
          // Let the verified success state paint before loading the new assets.
          setUpdateState(pill, 'done');
          await new Promise((r) => setTimeout(r, 700));
          window.location.reload();
        } catch (error) {
          setUpdateState(pill, 'error');
          await new Promise((r) => setTimeout(r, 700));
          setUpdateState(pill, 'staged'); // still staged, so the control stays actionable
          toast(refusal || updateFailureText(error), 'warn');
        } finally {
          versionRequestInFlight = false;
        }
      });
      setInterval(loadVersion, 60000); // a staged build morphs the pill without a shield toggle or reload
      // Reconcile the Shield switch on a timer. An update restarts CloakService and the tray
      // Shield; the service's in-memory ACK is lost and the page's token is from the old
      // process. A periodic poll with a one-shot re-handshake makes the switch show the true
      // state again without a reload or a manual toggle.
      const syncShield = () => {
        if (!state.shieldBusy && !state.rehandshaking) void refreshShieldState();
      };
      window.addEventListener('focus', syncShield);
      setInterval(syncShield, 3000);
    }
  }

  return { loadVersion };
};

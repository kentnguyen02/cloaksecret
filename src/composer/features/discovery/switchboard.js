'use strict';

const createComposerSwitchboard = ({
  $, state, mkBtn, setStatus, scannedSuffix, acEndpointChips, discoveryStatus, acReadiness, isRealKey, switchboardModel,
  acFacts, acGlyphEl, acLaneModel, acIconSrc, renderAcMagnet, renderAcConveyor, renderAcReceipt,
  focusKeyInput, isInstallPending, updateInstallButton, coverageFacts, setFilter, loadMatrix, toast, showTab,
  acOpenAddPopup, discoveryDetails, acDiscoveryActions, askConfirm, setOverview, showComposerPane, acReloadApp, acDisconnect, acForget,
}) => {
  function acCopyText(text) {
    navigator.clipboard.writeText(text).then(
      () => toast('Copied: ' + text, 'ok'),
      () => toast('Could not copy \u2014 select the path manually.', 'warn'),
    );
  }

  let acWave = false;
  let acWheelAt = 0;
  function acSetBank(idx) {
    const apps = discoveryApps();
    const m = switchboardModel(apps, {
      picked: state.acSelected,
      focusedId: state.acOpenApp,
      status: state.acStatus,
      tierFilter: state.acTierFilter || 'all',
      bank: state.acBank,
    });
    const total = m.banks.total;
    state.acBank = ((idx % total) + total) % total;
    const first = m.keycaps[state.acBank * 8];
    if (first) state.acOpenApp = first.id; // bank switch focuses the first app of the bank
    acWave = true;
    renderAppConnect();
  }

  // Focus survives an internal rebuild: remember the focused
  // control by a stable key, re-find its replacement, and fall back to a sensible
  // parent - never silently to <body>.
  function acFocusKey(el) {
    if (!el || el === document.body) return null;
    const pane = $('pane-composer');
    if (pane && pane.contains(el)) {
      if (el.dataset.app) return 'composer-app:' + el.dataset.app;
      if (el.id) return 'composer-id:' + el.id;
    }
    const appsPane = $('pane-apps');
    if (!appsPane || (!appsPane.contains(el) && !$('discovery-body').contains(el))) return null;
    if (el.dataset.app) return 'app:' + el.dataset.app;
    if (el.dataset.tier) return 'tier:' + el.dataset.tier;
    if (el.dataset.step) return 'step:' + el.dataset.step;
    if (el.id) return 'id:' + el.id;
    return null;
  }

  function acRestoreFocus(key) {
    const pane = $('pane-apps');
    const composerPane = $('pane-composer');
    if (!pane && !composerPane) return;
    const ae = document.activeElement;
    if (!key && ae && ae !== document.body && !(pane && pane.contains(ae)) && !(composerPane && composerPane.contains(ae))) return;
    if (!key) return;
    let el = null;
    const i = key.indexOf(':');
    const kind = key.slice(0, i), val = key.slice(i + 1);
    if (kind === 'composer-app') el = composerPane?.querySelector(`[data-app="${CSS.escape(val)}"]`);
    else if (kind === 'composer-id') el = document.getElementById(val);
    else if (kind === 'app') el = pane?.querySelector(`[data-app="${CSS.escape(val)}"]`);
    else if (kind === 'tier') el = pane?.querySelector(`.ac-chip[data-tier="${CSS.escape(val)}"]`);
    else if (kind === 'step') el = $('discovery-body').querySelector(`[data-step="${CSS.escape(val)}"]`);
    else if (kind === 'id') el = document.getElementById(val);
    if (el?.disabled && pane) el = pane.querySelector('[aria-current="page"]');
    if (!el && pane) el = pane.querySelector('.ac-chip.on') || pane.querySelector('.mech-keycap.is-focused');
    if (el && el.focus && document.activeElement !== el) el.focus({ preventScroll: true });
  }

  function viewPreference(name) {
    let items;
    try { items = new Set(JSON.parse(localStorage.getItem(name) || '[]')); }
    catch { items = new Set(); }
    return {
      has: id => items.has(id),
      toggle(id) {
        if (items.has(id)) items.delete(id);
        else items.add(id);
        try { localStorage.setItem(name, JSON.stringify([...items])); }
        catch { toast('Preference saved for this session only.', 'warn'); }
      },
    };
  }

  const hiddenApps = viewPreference('cloak.hiddenApps');
  const ignoredKeys = viewPreference('cloak.ignoredKeys');
  let showingHidden = false;

  function discoveryApps() {
    const all = state.scan?.apps || [];
    if (state.focusDiscovery) {
      showingHidden = hiddenApps.has(state.focusDiscovery);
      state.focusDiscovery = null;
    }
    const count = all.filter(app => hiddenApps.has(app.id)).length;
    if (!count) showingHidden = false;
    const button = $('show-hidden-apps');
    button.classList.toggle('hidden', !count);
    button.textContent = showingHidden ? 'Back to apps' : 'Show hidden apps (' + count + ')';
    return all.filter(app => hiddenApps.has(app.id) === showingHidden);
  }
  $('show-hidden-apps').addEventListener('click', () => {
    showingHidden = !showingHidden;
    filterDiscovery('all', 'all');
  });


  function filterDiscovery(status, tier) {
    state.acStatus = status;
    state.acTierFilter = tier;
    state.acBank = 0;
    renderAppConnect();
  }
  $('ac-endpoint-filter').addEventListener('change', e => filterDiscovery(state.acStatus, e.target.value));

  function acAppType(app) {
    const labels = acEndpointChips(app).filter(c => c.id !== 'technical');
    return labels.map(c => c.label.replace(' endpoint', '')).join(' · ') || 'Type unknown';
  }

  function acStatusLabel(status) {
    return { ready: 'Ready', partial: 'Partial', setup: 'Needs setup', account: 'Account only' }[status];
  }

  function discoveryBadge(app, badge = {}) {
    if (app.needsApproval) return 'Access required';
    if (app.accountOnly) return 'Account only';
    const keys = acFacts(app).keys.filter(isRealKey);
    const facts = coverageFacts(keys);
    if (facts.exposed) {
      badge.tone = 'risk';
      return facts.exposed + (facts.exposed === 1 ? ' key needs protection' : ' keys need protection');
    }
    if (!keys.length) return 'No keys configured';
    if (facts.protected === keys.length) {
      badge.tone = 'safe';
      return keys.length === 1 ? '1 key protected' : 'All ' + keys.length + ' keys protected';
    }
    return facts.paused ? 'Key disconnected' : 'Review keys';
  }

  function updateDiscoveryBadge(app, badge) {
    delete badge.dataset.tone;
    badge.textContent = state.acDeepJobs.get(app.id)?.status === 'running'
      ? 'Scanning…' : discoveryBadge(app, badge.dataset);
  }

  function acCoverage(app, detailed = false) {
    const status = discoveryStatus(app);
    const readiness = acReadiness(app);
    const total = app.missing || app.wiped ? 0 : readiness?.total;
    const ready = total ? Math.min(readiness.ready, total) : 0;
    const label = acStatusLabel(status);
    const box = document.createElement('span');
    box.className = detailed ? 'ac-coverage detailed' : 'ac-coverage';
    box.dataset.status = status;
    const row = document.createElement('span');
    row.className = 'ac-tally';
    const count = document.createElement('span');
    const badge = document.createElement('b');
    const summary = total ? ready + ' of ' + total + ' ready'
      : app.serviceKeys?.length ? app.serviceKeys.length + (app.serviceKeys.length === 1 ? ' service key' : ' service keys') + (app.serviceKeys.every(k => k.readOnly) ? ' · Read only' : '')
      : app.missing || app.wiped ? 'Review connection'
      : app.needsApproval ? 'Review folder'
      : !app.configs?.length && (app.state === 'detected' || app.tier === 'uncloak') ? 'Locate config' : 'No keys configured';
    if (detailed) {
      count.textContent = 'Configuration coverage';
      badge.textContent = total ? summary : label;
      row.append(count, badge);
    } else {
      updateDiscoveryBadge(app, badge);
      count.textContent = 'Setup';
      const value = document.createElement('span');
      value.textContent = total ? ready + ' / ' + total : status === 'account' ? 'Sign-in'
        : summary === 'No keys configured' ? 'Not started' : summary;
      row.append(badge, count, value);
    }
    const track = document.createElement('span');
    track.className = 'ac-track';
    const fill = document.createElement('i');
    fill.style.width = (total ? 100 * ready / total : 0) + '%';
    track.append(fill);
    if (detailed && !total) box.append(row);
    else box.append(row, track);
    return box;
  }

  function acViewVault(app, exposed = false) {
    state.openApps.add(app.id);
    showTab('vault');
    setFilter(null);
    if (exposed) setFilter('raw');
    requestAnimationFrame(() => {
      const row = document.querySelector('.dash-app[data-app="' + CSS.escape(app.id) + '"]');
      row?.scrollIntoView({ block: 'nearest' });
      row?.querySelector('button')?.focus({ preventScroll: true });
    });
  }

  function renderAppConnect(deckOnly = false) {
    if (!$('pane-apps')) return;
    const focusKey = acFocusKey(document.activeElement);
    const apps = discoveryApps();
    renderDiscoveryOverview(apps);
    const model = switchboardModel(apps, {
      autoFocus: true,
      focusedId: state.acOpenApp,
      status: state.acStatus,
      tierFilter: state.acTierFilter || 'all',
      bank: state.acBank,
    });
    state.acBank = model.banks.index;

    state.acOpenApp = model.deck?.id || null;
    if (deckOnly === true) {
      for (const pick of document.querySelectorAll('#pane-apps .keycap-pick')) {
        const selected = pick.dataset.app === state.acOpenApp;
        pick.setAttribute('aria-pressed', String(selected));
        pick.parentElement.classList.toggle('is-focused', selected);
      }
      renderDiscoveryDeck(apps, model);
      acRestoreFocus(focusKey);
      return;
    }
    for (const id of [...state.acSelected]) if (!state.scan?.apps?.some(a => a.id === id && !a.missing)) state.acSelected.delete(id);

    renderAcMagnet();
    renderAcConveyor();

    // "New apps since last scan" (owner add 2026-11-27): a quiet one-line alert.
    const newNote = $('ac-new-apps');
    if (newNote) {
      const fresh = (state.scan && state.scan.newApps) || [];
      if (fresh.length) {
        newNote.classList.remove('hidden');
        newNote.textContent = fresh.length + ' new app' + (fresh.length === 1 ? '' : 's')
          + ' since last scan: ' + fresh.map(a => a.name).join(', ');
      } else {
        newNote.classList.add('hidden');
        newNote.textContent = '';
      }
    }

    const endpoint = $('ac-endpoint-filter');
    endpoint.replaceChildren(...model.chips.map(c => new Option(
      (c.id === 'all' ? 'All endpoint types' : c.label) + ' (' + c.count + ')', c.id, false, c.active)));
    const groups = { all: 'All apps', ready: 'Ready', partial: 'Partial', setup: 'Needs setup', account: 'Account only' };
    const counts = { all: 0, ready: 0, partial: 0, setup: 0, account: 0 };
    for (const app of apps) {
      if (state.acTierFilter !== 'all' && !acEndpointChips(app).some(c => c.id === state.acTierFilter)) continue;
      counts.all++;
      counts[discoveryStatus(app)]++;
    }
    const chipsWrap = document.querySelector('#pane-apps .ac-tier-chips');
    const summary = $('discovery-summary');
    summary.hidden = !!model.deck;
    summary.textContent = '';
    chipsWrap.textContent = '';
    for (const [id, label] of Object.entries(groups)) {
      const row = document.createElement('div');
      const count = document.createElement('strong');
      count.textContent = String(counts[id]);
      row.append(label, count);
      summary.appendChild(row);
      if (id === 'account' && !counts.account && state.acStatus !== id) continue;
      const active = state.acStatus === id;
      const btn = mkBtn(label + ' ' + counts[id], 'ac-chip' + (active ? ' on' : ''), () => filterDiscovery(id, state.acTierFilter));
      btn.dataset.tier = id;
      btn.setAttribute('aria-pressed', String(active));
      chipsWrap.appendChild(btn);
    }
    document.querySelector('#toggle-discovery .ac-count').textContent = apps.length + ' apps';

    const bed = document.querySelector('#pane-apps .ac-switchboard');
    if (bed) {
      bed.textContent = '';
      // Honest states: before the first scan resolves there is no
      // list yet, so never print "no apps found"; a filter with no match says so.
      const loading = !state.scan && !state.scanError;
      bed.setAttribute('aria-busy', String(loading));
      if (!apps.length || !model.keycaps.length) {
        const empty = document.createElement('div');
        empty.className = 'ac-empty';
        empty.setAttribute('role', 'status');
        if (loading) {
          empty.textContent = 'Scanning installed apps…';
        } else if (!apps.length && state.scanError) {
          empty.textContent = 'Scan failed: ' + state.scanError + ' ';
          const retry = document.createElement('button');
          retry.type = 'button';
          retry.className = 'secondary small';
          retry.textContent = 'Rescan';
          retry.addEventListener('click', () => void loadMatrix());
          empty.appendChild(retry);
        } else if (!apps.length) {
          empty.textContent = 'No installed app configs found.';
        } else {
          empty.textContent = 'No apps in this filter. ';
          const all = document.createElement('button');
          all.type = 'button';
          all.className = 'secondary small';
          all.textContent = 'Show all';
          all.addEventListener('click', () => filterDiscovery('all', 'all'));
          empty.appendChild(all);
        }
        bed.appendChild(empty);
      }
      const wave = acWave; // a bank switch lands the caps as a domino wave
      acWave = false;
      model.banks.slots.forEach((k, slot) => {
        // Slot 0 of every bank is the add tile (owner add-and-reload 2026-12-01):
        // same tile chrome as an app keycap, its only action opens the add-app popup.
        if (k.add) {
          const addTile = document.createElement('div');
          addTile.setAttribute('role', 'button');
          addTile.setAttribute('tabindex', '0');
          addTile.className = 'mech-keycap mech-keycap-add' + (wave ? ' domino-in' : '');
          if (wave) addTile.style.animationDelay = (slot * 9) + 'ms';
          addTile.title = 'Add an app';
          addTile.setAttribute('aria-label', 'Add an app');
          const plus = document.createElement('div');
          plus.className = 'keycap-add-plus';
          plus.setAttribute('aria-hidden', 'true');
          plus.textContent = '+';
          const addName = document.createElement('div');
          addName.className = 'keycap-name';
          addName.textContent = 'Add an app';
          addTile.append(plus, addName);
          addTile.addEventListener('click', () => acOpenAddPopup());
          addTile.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); acOpenAddPopup(); }
          });
          bed.appendChild(addTile);
          return;
        }
        const app = apps.find(a => a.id === k.id);
        const b = document.createElement('div');
        b.className = 'mech-keycap' + (k.ghost ? ' ghost' : '') + (k.id === state.acOpenApp ? ' is-focused' : '') + (wave ? ' domino-in' : '');
        if (wave) b.style.animationDelay = (slot * 9) + 'ms';
        const activate = () => {
          state.acOpenApp = k.id;
          if ($('discovery-body').inert) setOverview('apps');
          renderAppConnect(true);
        };
        const pick = mkBtn('', 'keycap-pick', () => {
          activate();
          if (matchMedia('(max-width: 1080px)').matches) {
            $('tile-overview').scrollIntoView({ block: 'start', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'instant' : 'smooth' });
          }
        }, 'View ' + k.name);
        pick.dataset.app = k.id;
        pick.setAttribute('aria-pressed', String(k.id === state.acOpenApp));
        pick.setAttribute('aria-controls', 'discovery-body');
        const top = document.createElement('span');
        top.className = 'keycap-top';
        const img = document.createElement('img');
        img.className = 'ac-app-icon';
        img.src = acIconSrc(k.icon);
        img.alt = '';
        img.draggable = false;
        const idw = document.createElement('span');
        idw.className = 'keycap-id';
        const name = document.createElement('strong');
        name.className = 'keycap-name';
        name.textContent = k.name;
        const type = document.createElement('span');
        type.className = 'keycap-meta';
        type.textContent = acAppType(app);
        idw.append(name, type);
        top.append(img, idw);
        pick.append(top, acCoverage(app));

        const menu = document.createElement('div');
        menu.className = 'ac-options';
        menu.popover = 'auto';
        const more = mkBtn('⋯', 'ac-more', () => {
          const rect = more.getBoundingClientRect();
          menu.style.left = Math.max(6, rect.right - 196) + 'px';
          menu.style.top = Math.max(6, Math.min(rect.bottom + 3, innerHeight - 150)) + 'px';
        }, 'More actions for ' + k.name);
        more.id = 'ac-more-' + k.id;
        more.setAttribute('aria-label', more.title);
        more.popoverTargetElement = menu;
        menu.append(mkBtn('Detail', '', () => {
          menu.hidePopover();
          state.acTechnicalOpen.add(k.id);
          activate();
          const details = document.querySelector('.deck-technical');
          details.querySelector('summary').focus({ preventScroll: true });
          details.scrollIntoView({ block: 'nearest' });
        }));
        if (acFacts(app).keys.some(isRealKey)) menu.append(mkBtn('View keys in Vault', '', () => {
          menu.hidePopover();
          acViewVault(app);
        }));
        const trash = document.createElement('button');
        trash.type = 'button';
        trash.className = 'ac-trash';
        trash.title = app.missing
          ? 'Forget ' + app.name + ' and review the effect on saved keys'
          : 'Delete the cloak connection to ' + app.name + ' (its own key and URL come back)';
        trash.setAttribute('aria-label', app.missing ? 'Forget ' + app.name : 'Delete the cloak connection to ' + app.name);
        trash.innerHTML = '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14H6L5 6"/><path d="M10 11v5"/><path d="M14 11v5"/></svg>';
        trash.addEventListener('click', (e) => {
          e.stopPropagation();
          menu.hidePopover();
          const { cloaked } = acFacts(app);
          if (app.missing) {
            askConfirm('Forget ' + app.name + '? This removes its row and revokes its app references. Shared keys stay in Vault. Unshared legacy keys may be deleted.', () => acForget(app));
            return;
          }
          if (!cloaked.length) {
            setStatus('warn', app.name + ' has no cloak connection to remove.');
            return;
          }
          const paused = cloaked.filter(k => k.bindingId && k.origin !== 'consumer').length;
          const back = [
            paused < cloaked.length && 'Restore original keys and URLs to the app for ' + (cloaked.length - paused) + ' imported connections.',
            paused && 'Pause ' + paused + ' connections and keep their keys in the Vault.',
          ].filter(Boolean).join(' ');
          askConfirm('Disconnect ' + app.name + '? ' + back + ' The other apps keep the cloak.', () => acDisconnect(app, cloaked));
        });
        trash.append(app.missing ? 'Forget app' : 'Disconnect app');
        if (app.missing || acFacts(app).cloaked.length) menu.append(trash);
        menu.append(mkBtn(showingHidden ? 'Show app' : 'Hide app', '', () => {
          menu.hidePopover();
          hiddenApps.toggle(app.id);
          toast(app.name + (showingHidden ? ' visible again.' : ' hidden. Scans and protection are unchanged.'), 'ok');
          filterDiscovery('all', 'all');
        }));
        b.append(pick, more, menu);
        bed.appendChild(b);
      });
      // the frame never collapses: nine slots in every state,
      // so the grid does not jump when the scan lands
      for (let slot = model.banks.slots.length; slot < 9; slot++) {
        const empty = document.createElement('div');
        empty.className = 'mech-socket-empty';
        empty.innerHTML = '<span class="mech-socket-stem"></span>';
        bed.appendChild(empty);
      }
      bed.dataset.bankTotal = String(model.banks.total);
      if (!bed.dataset.wheelBound) {
        bed.dataset.wheelBound = '1';
        bed.addEventListener('wheel', (e) => {
          if (Number(bed.dataset.bankTotal || 0) <= 1) return;
          e.preventDefault();
          const now = Date.now();
          if (now - acWheelAt < 220) return;
          acWheelAt = now;
          acSetBank(state.acBank + (e.deltaY > 0 ? 1 : -1));
        }, { passive: false });
      }
    }

    renderDiscoveryDeck(apps, model);

    const rail = document.querySelector('#pane-apps .bank-rail');
    if (rail) {
      rail.textContent = '';
      const mkBankNav = (dir) => {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn-cream bank-nav';
        btn.disabled = model.banks.index + dir < 0 || model.banks.index + dir >= model.banks.total;
        btn.id = dir < 0 ? 'ac-prev' : 'ac-next';
        btn.setAttribute('aria-label', dir < 0 ? 'Previous page' : 'Next page');
        btn.textContent = dir < 0 ? '‹' : '›';
        btn.addEventListener('click', () => acSetBank(model.banks.index + dir));
        return btn;
      };
      const center = document.createElement('div');
      center.className = 'bank-center';
      for (const p of model.banks.pages) {
        if (p === '...') {
          const ell = document.createElement('span');
          ell.className = 'bank-ell';
          ell.textContent = '\u2026';
          center.appendChild(ell);
          continue;
        }
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'bank-btn ' + (p === model.banks.index ? 'cur' : 'idle');
        btn.textContent = String(p + 1);
        btn.id = 'ac-page-' + p;
        btn.setAttribute('aria-label', 'Page ' + (p + 1));
        if (p === model.banks.index) btn.setAttribute('aria-current', 'page');
        btn.addEventListener('click', () => {
          if (p !== model.banks.index) acSetBank(p);
        });
        center.appendChild(btn);
      }
      rail.append(mkBankNav(-1), center, mkBankNav(1));
    }

    updateInstallButton();
    renderAcReceipt();
    acRestoreFocus(focusKey);
  }

  function renderDiscoveryOverview(apps) {
    const { tickable } = acLaneModel();
    const found = apps.filter(app => !app.missing && !app.wiped);
    const unavailable = found.filter(app => !tickable(app));
    const noAccess = unavailable.filter(app => app.needsApproval);
    const account = unavailable.filter(app => !app.needsApproval &&
      acEndpointChips(app).some(chip => chip.id === 'uncloak'));
    const noConfig = unavailable.filter(app => !noAccess.includes(app) && !account.includes(app) &&
      !app.configs?.length && !app.serviceKeys?.length);
    const other = unavailable.length - noAccess.length - account.length - noConfig.length;
    const hasScan = !!state.scan && !state.scanError;
    $('discovery-found').textContent = hasScan
      ? found.length + (found.length === 1 ? ' app' : ' apps') + ' found with'
      : state.scanError ? 'Scan failed. Open Discover Apps with' : 'Find apps with';
    for (const [id, count] of Object.entries({
      custom: found.filter(app => acEndpointChips(app).some(chip => chip.id === 'custom')).length,
      builtin: found.filter(app => acEndpointChips(app).some(chip => chip.id === 'builtin')).length,
      'no-support': unavailable.length,
      'no-config': noConfig.length,
      'no-access': noAccess.length,
      account: account.length,
      other,
    })) $('discovery-' + id).textContent = hasScan ? count : '—';
    $('discovery-other').hidden = $('discovery-other-label').hidden = !hasScan || !other;
  }

  function renderDiscoveryDeck(apps, model) {
    const deckEl = document.querySelector('#discovery-body .ac-deck');
    if (deckEl) {
      const deck = model.deck;
      const changed = deckEl.dataset.id !== (deck?.id || '');
      deckEl.dataset.id = deck?.id || '';
      if (changed) {
        $('discovery-body').scrollTop = 0;
        if (deck && !matchMedia('(prefers-reduced-motion: reduce)').matches) {
          deckEl.animate([{ opacity: .55, transform: 'translateY(4px)' }, { opacity: 1, transform: 'none' }],
            { duration: 145, easing: 'ease-out' });
        }
      }
      deckEl.textContent = '';
      if (!deck) {
        deckEl.hidden = true;
      } else {
        deckEl.hidden = false;
        const app = apps.find(a => a.id === deck.id);
        const top = document.createElement('div');
        top.className = 'deck-top';
        const idw = document.createElement('div');
        idw.className = 'deck-id';
        idw.appendChild(acGlyphEl(app, 'deck-icon'));
        const deckName = document.createElement('div');
        deckName.className = 'deck-name';
        deckName.textContent = deck.name;
        const identity = document.createElement('div');
        identity.className = 'deck-identity';
        const type = document.createElement('div');
        type.className = 'deck-type';
        type.textContent = acAppType(app);
        identity.append(deckName, type);
        idw.append(identity);

        const stepper = document.createElement('div');
        stepper.className = 'deck-stepper';
        const pos = model.keycaps.findIndex(k2 => k2.id === deck.id);
        const total = model.keycaps.length || 1;
        const mkStep = (dir) => {
          const s = document.createElement('button');
          s.type = 'button';
          s.className = 'btn-oled';
          s.dataset.step = String(dir);
          s.textContent = dir < 0 ? '‹' : '›';
          s.disabled = total < 2;
          s.setAttribute('aria-label', dir < 0 ? 'Previous app' : 'Next app');
          s.addEventListener('click', () => {
            if (!model.keycaps.length) return;
            const nextPos = (pos + dir + model.keycaps.length) % model.keycaps.length;
            state.acOpenApp = model.keycaps[nextPos].id;
            const targetBank = Math.floor(nextPos / 8); // 8 apps per bank (slot 0 is __add__)
            const changed = targetBank !== state.acBank;
            state.acBank = targetBank;
            acWave = changed; // crossing a bank re-lands the caps as a domino wave
            renderAppConnect(!changed);
          });
          return s;
        };
        const idxEl = document.createElement('span');
        idxEl.className = 'idx';
        idxEl.textContent = (pos + 1) + ' / ' + total;
        stepper.append(mkStep(-1), idxEl, mkStep(1));
        top.append(idw, stepper);

        const grid = document.createElement('div');
        grid.className = 'deck-grid';
        const real = acFacts(app).keys.filter(isRealKey);
        const facts = coverageFacts(real);
        const lastScan = scannedSuffix(state.scan).replace(/^ · scanned (at )?/, '');
        for (const [label, value] of [
          ['Protected', facts.protected],
          ['Exposed', facts.exposed],
          ['Catalogue providers', app.builtinProviders ?? '—'],
          ...(app.serviceKeys?.length ? [['Service keys', app.serviceKeys.length],
            ['With supported routes', app.resolvedServiceKeys]] : []),
          ...(app.availableProviders != null ? [['Live service providers', app.availableProviders]] : []),
          ['Config files', app.missing ? '—' : app.configs?.length || '—'],
          ['Last scan', lastScan || '—'],
        ]) {
          const key = document.createElement('span');
          key.className = 'k';
          key.textContent = label;
          const val = document.createElement('span');
          val.className = 'v';
          val.textContent = value;
          grid.append(key, val);
        }
        deckEl.append(top, acCoverage(app, true), grid);
        const status = document.createElement('div');
        status.className = 'deck-status';
        // Keep cleanup restricted to wiped or missing apps.
        const reload = mkBtn('reload', 'btn-oled deck-reload', () => acReloadApp(deck.id),
          'Clean up Cloak\u2019s leftover state for ' + deck.name);
        reload.style.visibility = deck.wiped ? 'visible' : 'hidden';
        status.append(reload);
        if (state.acReloadNote && state.acReloadNote.id === deck.id) {
          const noteEl = document.createElement('span');
          noteEl.className = 'deck-reload-note';
          noteEl.textContent = state.acReloadNote.text;
          status.append(noteEl);
        }
        if (deck.wiped || status.children.length > 1) deckEl.appendChild(status);
        const actions = acDiscoveryActions(app);
        if (actions) deckEl.appendChild(actions);
        if (actions) {
          const next = document.createElement('div');
          next.className = 'deck-next';
          next.textContent = app.needsApproval ? 'Review the folder to check this app.'
            : app.accountOnly ? 'This app uses account sign-in.'
            : facts.paused ? 'Reconnect to resume routing through Cloak.'
            : facts.exposed ? facts.exposed + (facts.exposed === 1 ? ' key needs protection.' : ' keys need protection.')
            : app.serviceKeys?.some(k => !k.readOnly) ? 'Review active service keys in Vault.'
            : real.length ? 'Review individual connections in Vault.'
            : app.cloakEligibility?.installable ? 'Add a provider from Cloak Keys.' : 'Check the configuration before adding a key.';
          deckEl.insertBefore(next, actions);
          if (facts.paused && !app.needsApproval && !app.wiped) {
            actions.append(mkBtn('Reconnect', 'primary', () => acDisconnect(app, real.filter(k => k.disconnected), true)));
          }
        }
        if (actions && !app.wiped && !app.needsApproval && acLaneModel().tickable(app)) {
          const use = mkBtn(!real.length && app.cloakEligibility?.installable ? 'Add provider →' : 'Use in Cloak Keys →', 'primary', () => {
            const lane = acLaneModel();
            const target = lane.live.find(a => a.id === app.id);
            if (isInstallPending() || !target || target.wiped || target.needsApproval || !lane.tickable(target)) return;
            state.acSelected.clear();
            state.acSelected.add(target.id);
            showComposerPane('task');
            renderAppConnect();
            focusKeyInput();
          }, 'Select ' + app.name + ' as the destination in Cloak Keys');
          use.id = 'ac-use-app';
          const scope = document.createElement('small');
          scope.textContent = app.cloakEligibility?.installable ? 'Can add a provider' : 'Existing providers only. Add new providers in ' + app.name + ' first.';
          use.title += '. ' + scope.textContent;
          actions.append(use);
        }
        const technical = document.createElement('details');
        technical.className = 'deck-technical';
        technical.open = state.acTechnicalOpen.has(app.id);
        technical.addEventListener('toggle', () => {
          if (!technical.isConnected) return;
          if (technical.open) state.acTechnicalOpen.add(app.id);
          else state.acTechnicalOpen.delete(app.id);
        });
        const technicalSummary = document.createElement('summary');
        technicalSummary.id = 'ac-technical-summary';
        const providerText = discoveryDetails(app);
        technicalSummary.textContent = 'Detail';
        const excluded = document.createElement('pre');
        excluded.textContent = deck.technicalDetails;
        const providerDetails = document.createElement('pre');
        providerDetails.id = 'ac-deep-provider-details';
        providerDetails.className = 'deck-provider-details';
        providerDetails.textContent = providerText;
        providerDetails.hidden = !providerText;
        technical.append(technicalSummary, excluded, providerDetails);
        const dock = document.createElement('div');
        dock.className = 'deck-dock';
        const paths = app.missing ? [] : (app.configs || []).map(c => c.path || c.file || c.rel).filter(Boolean);
        if (paths.length) technical.append(mkBtn('Copy paths', 'btn-oled small', () => acCopyText(paths.join('\n'))));
        dock.append(technical);
        if (acFacts(app).keys.some(isRealKey)) {
          const view = mkBtn(facts.exposed ? 'Review keys ↗' : 'View in Vault ↗', 'deck-vault', () => acViewVault(app, facts.exposed > 0));
          view.id = 'ac-view-vault';
          dock.append(view);
        }
        deckEl.append(dock);
      }
    }
  }

  return {
    renderAppConnect, updateDiscoveryBadge, ignoredKeys,
  };
};

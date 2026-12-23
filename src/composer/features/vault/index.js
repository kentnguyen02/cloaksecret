'use strict';

const createComposerVaultTable = ({
  $, state, authHeaders, api, escSelector, survivesRebuild, acFacts, askConfirm, ignoredKeys, discardActionPanel,
  reconcileActionRows, unassignedCreds, updateActionButtons, clearInlineRevealTimers, keyRow, appRow, infoRow,
  renderUnassigned, loadMatrix, clearDeleteArming, toast, statusGroup, isRealKey, showTab,
  playUiMotion, reducedMotion, loadRequests,
}) => {
  // ---------------------------------------------------------------- dashboard: Vault

  // Owner-ratified merged app table (P3): one app-pivot table where every installed AI
  // tool's keys live. Vault keys not found in any scanned app ("Unassigned keys") live on
  // their own tab (owner spec 2026-11-07). The scan never exposes raw values: masks and
  // references only. Status set: raw | raw copy | stale ref | cloaked | mismatch-ref-url |
  // mismatch-raw-proxy (drift, build contract §5).

  // ---- render ----------------------------------------------------------------------------

  function removeFromApp(app, slot) {
    const name = state.scan.apps.find(a => a.id === app)?.name || app;
    const target = slot.providerName || slot.provider || slot.context;
    askConfirm('Delete the ' + target + ' key from ' + name +
      '? This removes the key from this app only. Saved Vault keys and other apps are unchanged.', async () => {
      try {
        const { keyId, file, context, targetId } = slot;
        const res = await api('/admin/apps/remove-provider', {
          method: 'POST', headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify({ app, keyId, file, context, targetId, deleteKey: true }),
        });
        if (res.ok) toast('Key deleted from ' + name + '. Saved Vault keys are unchanged.', 'ok');
        else toast('Could not verify deletion in ' + name + '. Check the key and rescan. ' + (res.body?.error || ''), 'warn');
      } catch { toast('Connection lost. Rescan to check the key.', 'warn'); }
      await loadMatrix({ force: true });
    });
  }

  function confirmedKey(key) {
    return key.status === 'cloaked' && !key.disconnected && !!state.scan?.connectedBindings?.[key.bindingId];
  }

  function ignoreId(app, key) {
    return JSON.stringify([app, key.slotId || key.file, key.context, key.kind === 'ref' ? key.reference : key.keyId]);
  }

  function isIgnored(app, key) {
    return !confirmedKey(key) && ignoredKeys.has(ignoreId(app, key));
  }

  function renderMatrix() {
    clearInlineRevealTimers();
    const tbody = $('dash-body');
    const thead = $('dash-thead');
    const rows = [];
    const apps = (state.scan && state.scan.apps) || [];
    const byId = new Map((state.creds || []).map(c => [c.id, c]));
    state.unassigned = unassignedCreds();

    // Owner pic 2026-11-08: no summary line under the title, the KPI tiles carry the
    // counts, and the toolbar carries the actions. (The old summary + Manage row is gone.)
    updateActionButtons();

    const hasApps = apps.length > 0;
    thead.classList.toggle('hidden', !hasApps);

    if (state.scanError) {
      rows.push(infoRow('dash-error-row',
        `App scan failed (${state.scanError}) — ${state.scan ? 'showing last successful scan.' :
          'unassigned keys are still listed on the Unassigned tab.'}`, 6));
    } else if (!hasApps) {
      rows.push(infoRow('dash-zero', 'No AI apps found yet — cloak your first key on Home.', 6));
    }
    // no filter pill anywhere, the pressed tile IS the filter
    // indicator; clicking the active tile again clears.

    // NO auto-open, not even for drift. The old render-loop rule
    // re-opened any drifted app on every rebuild AND after every reload — StepCode was the
    // only app with a standing drift row, so only it resurrected. Drift keeps its standing
    // signals: the (i) icon, the 'out of sync' chip and the header count. The chevron opens.
    for (const app of apps) {
      rows.push(appRow(app));
      for (const key of acFacts(app).keys) {
        const id = ignoreId(app.id, key);
        if (confirmedKey(key) && ignoredKeys.has(id)) ignoredKeys.toggle(id);
        if (!isIgnored(app.id, key)) rows.push(keyRow(key, app, byId));
      }
    }
    reconcileActionRows(tbody, rows);
    applyVaultFilter();
    renderUnassigned();
  }

  function vaultFilterLabel(group) {
    return { raw: 'exposed', cloaked: 'protected', stale: 'missing', drift: 'out-of-sync' }[group] || group;
  }

  function announceFilter() {
    const el = $('filter-announcer');
    const tbody = $('dash-body');
    if (!el || !tbody) return;
    const visible = tbody.querySelectorAll('.dash-row:not(.filtered-out)').length;
    const text = state.filter
      ? `Filter ${vaultFilterLabel(state.filter)}: ${visible} key row${visible === 1 ? '' : 's'} shown.`
      : 'Showing all key rows.';
    if (el.textContent !== text) el.textContent = text;
  }

  // C1 (owner bug 2026-12-02): the deck rebuilds every few seconds while the service
  // churns, and a rebuild replaces every row node, the open ⋯ menu died with its row.
  // Runs at the end of both rebuild paths (renderMatrix ends in renderUnassigned).
  // A rebuild also wipes the two-step Delete arming with its dead row: the fresh menu
  // must never inherit an armed confirm (a first click that deletes immediately).
  function restoreKebab() {
    clearDeleteArming();
    if (!state.openKebab) return;
    const present = Array.from(document.querySelectorAll('[data-kebab-id]'))
      .map(w => w.dataset.kebabId);
    const restoreId = survivesRebuild(state.openKebab, present);
    state.openKebab = restoreId;
    if (!restoreId) return;
    document.querySelectorAll('.k-menu.show').forEach(m => m.classList.remove('show'));
    document.querySelectorAll('.menu-open').forEach(r => r.classList.remove('menu-open'));
    const wrap = document.querySelector('[data-kebab-id="' + escSelector(restoreId) + '"]');
    if (!wrap) return;
    const owner = wrap.closest('tr');
    if (!owner || owner.hidden || owner.inert || owner.classList.contains('filtered-out')) {
      state.openKebab = null;
      return;
    }
    wrap.querySelector('.k-menu')?.classList.add('show');
    wrap.querySelector('.kebab')?.setAttribute('aria-expanded', 'true');
    wrap.classList.add('menu-open');
  }

  function syncFilteredRow(row, visible) {
    if (!row) return;
    const extra = row.nextElementSibling;
    if (!visible && extra?.classList.contains('dash-extra')) discardActionPanel(extra);
    if (visible) return;
    for (const wrap of Array.from(row.querySelectorAll?.('[data-kebab-id]') || [])) {
      wrap.querySelector('.k-menu')?.classList.remove('show');
      wrap.classList.remove('menu-open');
      wrap.querySelector('.kebab')?.setAttribute('aria-expanded', 'false');
      if (state.openKebab === wrap.dataset.kebabId) state.openKebab = null;
    }
  }

  // ---- vault stat filters ----------------------------------------------------------------

  function applyVaultFilter() {
    const appsById = new Map(((state.scan && state.scan.apps) || []).map(app => [app.id, app]));
    const body = $('dash-body');
    for (const row of body.querySelectorAll('.dash-detail[data-key-id]')) {
      const visible = !state.filter || statusGroup(row.providerSlot) === state.filter;
      row.classList.toggle('filtered-out', !visible);
      syncFilteredRow(row, visible && row.classList.contains('open'));
    }
    for (const row of body.querySelectorAll('.dash-app[data-app]')) {
      const app = appsById.get(row.dataset.app);
      const hasMatch = !state.filter || (app && acFacts(app).keys.some(key =>
        isRealKey(key) && statusGroup(key) === state.filter));
      row.classList.toggle('filtered-out', !hasMatch);
    }
    let empty = body.querySelector('[data-filter-empty]');
    const hasVisible = body.querySelector('.dash-row:not(.filtered-out)') || body.querySelector('.dash-app:not(.filtered-out)');
    if (state.filter && !hasVisible && appsById.size) {
      if (!empty) {
        empty = infoRow('dash-zero', '', 6);
        empty.dataset.filterEmpty = 'true';
        body.appendChild(empty);
      }
      empty.firstElementChild.textContent = `No ${vaultFilterLabel(state.filter)} keys found in this scan. Select Show all keys to clear the filter.`;
    } else if (empty) empty.remove();
    announceFilter();
  }

  function setFilter(group) {
    state.filter = (state.filter === group) ? null : group;
    document.querySelectorAll('.stat[data-filter]').forEach((el) => {
      if (el.dataset.filter === 'unassigned') return; // jump tile, not a filter toggle
      el.setAttribute('aria-pressed', String(el.dataset.filter === state.filter));
    });
    applyVaultFilter();
    // The clear affordance names itself.
    const clear = $('btn-filter-clear');
    if (clear) clear.setAttribute('aria-label', state.filter
      ? `Show all keys and clear the ${vaultFilterLabel(state.filter)} filter` : 'Show all keys');
  }

  function bindVaultFilters() {
    document.querySelectorAll('.stat[data-filter]').forEach((el) => {
      el.addEventListener('click', () => {
        const f = el.dataset.filter;
        if (f === 'unassigned') { showTab('unassigned'); return; }
        // no filter pill, clicking the ACTIVE tile again clears.
        setFilter(state.filter === f ? null : f);
        if ($('tab-vault').classList.contains('hidden')) showTab('vault');
      });
    });

    // the stat cards are filters, but nothing told you, a small
    // "filter this" hint rides next to the cursor while hovering any stat card.
    const statHint = $('stat-hint');
    document.addEventListener('mousemove', (e) => {
      const card = e.target.closest ? e.target.closest('.stat[data-filter]') : null;
      if (card) {
        statHint.hidden = false;
        statHint.style.left = `${e.clientX + 14}px`;
        statHint.style.top = `${e.clientY + 18}px`;
      } else {
        statHint.hidden = true;
      }
    });

    // the reveal hotspots (Vault blank cells, Unassigned Key column) get
    // the same cursor-riding affordance the stat cards have, "click to reveal" follows the
    // cursor so the hidden interaction is visible before the first click.
    const revealHint = $('reveal-hint');
    document.addEventListener('mousemove', (e) => {
      const spot = e.target.closest ? e.target.closest('.revealable') : null;
      if (spot) {
        revealHint.hidden = false;
        revealHint.style.left = `${e.clientX + 14}px`;
        revealHint.style.top = `${e.clientY + 18}px`;
      } else {
        revealHint.hidden = true;
      }
    });
  }

  function animateTableLayout(table, mutate) {
    const selector = 'thead th, .dash-app > td, .dash-detail.open .detail-inner > *, .unassigned .detail-inner > *';
    const before = new Map(Array.from(table.querySelectorAll(selector))
      .filter(el => el.getClientRects().length)
      .map(el => [el, el.getBoundingClientRect()]));
    mutate();
    if (reducedMotion()) return;
    const after = Array.from(table.querySelectorAll(selector)).filter(el => el.getClientRects().length);
    for (const el of after) {
      const rect = before.get(el);
      if (!rect) {
        playUiMotion(el, [{ opacity: 0 }, { opacity: 1 }], 155);
        continue;
      }
      if (!el.isConnected) continue;
      const next = el.getBoundingClientRect();
      const dx = rect.left - next.left;
      const dy = rect.top - next.top;
      if (Math.abs(dx) + Math.abs(dy) < 1) continue;
      playUiMotion(el, [
        { transform: `translate(${dx}px, ${dy}px)` },
        { transform: 'translate(0, 0)' },
      ], 190);
    }
  }

  // ---- usage column toggle (owner spec 2026-11-09) ----------------------------------------
  // The usage COLUMN is hidden by default; one sign per table expands the table to
  // reveal it (the grid templates re-ratio so header and content stay aligned).
  function bindUsageToggle(btnId, tableId) {
    const btn = $(btnId);
    const table = $(tableId);
    if (!btn || !table) return;
    btn.addEventListener('click', () => {
      const show = !table.classList.contains('show-usage');
      animateTableLayout(table, () => table.classList.toggle('show-usage', show));
      btn.setAttribute('aria-pressed', String(show));
      btn.textContent = (tableId === 'dash-table' ? 'Requests' : 'Usage') + (show ? ' ▾' : ' ▸');
      if (show && tableId === 'dash-table') void loadRequests();
    });
  }
  function bindVaultUsage() {
    // "Show all" (Vault toolbar, owner pic 2026-11-08): clears the active stat filter.
    $('btn-filter-clear').addEventListener('click', () => setFilter(state.filter));

    bindUsageToggle('btn-toggle-usage', 'dash-table');
    bindUsageToggle('btn-toggle-usage-unassigned', 'unassigned-table');
  }

  function bindVaultMenuDismiss() {
    document.addEventListener('click', () => {
      document.querySelectorAll('.k-menu.show').forEach(m => {
        m.classList.remove('show');
        m.parentElement?.querySelector('.kebab')?.setAttribute('aria-expanded', 'false');
      });
      document.querySelectorAll('.menu-open').forEach(r => r.classList.remove('menu-open'));
      state.openKebab = null;
    });
  }

  return {
    confirmedKey, ignoreId, isIgnored, removeFromApp, renderMatrix, setFilter, syncFilteredRow, restoreKebab,
    bindVaultFilters, bindVaultUsage, bindVaultMenuDismiss,
  };
};

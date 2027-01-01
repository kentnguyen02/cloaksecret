'use strict';

const createComposerVaultRows = ({
  $, state, uiMotions, reducedMotion, authHeaders, api, escSelector, mkBtn, keyTagOf, DRIFT_STATUSES, STATUS_MAP, statusGroup,
  GROUP_WORDS, isRealKey, acGlyphEl, acFacts, askConfirm, ignoredKeys, acDisconnect, appNameOf, keyAction,
  connectionHealth, renderConn, runConnectionTest, resetInlineReveals, revealInline, startRefresh, deleteCredential,
  startPair, startDiscovery, removeFromApp, confirmedKey, ignoreId, isIgnored, renderMatrix, syncFilteredRow,
  runCloakAll, fixClick, startFixEditor, toast, openHistoryReceipt,
}) => {
  const CHEVRON_SVG = '<svg viewBox="0 0 8 12" aria-hidden="true"><path d="M2 1l4 5-4 5"/></svg>';

  function copyReference(ref) {
    if (!ref) { toast('Nothing to copy yet — this key is not vaulted.', 'warn'); return; }
    navigator.clipboard.writeText(ref).then(
      () => toast('Reference copied — paste it into any app with the proxy base URL.', 'ok'),
      () => toast('Could not copy — select the reference text manually.', 'warn'),
    );
  }

  function docButton(label) {
    const b = mkBtn(label, 'doc-link', () => { window.location.href = '/docs/how-it-works.html#drift'; },
      'Open the CredLoop docs on URL drift');
    return b;
  }

  // Drift notice (owner spec 2026-11-14): an (i) ICON under the errored key's row, no
  // standing words; the notice (with [doc]) appears while the cursor is on the (i).
  function driftNote() {
    const wrap = document.createElement('span');
    wrap.className = 'drift-i';
    wrap.tabIndex = 0;
    const dot = document.createElement('span');
    dot.className = 'drift-i-dot';
    dot.textContent = '(i)';
    const pop = document.createElement('span');
    pop.className = 'drift-i-pop';
    pop.appendChild(document.createTextNode('The key and endpoint do not match. Use Repair to check the route. See '));
    pop.appendChild(docButton('[doc]'));
    pop.appendChild(document.createTextNode(' for repair instructions.'));
    wrap.appendChild(dot);
    wrap.appendChild(pop);
    return wrap;
  }

  // ---- row builders ---------------------------------------------------------------------

  function coverageFacts(keys) {
    return {
      protected: keys.filter(k => !k.disconnected && k.status === 'cloaked').length,
      exposed: keys.filter(k => !k.disconnected && ['raw', 'raw copy'].includes(k.status)).length,
      paused: keys.filter(k => k.disconnected).length,
    };
  }

  function requestCounts(events) {
    const counts = new Map();
    const today = new Date().setHours(0, 0, 0, 0);
    const week = new Date(today);
    week.setDate(week.getDate() - 6);
    for (const { req: q, ts, id } of events) {
      if (!q?.bindingId || !q.bindingAppId || q.probe || !['success', 'fail'].includes(q.outcome)) continue;
      if (q.caller?.state === 'verified' && q.caller.appId !== q.bindingAppId) continue;
      const at = Date.parse(ts);
      if (!Number.isFinite(at)) continue;
      const key = q.bindingAppId;
      const n = counts.get(key) || { total: 0, today: 0, week: 0, failed: 0, last: 0 };
      n.total++;
      if (at >= today) n.today++;
      if (at >= week) n.week++;
      if (q.outcome === 'fail') n.failed++;
      if (at > n.last) { n.last = at; n.id = id; }
      counts.set(key, n);
    }
    return counts;
  }

  async function loadRequests() {
    const seq = state.requestSeq = (state.requestSeq || 0) + 1;
    try {
      const { ok, body } = await api('/admin/history?type=connections&all=1&limit=1000', { headers: authHeaders() });
      if (seq !== state.requestSeq) return;
      if (!ok || !Array.isArray(body?.events)) throw new Error();
      state.requestStats = requestCounts(body.events);
      state.requestScope = body.nextCursor ? 'Latest 1,000 connections' : 'Retained History';
    } catch {
      if (seq !== state.requestSeq) return;
      state.requestStats = null;
      toast('Request activity unavailable. Reopen Requests to retry.', 'warn');
    }
    for (const row of document.querySelectorAll('#dash-body .dash-app')) renderRequests(row.lastElementChild, row.dataset.app);
  }

  function renderRequests(cell, appId) {
    const n = state.requestStats?.get(appId);
    cell.replaceChildren();
    cell.title = n ? state.requestScope + ' · Requests routed through app bindings' : 'No confirmed request data';
    if (!n) { cell.textContent = '—'; return; }
    const panel = document.createElement('div');
    panel.className = 'request-card';
    panel.popover = 'auto';
    const button = mkBtn(n.total.toLocaleString('en-US'), 'secondary small', () => {
      if (panel.matches(':popover-open')) return panel.hidePopover();
      panel.showPopover();
      const r = button.getBoundingClientRect();
      panel.style.left = Math.max(6, r.right - panel.offsetWidth) + 'px';
      panel.style.top = Math.max(6, Math.min(r.bottom + 5, innerHeight - panel.offsetHeight - 6)) + 'px';
    });
    const title = document.createElement('strong');
    button.setAttribute('aria-label', n.total + ' requests for ' + appId + ' · ' + state.requestScope);
    title.textContent = 'Request activity';
    const scope = document.createElement('small');
    scope.textContent = state.requestScope + ' · App bindings only';
    panel.append(title, scope);
    for (const [label, value] of [['Today', n.today], ['Last 7 days', n.week], ['Total', n.total], ['Successful', n.total - n.failed], ['Failed', n.failed], ['Last request', new Date(n.last).toLocaleString()]]) {
      const row = document.createElement('div');
      const count = document.createElement('b');
      count.textContent = value.toLocaleString('en-US');
      row.append(label, count);
      panel.append(row);
    }
    panel.append(mkBtn('View activity ↗', 'secondary small', () => { panel.hidePopover(); void openHistoryReceipt(n.id); }));
    cell.append(button, panel);
  }

  function bindKebabKeyboard(menu, kebab, doc, closeMenu) {
    const items = () => Array.from(menu.querySelectorAll('[role="menuitem"]')).filter(item => !item.disabled);
    kebab.addEventListener('keydown', event => {
      if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
      event.preventDefault();
      if (!menu.classList.contains('show')) kebab.click();
      const choices = items();
      (event.key === 'ArrowUp' ? choices.at(-1) : choices[0])?.focus();
    });
    menu.addEventListener('keydown', event => {
      const choices = items();
      if (event.key === 'Escape') {
        event.preventDefault();
        closeMenu();
        kebab.focus();
        return;
      }
      if (!choices.length) return;
      const current = choices.indexOf(doc.activeElement);
      let next = null;
      if (event.key === 'ArrowDown') next = (current + 1 + choices.length) % choices.length;
      else if (event.key === 'ArrowUp') next = (current - 1 + choices.length) % choices.length;
      else if (event.key === 'Home') next = 0;
      else if (event.key === 'End') next = choices.length - 1;
      if (next === null) return;
      event.preventDefault();
      choices[next].focus();
    });
  }

  function kebabMenu(row, cred, opts) {
    const { connSlot, rotate, id } = opts || {};
    const wrap = document.createElement('div');
    // Open-state identity (owner bug 2026-12-02): the deck rebuilds every few seconds
    // while the service churns, and the rebuild used to destroy the open menu with its
    // row. The id lets restoreKebab() re-open the menu on the rebuilt row.
    if (id) wrap.dataset.kebabId = String(id);
    const kebab = mkBtn('⋯', 'secondary small kebab', null, 'More actions');
    kebab.setAttribute('aria-label', 'More actions for this key');
    kebab.setAttribute('aria-haspopup', 'menu');
    kebab.setAttribute('aria-expanded', 'false');
    const menu = document.createElement('div');
    menu.className = 'k-menu';
    menu.setAttribute('role', 'menu');
    menu.setAttribute('aria-label', 'Key actions');
    const closeMenu = () => {
      if (menu.contains(document.activeElement)) kebab.focus({ preventScroll: true });
      menu.classList.remove('show');
      wrap.classList.remove('menu-open');
      kebab.setAttribute('aria-expanded', 'false');
      if (id && state.openKebab === id) state.openKebab = null;
    };
    const addMenuItem = (label, fn, danger) => {
      const b = document.createElement('button');
      b.type = 'button';
      b.setAttribute('role', 'menuitem');
      b.textContent = label;
      if (danger) b.className = 'danger delete';
      b.addEventListener('click', () => {
        if (!danger) closeMenu();
        if (fn) fn(); // null fn = an info item (no action)
      });
      menu.appendChild(b);
    };
    const slot = row.providerSlot;
    const app = slot && state.scan.apps.find(a => a.id === row.dataset.app);
    if (slot) {
      addMenuItem('Connection health', () => {
        const lines = connectionHealth(slot, !!cred, state.conn.get(slot.targetId), state.scan?.connectedBindings);
        askConfirm([app.name + ' · Connection health', ...lines].join('\n'), () => void runConnectionTest(cred, connSlot));
        $('btn-ac-cancel').textContent = 'Close';
        $('btn-ac-confirm').hidden = !cred || !!slot.disconnected;
        $('btn-ac-confirm').textContent = 'Test connection';
      });
      if (!confirmedKey(slot)) addMenuItem('Ignore this key', () => {
        if (confirmedKey(slot)) return;
        ignoredKeys.toggle(ignoreId(app.id, slot));
        renderMatrix();
        toast('Key ignored in ' + app.name + '. Exposed keys still count.', 'ok');
      });
      if (slot.status === 'cloaked' && !slot.disconnected) {
        addMenuItem('Key disconnect', () => {
          const message = slot.origin === 'consumer' || !slot.bindingId
            ? 'Restore the original key and endpoint in this app. You can reconnect later.'
            : 'Pause this connection and keep the key and endpoint in Vault.';
          askConfirm('Disconnect ' + (slot.providerName || slot.provider || 'this key') + ' in ' + app.name + '? ' + message,
            () => acDisconnect(app, [slot]));
        });
      }
    }
    if (cred) {
      if (!slot?.disconnected) addMenuItem('Test connection', () => void runConnectionTest(cred, connSlot));
      if (rotate && (!slot || slot.canRotateBinding || (!slot.bindingId && slot.canEditCredential))) {
        addMenuItem('Rotate key', () => void startRefresh(cred, row));
      }
      if (!slot || slot.canEditCredential) {
        if (!rotate) addMenuItem('Pair vendor URL', () => void startPair(cred, row));
        addMenuItem('Model discovery', () => void startDiscovery(cred, row));
      }
      if (cred.upstream?.baseUrl) addMenuItem('Real base url: ' + cred.upstream.baseUrl, null);
    }
    if (slot) {
      addMenuItem('Delete', () => {
        closeMenu();
        removeFromApp(app.id, slot);
      }, true);
    } else if (cred) {
      addMenuItem('Delete', () => {
        askConfirm('Delete this unassigned key from Vault? Its references will stop working.', () => void deleteCredential(cred.id, row));
      }, true);
    }
    kebab.addEventListener('click', (e) => {
      e.stopPropagation();
      const wasOpen = menu.classList.contains('show');
      document.querySelectorAll('.k-menu.show').forEach(m => {
        m.classList.remove('show');
        m.parentElement?.classList.remove('menu-open');
        m.parentElement?.querySelector('.kebab')?.setAttribute('aria-expanded', 'false');
      });
      document.querySelectorAll('.menu-open').forEach(r => r.classList.remove('menu-open'));
      menu.classList.toggle('show', !wasOpen);
      wrap.classList.toggle('menu-open', !wasOpen);
      kebab.setAttribute('aria-expanded', String(!wasOpen));
      state.openKebab = wasOpen ? null : (id || null);
    });
    menu.addEventListener('click', (e) => e.stopPropagation());
    menu.addEventListener('focusout', () => {
      setTimeout(() => { if (!wrap.contains(document.activeElement)) closeMenu(); }, 0);
    });
    bindKebabKeyboard(menu, kebab, document, closeMenu);
    wrap.append(kebab, menu);
    return wrap;
  }

  // Usage lane: joined from the credentials list by reference. "N× used" only when the
  // proxy has actually routed requests; raw keys (never vaulted) also read "never used".
  // Owner spec 2026-11-09: usage is a COLUMN, hidden by default, the table-level
  // "Usage ▸" toggle expands the table to reveal it (no per-row buttons).
  function appendUsage(el, cred) {
    const used = cred && cred.usage && cred.usage.count > 0 ? cred.usage.count : 0;
    if (used > 0) {
      const b = document.createElement('b');
      b.textContent = `${used}×`;
      el.append(b, ' used');
    } else {
      el.textContent = 'never used';
    }
  }

  // Owner spec 2026-11-14: the provider id = the URL part before /v1, scheme stripped,
  // https://api.novita.ai/v1 -> api.novita.ai · https://openrouter.ai/api/v1 -> openrouter.ai/api
  function providerIdFromUrl(url) {
    if (!url) return null;
    try {
      const u = new URL(url);
      const path = (u.pathname || '').replace(/\/+$/, '');
      const stem = /\/v\d+$/.test(path) ? path.slice(0, path.lastIndexOf('/')) : path;
      const id = u.host + (stem && stem !== '/' ? stem : '');
      return id.replace(/\/+$/, '') || null;
    } catch { return null; }
  }

  function bindProviderToggle(element, keyId, providerName, providerId, render) {
    const sync = () => {
      render();
      element.setAttribute('role', 'button');
      element.tabIndex = 0;
      element.setAttribute('aria-pressed', String(state.provIdShown.has(keyId)));
      element.setAttribute('aria-label', `Toggle between ${providerName} and ${providerId}`);
    };
    const toggle = () => {
      if (state.provIdShown.has(keyId)) state.provIdShown.delete(keyId);
      else state.provIdShown.add(keyId);
      sync();
    };
    element.addEventListener('click', toggle);
    element.addEventListener('keydown', event => {
      if (event.key !== 'Enter' && event.key !== ' ') return;
      event.preventDefault();
      toggle();
    });
    sync();
  }

  // A key counts as registered (owner rule 2026-11-30) only when its CURRENT base url is
  // already the local Cloak proxy, the localhost base url cloaked keys point at. A raw
  // key whose provider happens to run on localhost (a local gateway) does not count.
  function isLocalProxyUrl(u) {
    return typeof u === 'string' && /^https?:\/\/(127\.0\.0\.1|localhost)(:\d+)?\/proxy\//.test(u);
  }

  function keyRow(k, app, byId) {
    const tr = document.createElement('tr');
    tr.className = 'dash-row dash-detail' + (state.openApps.has(app.id) ? ' open' : '');
    tr.dataset.app = app.id;
    tr.dataset.keyId = k.keyId;
    tr.providerSlot = k;
    const group = statusGroup(k);
    if (state.filter && state.filter !== group) tr.classList.add('filtered-out');

    const td = document.createElement('td');
    td.colSpan = 6;
    const inner = document.createElement('div');
    inner.className = 'detail-inner';

    const keyCell = document.createElement('div');
    keyCell.className = 'key-cell';
    const mask = document.createElement('b');
    mask.textContent = k.mask || '(unknown)';
    keyCell.appendChild(mask);
    keyCell.title = k.reference
      ? `CredLoop reference: ${k.reference}`
      : k.source === 'service' ? 'Active key in the local service' : 'Raw key found in this app\'s config';
    if (k.provenance) {
      const prov = document.createElement('div');
      prov.className = 'prov';
      prov.textContent = k.provenance;
      keyCell.appendChild(prov);
    }
    if (k.credentialId && k.capabilities?.reveal !== false && k.status !== 'stale ref') {
      mask.dataset.revealCred = k.targetId || k.keyId;
      mask.dataset.keyTag = mask.textContent;
      const toggle = mkBtn('Reveal key', 'reveal-slot', () =>
        void revealInline({ id: k.credentialId }, mask, mask.dataset.keyTag));
      keyCell.append(toggle);
    }
    inner.appendChild(keyCell);

    // Lane 3: provider chip, the app's own provider NAME when the config declares one
    // (yaml provider block / json provider path, surfaced by the scan as providerName);
    // click toggles to the URL-derived provider id (everything before /v1), click again
    // toggles back (owner spec 2026-11-14). A key with neither shows a dash.
    const provCol = document.createElement('div');
    provCol.className = 'prov-col';
    const pchip = document.createElement('span');
    pchip.className = 'pchip';
    // The id: from the REAL vendor url (before /v1) when the config carries one, NEVER
    // from a localhost/proxy url (owner correction 2026-11-14: the localhost url is not a
    // provider id); when the config only points at the proxy, the config's own provider id
    // (the yaml block key).
    const urlId = providerIdFromUrl(k.baseUrl);
    const urlIdReal = urlId && !/^(127\.|localhost|::1|\[::1\])/i.test(urlId) ? urlId : null;
    const providerId = k.builtinId || (k.provider && urlIdReal ? urlIdReal : null) || k.providerBlock || null;
    const providerName = k.providerName || k.provider || null;
    const renderProvChip = () => {
      const shown = state.provIdShown.has(k.keyId) && providerId ? providerId : providerName;
      pchip.textContent = shown || '—';
      pchip.classList.toggle('pchip-muted', !shown);
    };
    if (providerName && providerId) {
      pchip.classList.add('pchip-toggle');
      pchip.title = 'click to switch between the provider name and its id';
      bindProviderToggle(pchip, k.keyId, providerName, providerId, renderProvChip);
    } else {
      renderProvChip();
      if (k.baseUrl) pchip.title = k.baseUrl;
    }
    provCol.appendChild(pchip);
    if (k.builtinId) {
      const badge = document.createElement('span');
      badge.className = 'shared';
      badge.textContent = 'Built-in';
      provCol.appendChild(badge);
    }
    if (Array.isArray(k.sharedWith) && k.sharedWith.length) {
      const sh = document.createElement('span');
      sh.className = 'shared';
      sh.textContent = 'also in ' + k.sharedWith.map(appNameOf).join(', ');
      provCol.appendChild(sh);
    }
    inner.prepend(provCol);

    // Lane 4: Base Url, the PROVIDER's base url for this key (owner spec 2026-11-14,
    // pairing). The vault's upstream binding is the original endpoint; the
    // config's localhost rewrite after cloak is state, shown as the "via Cloak" chip.
    const urlLane = document.createElement('div');
    urlLane.className = 'url-cell';
    // Owner rule (original build, restated 2026-11-30): this column shows the config's
    // CURRENT base url - the localhost proxy once the key is cloaked ("it becomes the base
    // url of my localhost"). A not-yet-cloaked key keeps the provider's real url, in RED.
    // Paused connections show the saved endpoint.
    const cred = k.credentialId ? (byId.get(k.credentialId) || { id: k.credentialId }) : null;
    const endpoint = k.disconnected && cred?.upstream?.baseUrl || k.baseUrl;
    const kRaw = k.kind === 'raw';
    if (endpoint) {
      const u = document.createElement('span');
      u.className = kRaw ? 'u-proxy raw' : 'u-proxy';
      u.textContent = endpoint;
      u.title = endpoint;
      urlLane.appendChild(u);
    } else {
      const none = document.createElement('span');
      none.className = 'none';
      none.textContent = 'no base URL registered';
      urlLane.appendChild(none);
    }
    inner.appendChild(urlLane);

    // Lane 5: status + actions (owner spec 2026-11-09). The status words
    // ("not tested"/"tested") sit above the row's actions.
    const statusCell = document.createElement('div');
    statusCell.className = 'status-lane';
    const statusLine = document.createElement('div');
    statusLine.className = 'status-line';
    const connSlot = document.createElement('div');
    connSlot.className = 'conn-slot';

    if (k.disconnected) connSlot.textContent = 'Disconnected';
    else {
      connSlot.dataset.targetId = k.targetId;
      connSlot.dataset.credentialId = k.targetId;
      renderConn(connSlot, k);
    }
    if (!k.disconnected && state.fixMsg.has(k.targetId)) {
      const fixLine = document.createElement('div');
      fixLine.className = 'test-hint fix-line';
      fixLine.textContent = state.fixMsg.get(k.targetId);
      connSlot.appendChild(fixLine);
    }
    statusLine.appendChild(connSlot);
    statusCell.appendChild(statusLine);
    // Lane 5 (header order): Status sits BEFORE Usage, the key rows
    // used to append Usage first and sat one column off the header (owner caught it live).
    inner.appendChild(statusCell);
    for (const [el, label] of [[provCol, 'Provider'], [keyCell, 'Credential'], [urlLane, 'Endpoint'], [statusCell, 'Connection & actions']]) {
      el.dataset.label = label;
    }

    const actions = document.createElement('div');
    actions.className = 'k-actions';
    if (k.kind === 'ref' && k.reference && k.status !== 'stale ref' && !k.disconnected) {
      actions.appendChild(mkBtn('Copy', 'secondary small', () => copyReference(k.reference), 'Copy the reference only'));
    }
    const action = keyAction(app.id, k);
    if (action === 'reconnect') {
      actions.appendChild(mkBtn('Reconnect', 'primary small', () => acDisconnect(app, [k], true)));
    } else if (action === 'cloak') {
      actions.appendChild(mkBtn('Cloak key', 'primary small', () => void runCloakAll([k.targetId])));
    } else if (action === 'endpoint') {
      actions.appendChild(mkBtn('Add endpoint', 'primary small', () => startFixEditor(k, tr, connSlot)));
    } else if (action === 'repair') {
      actions.appendChild(mkBtn('Repair', 'primary small', () => fixClick(k, tr, connSlot),
        'Restore this key and endpoint in ' + app.name));
    } else if (action === 'manual') {
      actions.appendChild(mkBtn('Could not change settings ⓘ', 'secondary small', () => fixClick(k, tr, connSlot),
        'See how to restore this key'));
    }
    actions.appendChild(kebabMenu(tr, cred, { connSlot, rotate: cred?.routing === 'proxy', id: 'slot:' + k.targetId }));
    statusCell.appendChild(actions);
    // The (i) icon sits under the errored key's actions (owner spec 2026-11-14: icon only;
    // the words appear on hover over the (i)).
    if (DRIFT_STATUSES.has(k.status)) statusCell.appendChild(driftNote());

    td.appendChild(inner);
    tr.appendChild(td);
    return tr;
  }

  function setVaultAppOpen(appId, open) {
    if (!open) resetInlineReveals();
    if (open) state.openApps.add(appId); else state.openApps.delete(appId);
    const appRow = Array.from(document.querySelectorAll('#dash-body .dash-app'))
      .find(row => row.dataset.app === appId);
    appRow?.classList.toggle('open', open);
    appRow?.querySelectorAll('[aria-expanded]').forEach(el => el.setAttribute('aria-expanded', String(open)));
    const detailRows = document.querySelectorAll('#dash-body .dash-detail[data-app="' + escSelector(appId) + '"]');
    for (const row of detailRows) {
      const inner = row.querySelector('.detail-inner');
      if (row.classList.contains('filtered-out') || !inner) {
        row.classList.toggle('open', open);
        syncFilteredRow(row, open && !row.classList.contains('filtered-out'));
        continue;
      }
      const previous = uiMotions.get(inner);
      const fromOpacity = previous ? getComputedStyle(inner).opacity : (open ? '0' : '1');
      previous?.cancel();
      uiMotions.delete(inner);
      if (open) row.classList.add('open');
      syncFilteredRow(row, open && !row.classList.contains('filtered-out'));
      if (reducedMotion() || typeof inner.animate !== 'function') {
        if (!open) row.classList.remove('open');
        continue;
      }
      const motion = inner.animate([
        { opacity: fromOpacity, transform: open ? 'translateY(-3px)' : 'translateY(0)' },
        { opacity: open ? 1 : 0, transform: open ? 'translateY(0)' : 'translateY(-3px)' },
      ], { duration: 170, easing: 'cubic-bezier(.22, 1, .36, 1)' });
      uiMotions.set(inner, motion);
      motion.finished.then(() => {
        if (uiMotions.get(inner) !== motion) return;
        uiMotions.delete(inner);
        motion.cancel();
        if (!state.openApps.has(appId)) row.classList.remove('open');
      }).catch(() => {});
    }
  }

  const changingLocks = new Set();
  state.lockedApps = [];

  function lockButton(app) {
    const id = app.id;
    const label = app.name || id;
    if (state.scan?.lockedConsumers) state.lockedApps = state.scan.lockedConsumers;
    const button = mkBtn('', 'consumer-lock', async event => {
      event.stopPropagation();
      if (changingLocks.has(id)) return;
      changingLocks.add(id);
      paint(button);
      const action = state.lockedApps.includes(id) ? 'unlock' : 'lock';
      try {
        const path = '/admin/consumer-locks';
        let result = await api(path + '/' + encodeURIComponent(id) + '/' + action, { method: 'POST', headers: authHeaders() });
        if (result.status === 202) {
          toast('Confirm in CredLoop Shield to unlock ' + label + '.', 'warn');
          while (result.ok && result.body?.pending?.includes(id)) {
            await new Promise(resolve => setTimeout(resolve, 1500));
            result = await api(path, { headers: authHeaders() });
          }
        }
        if (!result.ok || !Array.isArray(result.body?.locked)) {
          const error = result.body?.error;
          toast(error === 'shield_not_connected' ? 'Start CredLoop Shield to unlock this app.'
            : error === 'no_app_binding' ? 'No managed connection to lock for this app.'
              : 'Could not confirm lock status. Rescan the Vault.', 'warn');
          return;
        }
        const locked = result.body.locked.includes(id);
        state.lockedApps = state.lockedApps.filter(other => other !== id);
        if (locked) state.lockedApps.push(id);
        if (state.scan) state.scan.lockedConsumers = state.lockedApps;
        if (locked) resetInlineReveals();
        toast(label + (locked ? ' is locked for new proxy calls. Direct keys are unaffected.' : ' is unlocked.'), locked ? 'warn' : 'ok');
      } catch {
        toast('Could not confirm lock status. Rescan the Vault.', 'warn');
      } finally {
        changingLocks.delete(id);
        paint(document.querySelector('#dash-table tr[data-app="' + escSelector(id) + '"] .consumer-lock') || button);
      }
    });
    function paint(el) {
      const locked = state.lockedApps.includes(id);
      const busy = changingLocks.has(id);
      el.title = busy ? 'Waiting for confirmation' : (locked ? 'Unlock' : 'Lock') + ' CredLoop proxy access for ' + label;
      el.setAttribute('aria-label', el.title);
      el.setAttribute('aria-disabled', String(busy));
      el.setAttribute('aria-pressed', String(locked));
      el.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><rect x="4" y="10" width="16" height="11" rx="3"/><path d="M7 10V7a5 5 0 0 1 ' + (locked ? '10 0v3' : '9 -3') + 'M12 15v2"/></svg>';
    }
    paint(button);
    return button;
  }

  function appRow(app) {
    const { keys } = acFacts(app);
    const real = keys.filter(isRealKey);
    const tr = document.createElement('tr');
    tr.className = 'dash-app' + (state.openApps.has(app.id) ? ' open' : '');
    tr.dataset.app = app.id;
    if (state.filter && !real.some(k => statusGroup(k) === state.filter)) tr.classList.add('filtered-out');

    const tdApp = document.createElement('td');
    tdApp.className = 'app-cell';
    const lbl = document.createElement('div');
    lbl.className = 'app-lbl';
    const ico = acGlyphEl(app, 'app-ico'); // official SVG, extracted PNG, or generic tile, never letters, never raw base64 text
    const name = document.createElement('span');
    name.className = 'app-name';
    name.textContent = app.name || app.id;
    lbl.append(ico, name);
    if (real.some(k => k.bindingId) || (state.scan?.lockedConsumers || state.lockedApps)?.includes(app.id)) lbl.append(lockButton(app));
    tdApp.appendChild(lbl);
    tr.appendChild(tdApp);
    const tdKey = document.createElement('td');
    tdKey.className = 'key-cell';
    tdKey.textContent = String(real.length);
    tdKey.dataset.unit = real.length === 1 ? ' key' : ' keys';
    tdKey.setAttribute('aria-label', real.length + tdKey.dataset.unit);
    const facts = coverageFacts(real);
    const tdProtection = document.createElement('td');
    const meter = document.createElement('div');
    meter.className = 'vault-meter';
    const ratio = document.createElement('td');
    ratio.className = 'key-cell';
    if (real.length) {
      const track = document.createElement('span');
      track.className = 'ac-track';
      const fill = document.createElement('i');
      fill.style.width = 100 * facts.protected / real.length + '%';
      track.append(fill);
      meter.append(track);
      ratio.textContent = facts.protected + '/' + real.length;
    } else meter.textContent = 'No keys';
    tdProtection.append(meter);
    tr.append(tdKey, tdProtection, ratio);

    const tdSt = document.createElement('td');
    tdSt.className = 'status-cell';
    const paused = real.filter(k => k.disconnected);
    const issues = [];
    for (const group of ['raw', 'stale', 'drift']) {
      const count = group === 'raw' ? facts.exposed : real.filter(k => !k.disconnected && statusGroup(k) === group).length;
      if (count) issues.push(count + ' ' + GROUP_WORDS[group]);
    }
    if (paused.length) issues.push(paused.length + ' disconnected');
    const unknown = real.filter(k => !k.disconnected && !Object.hasOwn(STATUS_MAP, k.status)).length;
    if (unknown) issues.push(unknown + ' unknown');
    const ignored = real.filter(k => isIgnored(app.id, k));
    if (ignored.length) {
      const count = ignored.length + (ignored.length === 1 ? ' key ignored' : ' keys ignored');
      tdSt.appendChild(mkBtn(count, 'secondary small ignored-count', () => {
        for (const k of ignored) if (isIgnored(app.id, k)) ignoredKeys.toggle(ignoreId(app.id, k));
        state.openApps.add(app.id);
        state.filter = null;
        renderMatrix();
        toast('All keys are visible in ' + app.name + '.', 'ok');
      }, 'Show all ignored keys in ' + app.name));
    }
    tdSt.append(issues.join(' · ') || '—');
    if (issues.length) tdSt.classList.add('has-issues');
    if (paused.length) {
      const warning = document.createElement('div');
      warning.className = 'test-hint';
      warning.textContent = 'Use Reconnect to resume protection.';
      tdSt.appendChild(warning);
    }
    const tdUsage = document.createElement('td');
    tdUsage.className = 'usage-col';
    renderRequests(tdUsage, app.id);
    tr.append(tdSt, tdUsage);
    const expandable = keys.length > 0;
    if (expandable) {
      const toggle = () => setVaultAppOpen(app.id, !state.openApps.has(app.id));
      const chev = mkBtn('', 'chev', toggle);
      chev.setAttribute('aria-label', 'Show all keys for ' + (app.name || app.id));
      chev.setAttribute('aria-expanded', String(state.openApps.has(app.id)));
      chev.innerHTML = CHEVRON_SVG;
      lbl.append(chev);
      tr.addEventListener('click', e => {
        if (!e.target.closest('button, a, [popover]')) toggle();
      });
    }
    return tr;
  }

  // Owner spec 2026-11-09: Key = the reference with the CLOAK_REF_ wrapper stripped
  // (hover shows the full reference, the reveal tooltip), Reference = the full pointer
  // you paste into configs. Usage hides behind the chip; only Test stays visible,
  // Copy / Reveal / Pair / Delete live in the ⋯ menu, and the last column is "Status".
  function unassignedRow(cred) {
    const tr = document.createElement('tr');
    tr.className = 'dash-row unassigned';
    tr.dataset.cred = cred.id;
    const td = document.createElement('td');
    td.colSpan = 5; // Key | Reference | Provider | Usage (hidden) | Status
    const inner = document.createElement('div');
    inner.className = 'detail-inner';

    const keyCell = document.createElement('div');
    keyCell.className = 'key-cell';
    const keyTag = cred.label || (cred.provider && cred.provider !== 'generic' ? cred.provider : keyTagOf(cred.reference).slice(-10));
    if (cred.copyOrder && cred === state.unassigned[0]) tr.classList.add('newest-key');
    const mask = document.createElement('b');
    mask.className = 'ref-short revealable';
    mask.textContent = keyTag;
    mask.dataset.keyTag = keyTag;
    mask.dataset.revealCred = cred.id;
    // One hover affordance: the cursor-riding "click to reveal" hint is
    // THE chip - no native title duplicating it on hover.
    mask.addEventListener('click', () => void revealInline(cred, mask, keyTag));
    keyCell.appendChild(mask);
    const prov = document.createElement('div');
    prov.className = 'prov';
    prov.textContent = [cred.copyOrder ? 'Shield' : cred.provider, cred.createdAt && new Date(cred.createdAt).toLocaleString()].filter(Boolean).join(' · ');
    keyCell.appendChild(prov);
    inner.appendChild(keyCell);

    const refCell = document.createElement('div');
    refCell.className = 'ref-cell';
    refCell.textContent = cred.reference;
    refCell.title = cred.reference;
    inner.appendChild(refCell);

    const provCol = document.createElement('div');
    provCol.className = 'prov-col';
    const pchip = document.createElement('span');
    pchip.className = 'pchip';
    pchip.textContent = cred.provider || '—';
    if (cred.upstream && cred.upstream.baseUrl) pchip.title = cred.upstream.baseUrl;
    provCol.appendChild(pchip);
    // F03-4: the binding was recorded while its hostname did not
    // resolve, so it was stored rather than refused. The chip is the owner's cue that the
    // destination has not been proven yet, one Test clears it. Position: the status column
    // of the provider cell, beside the provider chip.
    if (cred.upstreamVerified === false) {
      const uchip = document.createElement('span');
      uchip.className = 'uchip';
      uchip.textContent = 'unverified';
      uchip.title = 'Endpoint was not resolvable when this key was added - run Test to confirm it answers';
      provCol.appendChild(uchip);
    }
    // Decoy chip (owner design 2026-11-13): fake tokens are visible to the OWNER so a
    // revealed decoy never surprises them, thieves only see normal-looking behavior.
    if (cred.decoy) {
      const dchip = document.createElement('span');
      dchip.className = 'dchip';
      dchip.textContent = 'decoy';
      dchip.title = 'Fake token planted to catch token thieves - never real, safe to delete';
      provCol.appendChild(dchip);
    }
    inner.appendChild(provCol);

    const usageLane = document.createElement('div');
    usageLane.className = 'usage-col';
    appendUsage(usageLane, cred);
    inner.appendChild(usageLane);

    // Last column: status words, with Test + the ⋯ menu (Copy / Reveal / Pair / Delete
    // live in the menu now, owner spec 2026-11-09).
    const statusCell = document.createElement('div');
    statusCell.className = 'status-lane';
    const statusLine = document.createElement('div');
    statusLine.className = 'status-line';
    const connSlot = document.createElement('div');
    connSlot.className = 'conn-slot';
    connSlot.dataset.credentialId = String(cred.id);
    if (cred.routing !== 'proxy') connSlot.textContent = 'Unavailable';
    else if (!state.conn.has(String(cred.id)) && !state.connTesting.has(String(cred.id))) connSlot.textContent = 'Untested';
    else renderConn(connSlot, { credentialId: cred.id });
    statusLine.appendChild(connSlot);
    statusCell.appendChild(statusLine);

    const actions = document.createElement('div');
    actions.className = 'k-actions';
    if (cred.routing === 'proxy') actions.appendChild(mkBtn('Test', 'secondary small', () => void runConnectionTest(cred, connSlot), 'Test the connection through the proxy'));
    actions.appendChild(kebabMenu(tr, cred, { connSlot, rotate: cred.routing === 'proxy', reveal: false, id: 'cred:' + cred.id }));
    statusCell.appendChild(actions);
    inner.appendChild(statusCell);

    td.appendChild(inner);
    tr.appendChild(td);
    return tr;
  }

  function infoRow(cls, text, span = 5) {
    const tr = document.createElement('tr');
    tr.className = cls;
    const td = document.createElement('td');
    td.colSpan = span;
    td.textContent = text;
    tr.appendChild(td);
    return tr;
  }

  return {
    coverageFacts, loadRequests, keyRow, appRow, unassignedRow, infoRow,
  };
};

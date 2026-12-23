'use strict';

const createComposerNavigation = ({
  $, state, cycleIndex, playUiMotion, resetInlineReveals, loadRequests, flushScanViews,
  setHistoryVisible, historyCounts, loadHistory, countByGroup, unassignedCreds,
}) => {
  // Compact navbar: every section in one cycle, Docs included.
  // dir is the direction of travel for the title slide (+1 next, -1 prev, 0 no motion).
  const NAV_ORDER = ['home', 'vault', 'unassigned', 'history', 'docs'];
  const NAV_LABELS = { home: 'Home', vault: 'Vault', unassigned: 'Unassigned', history: 'History', docs: 'Docs' };
  let compactIdx = 0;

  function setCompactTitle(name, dir = 0) {
    const el = $('nav-compact-title');
    if (!el) return;
    el.textContent = NAV_LABELS[name] || 'Home';
    el.classList.remove('slide-next', 'slide-prev');
    if (!dir) return;
    void el.offsetWidth; // restart the slide when the same direction repeats
    el.classList.add(dir > 0 ? 'slide-next' : 'slide-prev');
  }

  function showTab(name, dir = 0) {
    resetInlineReveals();
    if (name === 'vault' && $('dash-table')?.classList.contains('show-usage')) void loadRequests();
    const tabs = ['home', 'vault', 'unassigned', 'history'];
    const active = tabs.includes(name) ? name : 'home'; // default and anything unknown → Home
    const statHint = $('stat-hint');
    const revealHint = $('reveal-hint');
    if (statHint) statHint.hidden = true;
    if (revealHint) revealHint.hidden = true;
    for (const t of tabs) {
      const btn = $(`tab-btn-${t}`);
      const pane = $(`tab-${t}`);
      const on = t === active;
      btn.classList.toggle('active', on);
      btn.setAttribute('aria-selected', String(on));
      btn.tabIndex = on ? 0 : -1;
      pane.classList.toggle('hidden', !on);
    }
    flushScanViews(active);
    setHistoryVisible(active === 'history');
    // Only Home uses the notice band.
    if (active === 'home') {
      const t = $('toast');
      if (t) t.classList.remove('show');
    }
    compactIdx = Math.max(0, NAV_ORDER.indexOf(active));
    setCompactTitle(active, dir);
    // the demo's pill/beam spring chase the newly active tab
    requestAnimationFrame(() => syncNavIndicator(false));
    if (['vault', 'unassigned', 'history'].includes(active)) {
      playUiMotion($(`tab-${active}`), [
        { opacity: 0.55, transform: 'translateY(3px)' },
        { opacity: 1, transform: 'translateY(0)' },
      ], 160);
    }
  }

  $('tab-btn-home').addEventListener('click', () => showTab('home'));
  $('tab-btn-vault').addEventListener('click', () => showTab('vault'));
  $('tab-btn-unassigned').addEventListener('click', () => showTab('unassigned'));
  $('tab-btn-history').addEventListener('click', () => showTab('history'));

  // Compact navbar: chevrons and arrow keys step the same full cycle.
  function selectNav(name, dir) {
    if (name === 'docs') {
      setCompactTitle(name, dir);
      compactIdx = NAV_ORDER.indexOf(name);
      // Docs is a real page, not a pane: follow the Docs tab's own link.
      const link = $('tab-btn-docs');
      setTimeout(() => { window.location.href = link ? link.href : '/docs/'; }, 180);
      return;
    }
    showTab(name, dir);
  }
  function stepCompact(dir) {
    selectNav(NAV_ORDER[cycleIndex(compactIdx, dir, NAV_ORDER.length)], dir);
  }
  const compactBar = $('nav-compact');
  if (compactBar) {
    $('nav-compact-prev').addEventListener('click', () => stepCompact(-1));
    $('nav-compact-next').addEventListener('click', () => stepCompact(1));
    compactBar.addEventListener('keydown', (e) => {
      if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
      e.preventDefault();
      stepCompact(e.key === 'ArrowRight' ? 1 : -1);
    });
  }
  $('btn-hist-refresh').addEventListener('click', () => void loadHistory());

  // ---- demo navbar instrument: the demo's damped-spring engine,
  // verbatim. Pill position/width, the growing optical beam (8px inset) and the hover
  // ghost are measured off the real active tab and chased with the demo's constants
  // (pill 395/30, beam 380/30 fast vs 340/29 slow, ghost 420/34). ----
  const navSpring = {
    initialized: false,
    x: 0, vx: 0, targetX: 0,
    w: 0, vw: 0, targetW: 0,
    beamL: 0, vBeamL: 0, targetBeamL: 0,
    beamR: 0, vBeamR: 0, targetBeamR: 0,
    beamDir: 1,
    gx: 0, vgx: 0, targetGx: 0,
    gw: 0, vgw: 0, targetGw: 0,
    ghostInit: false,
    rafId: null,
    lastTime: 0,
  };
  const navPill = $('navActivePill');
  const navBeam = $('navOpticalBeam');
  const navGhost = $('navHoverGhost');

  function navMeasure(el) {
    const shell = $('tabs').getBoundingClientRect();
    const r = el.getBoundingClientRect();
    return { left: r.left - shell.left, width: r.width };
  }

  function navApply() {
    navPill.style.transform = 'translate3d(' + navSpring.x.toFixed(2) + 'px, 0, 0)';
    navPill.style.width = Math.max(0, navSpring.w).toFixed(2) + 'px';
    const beamLeft = Math.min(navSpring.beamL, navSpring.beamR);
    const beamWidth = Math.max(8, Math.abs(navSpring.beamR - navSpring.beamL));
    navBeam.style.transform = 'translate3d(' + beamLeft.toFixed(2) + 'px, 0, 0)';
    navBeam.style.width = beamWidth.toFixed(2) + 'px';
    if (navSpring.ghostInit) {
      navGhost.style.transform = 'translate3d(' + navSpring.gx.toFixed(2) + 'px, 0, 0)';
      navGhost.style.width = Math.max(0, navSpring.gw).toFixed(2) + 'px';
    }
  }

  function navStep(pos, vel, target, stiffness, damping, dt) {
    const accel = (target - pos) * stiffness - vel * damping;
    const nextVel = vel + accel * dt;
    return [pos + nextVel * dt, nextVel];
  }

  function navKick() {
    if (navSpring.rafId) return;
    navSpring.lastTime = performance.now();
    navSpring.rafId = requestAnimationFrame(navTick);
  }

  function navTick(now) {
    const dt = Math.min(0.032, Math.max(0.004, (now - navSpring.lastTime) / 1000));
    navSpring.lastTime = now;
    [navSpring.x, navSpring.vx] = navStep(navSpring.x, navSpring.vx, navSpring.targetX, 395, 30, dt);
    [navSpring.w, navSpring.vw] = navStep(navSpring.w, navSpring.vw, navSpring.targetW, 415, 32, dt);
    const leftK = navSpring.beamDir > 0 ? 340 : 380;
    const leftD = navSpring.beamDir > 0 ? 29 : 30;
    const rightK = navSpring.beamDir > 0 ? 380 : 340;
    const rightD = navSpring.beamDir > 0 ? 30 : 29;
    [navSpring.beamL, navSpring.vBeamL] = navStep(navSpring.beamL, navSpring.vBeamL, navSpring.targetBeamL, leftK, leftD, dt);
    [navSpring.beamR, navSpring.vBeamR] = navStep(navSpring.beamR, navSpring.vBeamR, navSpring.targetBeamR, rightK, rightD, dt);
    if (navSpring.ghostInit) {
      [navSpring.gx, navSpring.vgx] = navStep(navSpring.gx, navSpring.vgx, navSpring.targetGx, 420, 34, dt);
      [navSpring.gw, navSpring.vgw] = navStep(navSpring.gw, navSpring.vgw, navSpring.targetGw, 420, 34, dt);
    }
    navApply();
    const eps = 0.08;
    const settled =
      Math.abs(navSpring.targetX - navSpring.x) < eps && Math.abs(navSpring.vx) < eps &&
      Math.abs(navSpring.targetW - navSpring.w) < eps && Math.abs(navSpring.vw) < eps &&
      Math.abs(navSpring.targetBeamL - navSpring.beamL) < eps && Math.abs(navSpring.vBeamL) < eps &&
      Math.abs(navSpring.targetBeamR - navSpring.beamR) < eps && Math.abs(navSpring.vBeamR) < eps &&
      (!navSpring.ghostInit || (Math.abs(navSpring.targetGx - navSpring.gx) < eps && Math.abs(navSpring.vgx) < eps));
    if (settled) {
      navSpring.x = navSpring.targetX;
      navSpring.w = navSpring.targetW;
      navSpring.beamL = navSpring.targetBeamL;
      navSpring.beamR = navSpring.targetBeamR;
      if (navSpring.ghostInit) { navSpring.gx = navSpring.targetGx; navSpring.gw = navSpring.targetGw; }
      navApply();
      navSpring.rafId = null;
    } else {
      navSpring.rafId = requestAnimationFrame(navTick);
    }
  }

  function syncNavIndicator(snap = false) {
    const el = document.querySelector('#tabs .tab.active');
    if (!el) return;
    const m = navMeasure(el);
    if (m.width <= 0) return;
    if (m.left > navSpring.targetX + 1) navSpring.beamDir = 1;
    else if (m.left < navSpring.targetX - 1) navSpring.beamDir = -1;
    navSpring.targetX = m.left;
    navSpring.targetW = m.width;
    navSpring.targetBeamL = m.left + 8;
    navSpring.targetBeamR = m.left + m.width - 8;
    if (snap || !navSpring.initialized) {
      navSpring.x = navSpring.targetX;
      navSpring.w = navSpring.targetW;
      navSpring.vx = 0;
      navSpring.vw = 0;
      navSpring.beamL = navSpring.targetBeamL;
      navSpring.beamR = navSpring.targetBeamR;
      navSpring.vBeamL = 0;
      navSpring.vBeamR = 0;
      navSpring.initialized = true;
      navApply();
    } else {
      navKick();
    }
  }

  function syncNavHoverGhost(el) {
    if (!el || el.classList.contains('active')) {
      navGhost.style.opacity = '0';
      return;
    }
    const m = navMeasure(el);
    navSpring.targetGx = m.left;
    navSpring.targetGw = m.width;
    if (!navSpring.ghostInit) {
      navSpring.gx = m.left;
      navSpring.gw = m.width;
      navSpring.vgx = 0;
      navSpring.vgw = 0;
      navSpring.ghostInit = true;
    }
    navGhost.style.opacity = '1';
    navKick();
  }

  function hideNavHoverGhost() { navGhost.style.opacity = '0'; }

  const navTabEls = Array.from(document.querySelectorAll('#tabs .tab'));
  navTabEls.forEach((el) => {
    el.addEventListener('mouseenter', () => syncNavHoverGhost(el));
    el.addEventListener('focus', () => { if (!el.classList.contains('active')) syncNavHoverGhost(el); });
    el.addEventListener('blur', hideNavHoverGhost);
  });
  $('tabs').addEventListener('mouseleave', hideNavHoverGhost);
  new ResizeObserver(() => syncNavIndicator(true)).observe($('tabs'));
  window.addEventListener('resize', () => syncNavIndicator(true));
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(() => syncNavIndicator(true));
  requestAnimationFrame(() => syncNavIndicator(true));

  // ---- tab peek: hovering or focusing a navbar tab shows that
  // tab's story instead of a bare label. Desktop only: at half width the rail folds
  // into the compact pill. The card is theme-aware and reads only live app data. ----
  const navPeek = $('nav-peek');
  const peekNarrow = window.matchMedia('(max-width: 1010px)');
  let peekOpenTimer = null;
  let peekCloseTimer = null;
  let peekVisible = false;

  function peekInfo(id) {
    const counts = countByGroup();
    const attn = counts.raw + counts.drift;
    const un = unassignedCreds().length;
    const apps = ((state.scan && state.scan.apps) || []).length;
    const shieldOn = state.shieldConnected === true && state.shieldArmed === true;
    const shield = shieldOn
      ? (state.shieldPaused ? 'shield paused' : 'shield on')
      : state.shieldConnected === false ? 'shield off' : 'shield connecting';
    switch (id) {
      case 'home':
        return { title: 'Home', dot: shieldOn ? 'var(--ok)' : 'var(--warn)', detail: `${apps} apps scanned · ${shield}` };
      case 'vault':
        return {
          title: 'Vault',
          dot: attn > 0 ? 'var(--danger)' : 'var(--ok)',
          detail: attn > 0 ? `${attn} to fix · ${counts.cloaked} cloaked` : `0 to fix · ${counts.cloaked} cloaked`,
        };
      case 'unassigned':
        return { title: 'Unassigned', dot: un > 0 ? 'var(--info)' : 'var(--ok)', detail: `${un} vaulted key${un === 1 ? '' : 's'}` };
      case 'history': {
        const { count, attn } = historyCounts();
        return {
          title: 'History',
          dot: attn > 0 ? 'var(--crema-ink, var(--warn))' : 'var(--ok)',
          detail: count === null
            ? 'cloak runs · vault sync · proxy traffic'
            : `${count} event${count === 1 ? '' : 's'} · ${attn} attention`,
        };
      }
      case 'docs':
        return { title: 'Docs', dot: 'var(--accent)', detail: 'Local proxy spec · CLI flags · offline reference' };
      default:
        return { title: 'Cloak', dot: 'var(--muted)', detail: '' };
    }
  }

  function showPeekFor(el, id) {
    if (!navPeek || peekNarrow.matches) return;
    const info = peekInfo(id);
    $('nav-peek-title').textContent = info.title;
    $('nav-peek-detail').textContent = info.detail;
    const dot = $('nav-peek-dot');
    if (dot) dot.style.background = info.dot;
    const rect = el.getBoundingClientRect();
    navPeek.classList.add('is-visible');
    navPeek.setAttribute('aria-hidden', 'false');
    const card = navPeek.querySelector('.nav-peek-card');
    const half = (card ? card.offsetWidth : 240) / 2;
    const x = Math.max(half + 8, Math.min(window.innerWidth - half - 8, rect.left + rect.width / 2));
    navPeek.style.left = `${x}px`;
    navPeek.style.top = `${rect.bottom + 10}px`;
    peekVisible = true;
  }

  function schedulePeek(el, id) {
    clearTimeout(peekOpenTimer);
    clearTimeout(peekCloseTimer);
    peekOpenTimer = setTimeout(() => showPeekFor(el, id), peekVisible ? 0 : 220);
  }

  function closePeek() {
    clearTimeout(peekOpenTimer);
    clearTimeout(peekCloseTimer);
    peekCloseTimer = setTimeout(() => {
      if (!navPeek) return;
      navPeek.classList.remove('is-visible');
      navPeek.setAttribute('aria-hidden', 'true');
      peekVisible = false;
    }, 110);
  }

  navTabEls.forEach((el) => {
    const id = String(el.id || '').replace('tab-btn-', '');
    el.addEventListener('mouseenter', () => schedulePeek(el, id));
    el.addEventListener('mouseleave', closePeek);
    el.addEventListener('focus', () => schedulePeek(el, id));
    el.addEventListener('blur', closePeek);
  });
  $('tabs').addEventListener('mouseleave', closePeek);
  window.addEventListener('scroll', closePeek, { passive: true });
  if (peekNarrow.addEventListener) peekNarrow.addEventListener('change', closePeek);

  // Roving tabindex + arrow-key navigation for the tablist (M40).
  // Docs is a native link, so focus it without selecting the Home fallback pane.
  function handleTabArrowKey(event) {
    const ids = ['tab-btn-home', 'tab-btn-vault', 'tab-btn-unassigned', 'tab-btn-history', 'tab-btn-docs'];
    const current = ids.indexOf(document.activeElement?.id);
    if (current < 0) return;
    let next = current;
    if (event.key === 'ArrowRight') next = (current + 1) % ids.length;
    else if (event.key === 'ArrowLeft') next = (current - 1 + ids.length) % ids.length;
    else if (event.key === 'Home') next = 0;
    else if (event.key === 'End') next = ids.length - 1;
    else return;
    event.preventDefault();
    const nextId = ids[next];
    if (nextId !== 'tab-btn-docs') showTab(nextId.slice('tab-btn-'.length));
    $(nextId)?.focus();
  }
  $('tabs').addEventListener('keydown', handleTabArrowKey);

  return { showTab, syncNavIndicator };
};

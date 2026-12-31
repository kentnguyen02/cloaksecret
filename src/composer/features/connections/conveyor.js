'use strict';

const createComposerConveyor = ({ $, state, cvDragReduce, renderAppConnect }) => {
  const acStrip = $('ac-strip');

  const GENERIC_TILE = '<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg"><rect x="3.5" y="3.5" width="17" height="17" rx="5" fill="none" stroke="currentColor" stroke-width="2"/><path d="M12 8.2v7.6M8.2 12h7.6" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>';
  function acGlyphEl(app, className) {
    const wrap = document.createElement('span');
    wrap.className = className;
    const icon = app.icon;
    // audit 2026-12-24: a non-data-URI icon is never trusted as markup — the raw
    // innerHTML sink is gone, and anything that is not a data:image falls back to
    // the generic tile. app.icon only ever carries a data URI today (appIcons.js),
    // so this branch is defense-in-depth, not a behavior change.
    if (icon && icon.startsWith('data:image')) {
      const img = document.createElement('img');
      img.className = 'ico-img';
      img.src = icon;
      img.alt = '';
      img.draggable = false;
      wrap.appendChild(img);
    } else {
      const ico = document.createElement('span');
      ico.className = 'ico';
      ico.innerHTML = GENERIC_TILE;
      wrap.appendChild(ico);
    }
    return wrap;
  }

  // Step 3: Tactile Conveyor + Magnet Pin (ROADMAP 2026-11-27, design decision from the
  // step-3 UI lab; lab solution 2, amended). Zone A (magnet pin) shows exactly what is
  // picked and never scrolls away; Zone B (conveyor well) browses one drag-scrollable lane.
  function acLaneModel() {
    const apps = (state.scan && state.scan.apps) || [];
    // Owner: show all currently detected apps in scan order. Only actionable rows are tickable.
    return {
      live: apps,
      tickable: a => !a.missing && a.state === 'actionable' && a.tier !== 'uncloak' && a.configEditable !== false && a.pickable !== false
        && (!a.cloakEligibility || a.cloakEligibility.ready > 0 || a.cloakEligibility.installable),
    };
  }

  function slideIntoMagnet(origins) {
    const pill = $('ac-magnet')?.querySelector('.magnet-pill');
    if (!pill || !pill.animate) return;
    for (const icon of pill.querySelectorAll('.mp-ico')) {
      const from = origins.get(icon.dataset.origin);
      if (!from) continue;
      const to = icon.getBoundingClientRect();
      const x = from.left + from.width / 2 - to.left - to.width / 2;
      const y = from.top + from.height / 2 - to.top - to.height / 2;
      icon.animate([
        { transform: 'translate(' + x + 'px,' + y + 'px) scale(1.25)', borderRadius: '36%' },
        { offset: .42, transform: 'translateX(' + x * .48 + 'px) scale(1.65,.8)', borderRadius: '55% 42% 42% 55%' },
        { offset: .77, transform: 'translateX(-3px) scale(.84,1.16)', borderRadius: '48%' },
        { transform: 'none', borderRadius: '9px' },
      ], { duration: 510, easing: 'cubic-bezier(.3,0,.2,1)' });
    }
    pill.animate([{ transform: 'scale(1)' }, { transform: 'scale(1.05,.94)' },
      { transform: 'scale(.98,1.03)' }, { transform: 'scale(1)' }],
    { delay: 245, duration: 290, easing: 'ease-out' });
  }

  function renderAcMagnet() {
    const wrap = $('ac-magnet');
    if (!wrap) return;
    const apps = (state.scan && state.scan.apps) || [];
    const picked = [...state.acSelected].map(id => apps.find(a => a.id === id)).filter(Boolean);
    wrap.textContent = '';
    if (picked.length < 2) {
      wrap.classList.add('hidden');
      state.magnetOpen = false;
      return;
    }
    wrap.classList.remove('hidden');

    const pill = document.createElement('button');
    pill.type = 'button';
    pill.className = 'magnet-pill';
    pill.setAttribute('aria-expanded', String(state.magnetOpen));
    pill.setAttribute('aria-label', picked.length + ' selected apps. Review selection');
    picked.slice(-3).forEach((app, i) => {
      const g = acGlyphEl(app, 'mp-ico');
      g.dataset.origin = app.id;
      g.style.setProperty('--i', String(i));
      pill.appendChild(g);
    });
    const count = document.createElement('span');
    count.className = 'mp-count';
    const b = document.createElement('b');
    b.textContent = String(picked.length);
    count.append(b);
    pill.appendChild(count);
    pill.addEventListener('click', (e) => {
      e.stopPropagation(); // the re-render detaches this node, the document click-away would re-close it
      state.magnetOpen = !state.magnetOpen;
      renderAppConnect();
    });
    wrap.appendChild(pill);

    if (!state.magnetOpen) return;
    // The popover: every pinned app one-click uncheckable, plus clear all, nothing that
    // installs is ever out of sight (never hide what installs).
    const pop = document.createElement('div');
    pop.className = 'magnet-popover';
    pop.setAttribute('role', 'group');
    pop.setAttribute('aria-label', 'Selected apps');
    pop.addEventListener('click', e => e.stopPropagation());
    const head = document.createElement('div');
    head.className = 'mp-head';
    const title = document.createElement('span');
    title.textContent = 'Selected apps (' + picked.length + ')';
    const clear = document.createElement('button');
    clear.type = 'button';
    clear.className = 'mp-clear';
    clear.textContent = 'clear all';
    clear.addEventListener('click', () => {
      state.acSelected.clear();
      state.magnetOpen = false;
      renderAppConnect();
    });
    head.append(title, clear);
    pop.appendChild(head);
    for (const app of picked) {
      const row = document.createElement('div');
      row.className = 'mp-row';
      row.appendChild(acGlyphEl(app, 'mp-ico'));
      const nm = document.createElement('span');
      nm.className = 'mp-name';
      nm.textContent = app.name;
      const un = document.createElement('button');
      un.type = 'button';
      un.className = 'mp-un';
      un.title = 'Unpin ' + app.name;
      un.setAttribute('aria-label', 'Unpin ' + app.name);
      un.innerHTML = '<svg viewBox="0 0 16 16" width="10" height="10"><path d="M4 4l8 8M12 4l-8 8" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>';
      un.addEventListener('click', () => {
        state.acSelected.delete(app.id);
        renderAppConnect();
      });
      row.append(nm, un);
      pop.appendChild(row);
    }
    wrap.appendChild(pop);
  }

  function renderAcConveyor() {
    if (!acStrip) return;
    const model = acLaneModel();

    const keepScroll = acStrip.scrollLeft;
    acStrip.textContent = '';
    if (!model.live.length) {
      const empty = document.createElement('span');
      empty.className = 'hint';
      empty.textContent = state.scanError ? 'Scan failed: ' + state.scanError : 'No installed app configs found.';
      acStrip.appendChild(empty);
    }
    for (const app of model.live) {
      const can = model.tickable(app);
      const on = can && state.acSelected.has(app.id);
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'app-tile';
      b.dataset.app = app.id;
      const unavailableReason = app.tierReason || 'Unavailable for automatic installation. Open Discover Apps to inspect this app.';
      b.setAttribute('aria-disabled', String(!can));
      b.setAttribute('aria-pressed', String(on));
      b.setAttribute('aria-label', can ? app.name : app.name + ' (' + unavailableReason + ')');
      const zone = acGlyphEl(app, 'zone');
      const nm = document.createElement('span');
      nm.className = 'nm';
      nm.textContent = app.name;
      b.append(zone, nm);
      const explainUnavailable = () => {
        if (!can && stripNote) stripNote.textContent = app.name + ': ' + unavailableReason;
      };
      b.addEventListener('focus', explainUnavailable);
      if (!can) {
        b.addEventListener('mouseenter', explainUnavailable);
        b.addEventListener('mouseleave', () => { if (document.activeElement !== b) resetNote(); });
      }
      b.addEventListener('blur', resetNote);
      b.addEventListener('click', () => {
        if (!can) return explainUnavailable();
        const origins = new Map();
        if (state.acSelected.size && !state.acSelected.has(app.id) &&
            !window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
          const lane = acStrip.getBoundingClientRect();
          for (const tile of acStrip.children) {
            if (tile === b || (state.acSelected.size === 1 && state.acSelected.has(tile.dataset.app))) {
              const rect = tile.getBoundingClientRect();
              const center = rect.left + rect.width / 2;
              if (center >= lane.left && center <= lane.right) origins.set(tile.dataset.app, rect);
            }
          }
        }
        if (state.acSelected.has(app.id)) state.acSelected.delete(app.id);
        else state.acSelected.add(app.id);
        renderAppConnect();
        if (origins.size) slideIntoMagnet(origins);
        const active = [...acStrip.children].find(tile => tile.dataset.app === app.id);
        active?.focus({ preventScroll: true });
        active?.scrollIntoView({ block: 'nearest', inline: 'nearest' });
      });
      acStrip.appendChild(b);
    }
    // a disabled tile is correct (only actionable rows
    // are tickable) but its reason lived only in the hover tooltip. Say it in plain text.
    const blocked = model.live.filter(app => !model.tickable(app)).length;
    const stripNote = $('ac-strip-note');
    function resetNote() {
      if (!stripNote) return;
      stripNote.textContent = blocked + ' unavailable · Select a dimmed icon for details';
      stripNote.classList.toggle('hidden', blocked === 0);
    }
    resetNote();
    acStrip.scrollLeft = keepScroll;
    updateAcChrome();
  }

  function updateAcChrome() {
    if (!acStrip) return;
    const max = acStrip.scrollWidth - acStrip.clientWidth;
    const left = $('ac-paddle-l');
    const right = $('ac-paddle-r');
    if (left) left.disabled = acStrip.scrollLeft <= 1;
    if (right) right.disabled = max <= 1 || acStrip.scrollLeft >= max - 1;
    const ruler = $('ac-ruler');
    if (ruler) {
      // Lab mechanic (ROADMAP 2026-11-27, match the lab): segment ticks
      // on the well's bottom lip, one wide active tick is the needle, every tick clicks
      // to jump to its section ("click ticks").
      const want = Math.min(24, Math.max(6, Math.ceil(acStrip.children.length / 2)));
      if (Number(ruler.dataset.ticks) !== want) {
        ruler.textContent = '';
        for (let i = 0; i < want; i++) {
          const t = document.createElement('span');
          t.className = 'r-tick';
          t.title = 'Jump to section ' + (i + 1) + '/' + want;
          t.addEventListener('click', (e) => {
            e.stopPropagation();
            const m = Math.max(1, acStrip.scrollWidth - acStrip.clientWidth);
            acStrip.scrollTo({ left: (i / Math.max(1, want - 1)) * m, behavior: 'smooth' });
          });
          ruler.appendChild(t);
        }
        ruler.dataset.ticks = String(want);
      }
      const ratio = max > 2 ? acStrip.scrollLeft / max : 0;
      const activeIdx = Math.min(want - 1, Math.round(ratio * (want - 1)));
      for (let idx = 0; idx < ruler.children.length; idx++) ruler.children[idx].classList.toggle('active', idx === activeIdx);
    }
  }

  // The picker collapses on click-away and Esc; the document hooks bind
  // img.ac-app-icon needs a URL: data URIs pass through, inline SVG strings become
  // a data URI (xmlns injected so the browser parses them), anything else is the
  // one approved generic tile.
  function acIconSrc(icon) {
    if (icon && icon.startsWith('data:')) return icon;
    const svg = icon
      ? (icon.includes('xmlns') ? icon : icon.replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"'))
      : GENERIC_TILE;
    return 'data:image/svg+xml;utf8,' + encodeURIComponent(svg);
  }
  function bindConveyor() {
    // Conveyor + magnet chrome binds once: the lab's mouse drag, wheel flick, paddles, ruler,
    // and the magnet popover's click-away / Esc (popups collapse on click-away
    // and Esc).
    if (acStrip) {
      acStrip.addEventListener('wheel', (e) => {
        if (Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
          e.preventDefault();
          acStrip.scrollBy({ left: e.deltaY * 1.6, behavior: 'auto' });
        }
      }, { passive: false });

      // Tactile drag-to-flick with the mouse (lab: mousedown on the track, move/up on the
      // WINDOW so the drag survives leaving the lane; 1.2x flick factor).
      // F05-4 (audit 2026-11-28): every exit path releases, not only a mouseup the window
      // happens to hear. A release off-window, an alt-tab mid-drag or a cancelled pointer
      // used to leave the drag stuck, and the next cursor move kept scrolling the strip. The
      // state rule lives in cvDragReduce (pure, unit-tested); this is only the glue.
      let drag = { down: false, startX: 0, startScroll: 0, moved: 0 };
      const endDrag = () => {
        drag = cvDragReduce(drag, { type: 'release' });
        acStrip.classList.remove('dragging');
      };
      acStrip.addEventListener('mousedown', (e) => {
        drag = cvDragReduce(drag, { type: 'start', x: e.pageX, scroll: acStrip.scrollLeft });
        acStrip.classList.add('dragging');
      });
      window.addEventListener('mousemove', (e) => {
        const next = cvDragReduce(drag, { type: 'move', x: e.pageX, buttons: e.buttons });
        const wasDown = drag.down;
        drag = next;
        if (!drag.down) { if (wasDown) acStrip.classList.remove('dragging'); return; }
        acStrip.scrollLeft = drag.scroll;
      });
      window.addEventListener('mouseup', endDrag);
      window.addEventListener('blur', endDrag);
      document.addEventListener('pointerup', endDrag);
      document.addEventListener('pointercancel', endDrag);
      document.addEventListener('visibilitychange', () => { if (document.hidden) endDrag(); });
      acStrip.addEventListener('click', (e) => {
        if (drag.moved > 6) {
          e.stopPropagation();
          e.preventDefault();
        }
      }, true);
      acStrip.addEventListener('scroll', updateAcChrome, { passive: true });
      new ResizeObserver(updateAcChrome).observe(acStrip);
    }
    const acPaddleL = $('ac-paddle-l');
    const acPaddleR = $('ac-paddle-r');
    if (acPaddleL) acPaddleL.addEventListener('click', () => { if (acStrip) acStrip.scrollBy({ left: -224, behavior: 'smooth' }); });
    if (acPaddleR) acPaddleR.addEventListener('click', () => { if (acStrip) acStrip.scrollBy({ left: 224, behavior: 'smooth' }); });
    document.addEventListener('click', (e) => {
      if (!state.magnetOpen) return;
      const wrap = $('ac-magnet');
      if (wrap && wrap.contains(e.target)) return;
      state.magnetOpen = false;
      renderAppConnect();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && state.magnetOpen) {
        state.magnetOpen = false;
        renderAppConnect();
      }
    });
  }

  return { acGlyphEl, acLaneModel, acIconSrc, renderAcMagnet, renderAcConveyor, bindConveyor };
};

'use strict';

const createComposerNotifications = ({
  $, document, pushToastEntry, toastClock, toastRepeatCount,
}) => {
  // ---------------------------------------------------------------- toast

  const TOAST_MS = 7000;
  const TOAST_CAP = 50;
  // Recent notices: memory only, newest last. On Home the
  // latest line opens the log. Other tabs keep their floating toast.
  const toastLog = [];
  let toastUnread = 0;
  let toastCollapsed = false;
  let toastTimer = null;
  let toastHovered = false;
  let toastFocused = false;
  function scheduleToastDismiss() {
    if (toastHovered || toastFocused) return;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => {
      const t = $('toast');
      if (t) t.classList.remove('show');
    }, TOAST_MS);
  }
  function pauseToastDismiss() {
    clearTimeout(toastTimer);
    toastTimer = null;
  }

  const onHome = () => {
    const pane = $('tab-home');
    return !!pane && !pane.classList.contains('hidden');
  };

  function renderToastStrip() {
    const strip = $('toast-strip');
    if (!strip) return;
    const e = toastLog.at(-1);
    strip.hidden = !e;
    const act = $('toast-action');
    act.hidden = !e?.actionFn;
    act.textContent = e?.actionLabel || '';
    act.title = act.textContent;
    act.onclick = e?.actionFn ? () => e.actionFn() : null;
    if (!e) {
      $('toast-text').textContent = '';
      return;
    }

    strip.dataset.level = e.level || 'info';
    $('toast-time').textContent = toastClock(e.ts);
    const message = document.createElement('span');
    message.textContent = e.text;
    $('toast-text').replaceChildren(message);
    const count = toastRepeatCount(toastLog);
    const repeat = $('toast-repeat');
    repeat.hidden = count < 2;
    repeat.textContent = count > 1 ? '×' + count : '';
    updateToastUnread();
    setToastCollapsed(toastCollapsed);
  }

  function updateToastUnread() {
    const badge = $('toast-unread');
    badge.hidden = !toastUnread;
    badge.textContent = toastUnread ? toastUnread + ' new' : '';
    const label = 'Open recent notices' + (toastUnread ? ', ' + toastUnread + ' new' : '');
    $('toast-line-open').setAttribute('aria-label', label);
  }

  function setToastCollapsed(collapsed) {
    toastCollapsed = collapsed;
    const strip = $('toast-strip');
    const btn = $('toast-collapse');
    if (strip) strip.classList.toggle('collapsed', collapsed);
    $('toast-line-open').inert = collapsed;
    if (btn) {
      btn.setAttribute('aria-expanded', String(!collapsed));
      btn.setAttribute('aria-label', collapsed ? 'Show notice line' : 'Hide notice line');
      btn.textContent = collapsed ? '‹' : '›';
    }
  }

  function renderToastLog() {
    const list = $('toast-log-list');
    if (!list) return;
    list.textContent = '';
    for (const e of toastLog) {
      const li = document.createElement('li');
      li.className = 'toast-log-item' + (e.level ? ` toast-${e.level}` : '');
      const time = document.createElement('time');
      time.textContent = toastClock(e.ts);
      const msg = document.createElement('span');
      msg.className = 'tli-msg';
      msg.textContent = e.text;
      li.append(time, msg);
      if (e.actionLabel && e.actionFn) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'secondary small toast-action';
        btn.textContent = e.actionLabel;
        btn.addEventListener('click', () => {
          setToastLogOpen(false);
          e.actionFn();
        });
        li.append(btn);
      }
      list.append(li);
    }
  }

  function setToastLogOpen(open) {
    const pop = $('toast-log');
    if (!pop) return;
    pop.hidden = !open;
    if (!open) return;
    toastUnread = 0;
    updateToastUnread();
    renderToastLog();
    const list = $('toast-log-list');
    list.scrollTop = list.lastElementChild?.offsetTop || 0;
    list.focus({ preventScroll: true });
  }

  if ($('toast-line-open')) {
    // the line itself is the log opener: the action chip and the
    // chevron are separate buttons beside it, never nested inside it.
    $('toast-line-open').addEventListener('click', () => setToastLogOpen(true));
    $('toast-collapse').addEventListener('click', () => setToastCollapsed(!toastCollapsed));
    $('toast-log-close').addEventListener('click', () => {
      setToastLogOpen(false);
      $('toast-line-open').focus();
    });
    $('toast-log-clear').addEventListener('click', () => {
      toastLog.length = 0;
      toastUnread = 0;
      updateToastUnread();
      renderToastStrip();
      setToastLogOpen(false);
      $($('pane-apps').hidden ? 'tab-composer' : 'tab-apps').focus();
    });
    $('toast-log').addEventListener('pointerdown', (e) => {
      if (e.target === $('toast-log')) {
        setToastLogOpen(false);
        $('toast-line-open').focus();
      }
    });
    document.addEventListener('keydown', (e) => {
      const pop = $('toast-log');
      if (e.key === 'Escape' && pop && !pop.hidden) {
        setToastLogOpen(false);
        $('toast-line-open').focus();
      }
    });
  }

  function toast(parts, level = null, opts = null) {
    const entry = {
      ts: Date.now(),
      level,
      text: (Array.isArray(parts) ? parts : [parts]).map(String).join(''),
    };
    if (opts && typeof opts.actionLabel === 'string' && typeof opts.actionFn === 'function') {
      entry.actionLabel = opts.actionLabel;
      entry.actionFn = opts.actionFn;
    }
    pushToastEntry(toastLog, entry, TOAST_CAP);
    const logOpen = !$('toast-log').hidden;
    toastUnread = logOpen ? 0 : Math.min(toastUnread + 1, toastLog.length);
    toastCollapsed = false;
    renderToastStrip();
    if (logOpen) renderToastLog();

    // Home prints it in the band; other tabs keep the floating toast.
    if (onHome()) {
      const t = $('toast');
      if (t) t.classList.remove('show');
      return;
    }

    const t = $('toast');
    t.textContent = '';
    t.classList.remove('toast-ok', 'toast-warn', 'toast-err');
    if (level) t.classList.add(`toast-${level}`);
    for (const p of (Array.isArray(parts) ? parts : [parts])) {
      if (typeof p === 'string') {
        t.appendChild(document.createTextNode(p));
      } else {
        const b = document.createElement('b');
        b.textContent = String(p);
        t.appendChild(b);
      }
    }
    if (opts && typeof opts.actionLabel === 'string' && typeof opts.actionFn === 'function') {
      t.appendChild(document.createTextNode(' '));
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'secondary small toast-action';
      btn.textContent = opts.actionLabel;
      btn.addEventListener('click', () => {
        pauseToastDismiss();
        t.classList.remove('show');
        opts.actionFn();
      });
      t.appendChild(btn);
    }
    t.classList.add('show');
    t.onmouseenter = () => { toastHovered = true; pauseToastDismiss(); };
    t.onmouseleave = () => { toastHovered = false; scheduleToastDismiss(); };
    t.onfocusin = () => { toastFocused = true; pauseToastDismiss(); };
    t.onfocusout = () => { toastFocused = false; scheduleToastDismiss(); };
    pauseToastDismiss();
    scheduleToastDismiss();
  }

  return { toast };
};

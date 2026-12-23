'use strict';

const createComposerHistory = ({
  $, document, state, mkBtn, reducedMotion, credentialReadNotice, planStableList, playUiMotion,
  showTab, openHistoryTarget, api, authHeaders, historyIntegrityNotice, toast,
}) => {
  const { groupHistoryEvents, historyAttention } = cloakHistoryView;

  const HIST_DEFAULT_LIMIT = 200;
  const HIST_MAX_LIMIT = 1000;

  const hist = {
    timer: null,          // 10s auto-refresh, ONLY while the History tab is visible
    limit: HIST_DEFAULT_LIMIT,
    showAll: false,       // "All" → all=1 (successful proxy requests included)
    type: '',
    events: [],
    nextCursor: null,
    attentionCount: null,
    targetEvent: null,
    scrollTop: 0,
    loaded: false,
    expanded: new Set(),  // cloak-run event ids with the details section open (survives re-renders)
    dock: false,          // open on the newest bubble (chat with AI), consumed on next render
    seenIds: new Set(),   // ids seen at the previous render, for the polite "N new below"
    lastLimit: HIST_DEFAULT_LIMIT,
    reqSeq: 0,            // monotonically increasing request id; stale responses are ignored
    count: null,          // events in the last loaded page (null = never loaded) - the tab peek reads it
    attn: 0,              // how many of those need attention (failed/skipped/not-success)
    integrityKey: '',     // R1-C: the last security-history break already shown to the owner
  };

  const historyEventNode = createHistoryRows({
    document, state, hist, mkBtn, reducedMotion, historyAttention, credentialReadNotice, openHistoryTarget,
  });

  function startHistoryPolling() {
    if (hist.timer) return;
    void loadHistory();
    hist.timer = setInterval(() => void loadHistory(), 10000);
  }

  function stopHistoryPolling() {
    hist.reqSeq++;
    if (hist.timer) { clearInterval(hist.timer); hist.timer = null; }
  }

  function renderHistory(events) {
    const feed = $('hist-feed');
    hist.count = (events || []).length;
    hist.attn = Number.isFinite(hist.attentionCount) ? hist.attentionCount : historyAttention(events);
    // Focus preservation (Theme-3): a poll rebuild while focus is inside the
    // feed would destroy the expanded details button mid-interaction — skip
    // this rebuild; the next poll after focus leaves rebuilds. Dock-targeted
    // opens (hist.dock) always rebuild.
    if (!hist.dock && feed.contains(document.activeElement)) {
      // Keep the 'N new below' count honest even while the rebuild is deferred:
      // advance seenIds so a later rebuild does not re-announce stale items.
      const skippedNew = (events || []).filter(e => e && e.id && !hist.seenIds.has(e.id)).length;
      hist.seenIds = new Set((events || []).map(e => e && e.id).filter(Boolean));
      if (skippedNew > 0) {
        const a = $('hist-announcer');
        if (a) { a.textContent = ''; requestAnimationFrame(() => { a.textContent = `${skippedNew} new event${skippedNew === 1 ? '' : 's'} below`; }); }
      }
      return;
    }
    const wasAtBottom = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 40;
    const oldScrollTop = feed.scrollTop;
    const feedRect = feed.getBoundingClientRect();
    const anchor = Array.from(feed.children).find(node => node.getBoundingClientRect().bottom > feedRect.top);
    const anchorTop = anchor ? anchor.getBoundingClientRect().top : null;
    const dock = hist.dock;
    hist.dock = false;
    // Which ids arrived since the previous render (for the 'N new below' announce when
    // the reader is mid-feed). Empty fetches never announce.
    const newCount = (events || []).filter(e => e && e.id && !hist.seenIds.has(e.id)).length;
    // API is newest-first → reverse into chat order (oldest at top, newest at bottom),
    // then fold probe attempts, retries and repeated events in the view only.
    const { groups, probesByAnchor } = groupHistoryEvents(events);
    const current = Array.from(feed.children).filter(node => node.dataset.histId).map(node => ({
      id: node.dataset.histId, signature: node.dataset.histSignature, node,
    }));
    const desired = [];
    for (let index = 0; index < groups.length; index++) {
      const grp = groups[index];
      if (grp.absorbedByRetry) continue; // folded into the preceding row; audit keeps the event
      const ev = grp.ev;
      const id = ev && ev.id != null ? String(ev.id) : `${ev?.kind || 'unknown'}:${ev?.ts || index}`;
      const probes = probesByAnchor.get(ev) || [];
      const signature = JSON.stringify([ev, probes, {
        count: grp.count, lastTs: grp.lastTs, retriedTo: grp.retriedTo, absorbedByRetry: grp.absorbedByRetry,
      }]);
      const node = historyEventNode(ev, probes, grp);
      node.dataset.histId = id;
      node.dataset.histSignature = signature;
      desired.push({ id, signature, node });
    }
    if (!events || events.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'hist-empty';
      empty.textContent = 'No matching activity in this view.';
      empty.dataset.histId = 'empty';
      empty.dataset.histSignature = 'empty';
      desired.push({ id: 'empty', signature: 'empty', node: empty });
    }
    const plan = planStableList(current, desired);
    for (let index = 0; index < plan.items.length; index++) {
      const node = plan.items[index].node;
      const at = feed.children[index] || null;
      if (at !== node) feed.insertBefore(node, at);
    }
    const keep = new Set(plan.items.map(item => item.node));
    for (const node of Array.from(feed.children)) if (!keep.has(node)) node.remove();
    for (const item of plan.items) {
      if (item.replace) playUiMotion(item.node, [{ opacity: 0 }, { opacity: 1 }], 150);
    }
    $('btn-hist-more').classList.toggle('hidden',
      !hist.nextCursor || hist.limit >= HIST_MAX_LIMIT);
    hist.seenIds = new Set((events || []).map(e => e && e.id).filter(Boolean));
    const bulkLoad = hist.lastLimit !== hist.limit;
    hist.lastLimit = hist.limit;
    if (dock) feed.scrollTop = feed.scrollHeight;         // just opened: read the newest
    else if (wasAtBottom) feed.scrollTop = feed.scrollHeight;
    else {
      const keptAnchor = anchor && keep.has(anchor);
      if (keptAnchor) feed.scrollTop = oldScrollTop + anchor.getBoundingClientRect().top - anchorTop;
      else feed.scrollTop = oldScrollTop;
    }
    if (!dock && !wasAtBottom && newCount > 0 && !bulkLoad) {
      const a = $('hist-announcer');
      if (a) {
        a.textContent = '';
        requestAnimationFrame(() => { a.textContent = `${newCount} new event${newCount === 1 ? '' : 's'} below`; });
      }
    }
  }

  function syncHistoryFilters() {
    $('hist-btn-attention').classList.toggle('active', !hist.showAll);
    $('hist-btn-all').classList.toggle('active', hist.showAll);
    $('hist-btn-attention').setAttribute('aria-pressed', String(!hist.showAll));
    $('hist-btn-all').setAttribute('aria-pressed', String(hist.showAll));
    for (const button of $('hist-types')?.querySelectorAll('button') || []) {
      const selected = button.dataset.type === hist.type;
      button.classList.toggle('active', selected);
      button.setAttribute('aria-pressed', String(selected));
    }
  }

  function toastHistoryAction(eventId) {
    return {
      actionLabel: eventId ? 'History → details' : 'History',
      actionFn: () => openHistoryReceipt(eventId),
    };
  }

  async function openHistoryReceipt(eventId) {
    if (!eventId) { showTab('history'); return; }
    hist.showAll = true;
    hist.type = '';
    hist.limit = HIST_DEFAULT_LIMIT;
    hist.events = [];
    hist.nextCursor = null;
    hist.attentionCount = null;
    hist.targetEvent = null;
    hist.loaded = false;
    hist.dock = true;
    syncHistoryFilters();
    renderHistory([]);
    showTab('history');
    const seq = ++hist.reqSeq;
    const error = $('hist-error');
    try {
      const result = await api(`/admin/history?eventId=${encodeURIComponent(eventId)}`, { headers: authHeaders() });
      if (seq !== hist.reqSeq) return;
      if (!result.ok || !Array.isArray(result.body?.events)) throw new Error('The receipt could not be loaded. Try again.');
      if (result.body.lookup !== 'found') throw new Error('This event is unavailable in retained history. It may have been removed by retention; expiry is not confirmed.');
      const event = result.body.events[0];
      hist.targetEvent = event;
      hist.expanded.add(event.id);
      hist.dock = true;
      const events = [event];
      hist.events = events;
      hist.nextCursor = null;
      renderHistory(events);
      hist.loaded = true;
      hist.loadFailed = false;
      error.classList.add('hidden');
      const node = [...$('hist-feed').children].find(node => node.dataset.histId === event.id);
      node?.scrollIntoView({ block: 'nearest' });
      node?.querySelector('.hist-details')?.focus({ preventScroll: true });
    } catch (e) {
      if (seq !== hist.reqSeq) return;
      error.textContent = e.message;
      toast('Could not open this History entry.', 'err');
      error.classList.remove('hidden');
    }
  }

  async function loadHistory(more = false) {
    const errEl = $('hist-error');
    const q = new URLSearchParams({ limit: String(more ? HIST_DEFAULT_LIMIT : hist.limit) });
    if (hist.showAll) q.set('all', '1');
    if (hist.type) q.set('type', hist.type);
    if (more && hist.nextCursor) q.set('before', hist.nextCursor);
    const seq = ++hist.reqSeq;
    try {
      const { ok, status, body } = await api(`/admin/history?${q}`, { headers: authHeaders() });
      if (seq !== hist.reqSeq) return;
      if (!ok || !body || !Array.isArray(body.events)) throw new Error(body?.error || `HTTP ${status}`);
      let events = more ? [...hist.events, ...body.events] : body.events;
      if (hist.targetEvent && !events.some(e => e.id === hist.targetEvent.id)) events.push(hist.targetEvent);
      events = [...new Map(events.map(e => [e.id, e])).values()].sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts));
      hist.events = events;
      hist.nextCursor = body.nextCursor || null;
      hist.attentionCount = body.attentionCount;
      hist.loaded = true;
      hist.loadFailed = false;
      if (more) hist.limit = Math.min(HIST_MAX_LIMIT, Math.max(hist.limit, events.length));
      errEl.classList.add('hidden');
      renderHistory(events);
      const inotice = historyIntegrityNotice(body.integrity, hist.integrityKey);
      hist.integrityKey = inotice.key;
      if (inotice.text) toast([inotice.text], 'err');
    } catch (e) {
      if (seq !== hist.reqSeq) return;
      if (!hist.loadFailed) toast('History unavailable. Cloak will retry automatically.', 'warn');
      hist.loadFailed = true;
      errEl.textContent = `History unavailable (${e.message}) — retrying automatically.`;
      errEl.classList.remove('hidden');
    }
  }

  function setHistoryVisible(visible) {
    if (visible) {
      hist.dock = !hist.loaded;
      startHistoryPolling();
    } else stopHistoryPolling();
  }

  const historyCounts = () => ({ count: hist.count, attn: hist.attn });

  // Attention/All toggle (build contract §9): "Attention" hides successful proxy traffic;
  // "All" shows everything (all=1).
  function setHistScope(showAll) {
    hist.showAll = showAll;
    hist.events = [];
    hist.targetEvent = null;
    hist.nextCursor = null;
    $('hist-btn-attention').classList.toggle('active', !showAll);
    $('hist-btn-attention').setAttribute('aria-pressed', String(!showAll));
    $('hist-btn-all').classList.toggle('active', showAll);
    $('hist-btn-all').setAttribute('aria-pressed', String(showAll));
    void loadHistory(); // toggling refetches with/without all=1
  }
  function bindHistoryFilters() {
    $('hist-btn-attention').addEventListener('click', () => setHistScope(false));
    $('hist-btn-all').addEventListener('click', () => setHistScope(true));

    $('hist-types').addEventListener('click', event => {
      const button = event.target.closest('button[data-type]');
      if (!button || hist.type === button.dataset.type) return;
      hist.type = button.dataset.type;
      hist.limit = HIST_DEFAULT_LIMIT;
      hist.events = [];
      hist.targetEvent = null;
      hist.nextCursor = null;
      hist.dock = true;
      syncHistoryFilters();
      void loadHistory();
    });
    $('btn-hist-more').addEventListener('click', () => void loadHistory(true));
  }

  return { setHistoryVisible, historyCounts, openHistoryReceipt, toastHistoryAction, loadHistory, bindHistoryFilters };
};

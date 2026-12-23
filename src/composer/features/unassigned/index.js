'use strict';

const createComposerUnassigned = ({
  $, reducedMotion, state, syncFilteredRow, restoreKebab, reconcileActionRows, clearInlineRevealTimers, unassignedRow,
}) => {
  const unassignedSearchMotions = new WeakMap();

  // Unassigned keys (owner spec 2026-11-07): their own tab, the Vault table holds only
  // scanned apps. Renders from the same state / same data fetch (no separate endpoint),
  // narrowed by the tab's search input.
  function unassignedMatches(cred, q) {
    if (!q) return true;
    const hay = [cred.reference, cred.provider, cred.label, cred.upstream && cred.upstream.baseUrl]
      .filter(Boolean).join(' ').toLowerCase();
    return hay.includes(q);
  }

  function renderUnassigned() {
    clearInlineRevealTimers();
    const tbody = $('unassigned-body');
    reconcileActionRows(tbody, state.unassigned.map(unassignedRow));
    filterUnassignedRows();
    restoreKebab();
  }

  function keyPage(total, size, requested) {
    const index = Math.max(0, Math.min(requested, Math.ceil(total / size) - 1));
    const start = size * index;
    return { index, start, end: Math.min(total, start + size) };
  }

  let keyIndex = 0;
  for (const id of ['key-category', 'key-size', 'key-prev', 'key-next']) {
    $(id).addEventListener($(id).tagName === 'SELECT' ? 'change' : 'click', () => {
      keyIndex = id === 'key-prev' ? keyIndex - 1 : id === 'key-next' ? keyIndex + 1 : 0;
      filterUnassignedRows();
    });
  }

  function filterUnassignedRows() {
    const q = state.unassignedQuery.trim().toLowerCase();
    const tbody = $('unassigned-body');
    const thead = $('unassigned-thead');
    const empty = $('unassigned-empty');
    const rows = Array.from(tbody.querySelectorAll('tr.unassigned[data-cred]'));
    const credentials = new Map(state.unassigned.map(item => [String(item.id), item]));
    if (state.focusCredential) {
      $('key-category').value = 'all';
      $('unassigned-search').value = '';
      const position = state.unassigned.findIndex(c => c.id === state.focusCredential);
      keyIndex = Math.floor(position / Number($('key-size').value));
      state.focusCredential = null;
    }
    const category = $('key-category').value;
    const matches = state.unassigned.filter(c => {
      const group = c.routing === 'proxy' ? 'ready' : c.upstream?.baseUrl ? 'unknown' : 'needs';
      return (category === 'all' || category === group) && unassignedMatches(c, q);
    });
    const page = keyPage(matches.length, Number($('key-size').value), keyIndex);
    keyIndex = page.index;
    $('key-range').textContent = (matches.length ? page.start + 1 : 0) + '–' + page.end + ' of ' + matches.length;
    $('key-prev').disabled = !page.start;
    $('key-next').disabled = page.end === matches.length;
    const visibleIds = new Set(matches.slice(page.start, page.end).map(c => String(c.id)));
    let shown = 0;
    for (const row of rows) {
      const visible = visibleIds.has(row.dataset.cred);
      if (visible) shown++;
      syncFilteredRow(row, visible);
      const previous = unassignedSearchMotions.get(row);
      const wasHidden = row.hidden;
      const fromOpacity = previous ? getComputedStyle(row.querySelector('.detail-inner')).opacity : (wasHidden ? '0' : '1');
      previous?.cancel();
      unassignedSearchMotions.delete(row);
      if (visible) {
        row.hidden = false;
        row.inert = false;
        const inner = row.querySelector('.detail-inner');
        if ((wasHidden || previous) && inner && typeof inner.animate === 'function' && !reducedMotion()) {
          const motion = inner.animate([{ opacity: fromOpacity, transform: 'translateY(-2px)' }, { opacity: 1, transform: 'translateY(0)' }],
            { duration: 145, easing: 'cubic-bezier(.22, 1, .36, 1)' });
          unassignedSearchMotions.set(row, motion);
          motion.finished.then(() => {
            if (unassignedSearchMotions.get(row) !== motion) return;
            unassignedSearchMotions.delete(row);
            motion.cancel();
          }).catch(() => {});
        }
      } else if (!row.hidden) {
        row.inert = true;
        const inner = row.querySelector('.detail-inner');
        if (inner && typeof inner.animate === 'function' && !reducedMotion()) {
          const motion = inner.animate([{ opacity: fromOpacity, transform: 'translateY(0)' }, { opacity: 0, transform: 'translateY(-2px)' }],
            { duration: 125, easing: 'ease-in' });
          unassignedSearchMotions.set(row, motion);
          motion.finished.then(() => {
            if (unassignedSearchMotions.get(row) !== motion) return;
            unassignedSearchMotions.delete(row);
            motion.cancel();
            if (row.inert) row.hidden = true;
          }).catch(() => {});
        } else row.hidden = true;
      }
    }
    if (thead) thead.classList.toggle('hidden', shown === 0);
    if (empty) {
      empty.textContent = shown === 0
        ? (state.unassigned.length ? 'No unassigned keys match this search.' : 'No unassigned keys — every vaulted key lives in a scanned app\'s config.')
        : '';
      empty.classList.toggle('hidden', shown > 0);
    }
  }

  $('unassigned-search').addEventListener('input', () => {
    keyIndex = 0;
    state.unassignedQuery = $('unassigned-search').value;
    filterUnassignedRows();
  });

  return { unassignedMatches, renderUnassigned };
};

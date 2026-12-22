'use strict';

/**
 * Cloak docs: Playground demos.
 *
 * Token bootstrap mirrors the composer: page token from /session/page-token, kept in
 * sessionStorage as 'cloak-page-token', sent as Authorization on every api() call.
 * Only labelled samples may be shown when the service is unavailable.
 */
(() => {
  const $ = (id) => document.getElementById(id);

  // ---------------------------------------------------------------- token bootstrap

  let pageToken = null;
  try { pageToken = sessionStorage.getItem('cloak-page-token'); } catch { /* storage may be blocked */ }

  async function ensureToken() {
    if (pageToken) return true;
    try {
      const res = await fetch('/session/page-token');
      if (!res.ok) return false;
      const body = await res.json();
      pageToken = body.pageToken;
      try { sessionStorage.setItem('cloak-page-token', pageToken); } catch { /* storage may be blocked */ }
      return !!pageToken;
    } catch {
      return false;
    }
  }

  async function api(path, options = {}) {
    const headers = Object.assign(
      { 'authorization': `Bearer ${pageToken}` },
      options.body ? { 'content-type': 'application/json' } : {},
      options.headers || {},
    );
    try {
      const res = await fetch(path, Object.assign({}, options, { headers }));
      let body = null;
      try { body = await res.json(); } catch { /* non-JSON error body */ }
      return { status: res.status, ok: res.ok, body, offline: false };
    } catch {
      return { status: 0, ok: false, body: null, offline: true };
    }
  }

  // ---------------------------------------------------------------- render helpers

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = text;
    return node;
  }

  function chipNode(text, className) {
    return el('span', className, text);
  }

  function sampleLabel() {
    return el('span', 'sample-note', 'Sample output, start Cloak to try this live');
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
    return node;
  }

  function toastNode(title, body, level) {
    const box = el('div', `toast${level ? ` toast--${level}` : ''}`);
    box.appendChild(el('span', 'toast-title', title));
    box.appendChild(el('span', null, body));
    return box;
  }

  function maskReference(reference) {
    const tail = String(reference || '').slice(-6);
    return `…${tail}`;
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      try {
        const area = document.createElement('textarea');
        area.value = text;
        area.setAttribute('readonly', 'readonly');
        area.className = 'clip-offscreen';
        document.body.appendChild(area);
        area.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(area);
        return ok;
      } catch {
        return false;
      }
    }
  }

  // ---------------------------------------------------------------- demo A: the swap

  const SAMPLE_KEY = 'sk-demo-4f8a9c2e7b1d6a3f';
  const SAMPLE_REF = 'CLOAK_REF_OPENAI_3e5631435bb1c1e6beaa215ba86f56b8';

  function clipRow(labelText, valueNode) {
    const row = el('div', 'clip-row');
    row.appendChild(el('span', 'clip-label', labelText));
    row.appendChild(valueNode);
    return row;
  }

  async function runSwapDemo() {
    const out = clearNode($('swap-result'));
    const key = SAMPLE_KEY;

    // Client-side first: classify with the same detector the app ships (/core.js).
    const core = window.CloakCore;
    if (core && typeof core.detectSecrets === 'function') {
      const findings = core.detectSecrets(key);
      const find = findings && findings[0];
      out.appendChild(el('p', null, find
        ? `Real detection: provider ${find.provider}, confidence ${find.confidence} (the page runs the app's own detector locally).`
        : 'Real detection: the shipped detector found no key shape in this value; the service still classifies it at swap time.'));
    } else {
      out.appendChild(el('p', null, 'The live detector module is not loaded right now; the service classifies the value at swap time.'));
    }

    const copied = await copyText(key);
    out.appendChild(clipRow('Sample input', chipNode(key, 'raw-chip')));
    if (!copied) {
      out.appendChild(el('p', 'fix-hint', 'The browser refused clipboard write access; the demo continues with the swap itself.'));
    }

    await ensureToken();
    const swap = await api('/admin/swap', {
      method: 'POST',
      body: JSON.stringify({ value: key, provider: 'openai' }),
    });

    if (swap.offline) {
      out.appendChild(sampleLabel());
      out.appendChild(clipRow('After the Shield swaps it', chipNode(SAMPLE_REF, 'ref-chip')));
      out.appendChild(toastNode('Cloak Shield', `Swapped 1 key (openai) → safe reference.`));
      out.appendChild(el('p', 'fix-hint', 'This service was unreachable, so this panel shows a canned sample.'));
      return;
    }

    if (swap.status !== 200 || !swap.body || !swap.body.reference) {
      const why = swap.body && swap.body.error ? swap.body.error : `HTTP ${swap.status}`;
      out.appendChild(el('p', null, `The swap was refused (${why}). Check your clipboard before pasting.`));
      return;
    }

    const ref = swap.body.reference;
    const provider = swap.body.provider || 'openai';
    out.appendChild(clipRow('After the swap lands', chipNode(ref, 'ref-chip')));
    out.appendChild(el('p', 'fix-hint', `The local service returned a ${provider} reference. Clipboard replacement was not verified.`));
    if (swap.body.note) out.appendChild(el('p', 'fix-hint', `The service adds: ${swap.body.note}`));

    if (swap.body.created !== true || !swap.body.id) {
      out.appendChild(el('p', null, 'No new entry confirmed. This demo did not delete anything.'));
      return;
    }

    // The swap minted a credential. The demo deletes it right afterwards, through
    // the same page-token delete path the Vault tab's Confirm button uses.
    const del = await api(`/admin/credentials/${encodeURIComponent(swap.body.id)}`, { method: 'DELETE' });
    if (del.offline) {
      out.appendChild(el('p', null, 'Cleanup could not reach the service. The demo entry may still be in your vault. Delete it from the Vault tab (it holds the fake sample value).'));
    } else if (del.status === 200 && del.body && del.body.deleted) {
      out.appendChild(el('p', null, 'Removed the temporary entry. The example reference is no longer usable.'));
    } else {
      out.appendChild(el('p', null, 'Cleanup did not confirm a delete. Check the Vault tab for an entry holding the sample value and delete it there.'));
    }
  }

  // ---------------------------------------------------------------- demo B: prove it live

  const VERDICT_CLASS = {
    'working': 'chip-protected',
    'auth-rejected': 'chip-stale',
    'reachable': 'chip-unassigned',
    'vendor-error': 'chip-drift',
    'unreachable': 'chip-drift',
    'not-routable': 'chip-drift',
  };

  let testCooldownUntil = 0;
  let testCooldownTimer = null;

  function armCooldown(ms) {
    const wait = Math.max(2000, Number(ms) || 0);
    testCooldownUntil = Date.now() + wait;
    const btn = $('test-run');
    btn.disabled = true;
    if (testCooldownTimer) clearTimeout(testCooldownTimer);
    testCooldownTimer = setTimeout(() => {
      btn.disabled = false;
    }, wait);
  }

  function durationFromSteps(steps) {
    const vendor = (steps || []).find((s) => s.step === 'vendor');
    const m = vendor && /(\d+)\s*ms/.exec(String(vendor.detail || ''));
    return m ? `${m[1]}ms` : null;
  }

  function renderVerdict(out, verdict, steps, hint) {
    const ladder = el('p');
    ladder.appendChild(el('strong', null, 'Verdict: '));
    ladder.appendChild(chipNode(verdict, `status-chip ${VERDICT_CLASS[verdict] || 'chip-drift'}`));
    const ms = durationFromSteps(steps);
    if (ms) ladder.appendChild(el('span', null, ` in ${ms}`));
    out.appendChild(ladder);

    const chips = el('div', 'verdict-chips');
    for (const s of steps || []) {
      chips.appendChild(chipNode(`${s.ok ? '✓' : '✕'} ${s.step}: ${s.detail}`, `step-chip ${s.ok ? 'ok' : 'fail'}`));
    }
    out.appendChild(chips);
    if (hint) out.appendChild(el('p', null, hint));
  }

  async function loadPicker() {
    const picker = $('test-picker');
    await ensureToken();
    const list = await api('/admin/credentials');
    if (list.offline || list.status !== 200 || !Array.isArray(list.body && list.body.credentials)) {
      clearNode(picker);
      const opt = el('option', null, 'Sample credentials, start Cloak to load your own');
      opt.value = '';
      picker.appendChild(opt);
      return;
    }
    clearNode(picker);
    const creds = list.body.credentials;
    const placeholder = el('option', null, creds.length ? 'Select a credential' : 'No credentials available');
    placeholder.value = '';
    picker.appendChild(placeholder);
    if (creds.length === 0) {
      return;
    }
    for (const c of creds) {
      const label = `${c.provider} · ${maskReference(c.reference)}${c.routing === 'protect-only' ? ' (protect-only)' : ''}`;
      const opt = el('option', null, label);
      opt.value = c.id;
      picker.appendChild(opt);
    }
  }

  async function runTestDemo() {
    const out = clearNode($('test-result'));
    if (Date.now() < testCooldownUntil) {
      out.appendChild(el('p', null, 'Tested too recently — wait a moment.'));
      return;
    }
    const id = $('test-picker').value;
    if (!id) {
      out.appendChild(el('p', null, 'Select a credential first. No test ran.'));
      return;
    }
    armCooldown(2000);

    out.appendChild(el('p', null, 'Testing through the proxy. This reaches the vendor…'));
    const test = await api(`/admin/credentials/${encodeURIComponent(id)}/test`, { method: 'POST' });

    if (test.offline) {
      out.appendChild(sampleLabel());
      out.appendChild(el('p', null, 'The service did not respond. Check History before retrying.'));
      return;
    }
    if (test.status === 429) {
      armCooldown(test.body && test.body.retryAfterMs);
      out.appendChild(el('p', null, 'Tested too recently — wait a moment.'));
      return;
    }
    if (test.status === 403) {
      out.appendChild(el('p', null, 'The service refused this action for the page token. Connection tests are a dashboard action.'));
      return;
    }
    if (test.status !== 200 || !test.body || !test.body.steps) {
      const why = test.body && test.body.error ? test.body.error : `HTTP ${test.status}`;
      out.appendChild(el('p', null, `Test failed (${why}).`));
      return;
    }
    renderVerdict(out, test.body.verdict, test.body.steps, test.body.hint);
  }

  // ---------------------------------------------------------------- demo C: the audit trail


  function laneFor(record) {
    if (record.kind === 'proxy-request' && record.req) {
      return String(record.req.path || '').startsWith('/llm') ? 'llm-pass' : 'proxy';
    }
    if (record.kind === 'event') return 'event';
    if (record.kind === 'internal-error') return 'internal';
    return record.kind || 'unknown';
  }

  function textFor(record) {
    if (record.kind === 'proxy-request' && record.req) {
      const dest = record.req.destination ? ` → ${record.req.destination}` : '';
      return `${record.req.method} ${record.req.path} answered ${record.req.status}${dest}`;
    }
    if (record.kind === 'event' && record.event) {
      const e = record.event;
      const parts = [String(e.action || 'event')];
      if (e.verdict) parts.push(`(${e.verdict}${e.reason ? `: ${e.reason}` : ''})`);
      return parts.join(' ');
    }
    if (record.kind === 'internal-error' && record.err) {
      return `internal error in ${record.err.where}`;
    }
    return 'recorded event';
  }

  function timeFor(iso) {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? '' : d.toLocaleTimeString();
  }

  async function runHistoryDemo() {
    const out = clearNode($('history-result'));
    await ensureToken();
    const res = await api('/admin/history?limit=25');

    if (res.offline || res.status !== 200 || !Array.isArray(res.body && res.body.events)) {
      out.appendChild(sampleLabel());
      const list = el('ul', 'hist-list');
      for (const line of [
        ['proxy', '12:04:11', 'POST /proxy/v1/chat/completions answered 200 → api.example.com'],
        ['event', '12:03:58', 'connection-test (success: working (200))'],
        ['event', '12:03:02', 'pair (success: unbound (no usable vendor URL))'],
      ]) {
        const li = el('li');
        li.appendChild(chipNode(line[0], 'hist-lane'));
        li.appendChild(el('span', 'hist-time', line[1]));
        li.appendChild(el('span', null, line[2]));
        list.appendChild(li);
      }
      out.appendChild(list);
      out.appendChild(el('p', 'fix-hint', 'The service was unreachable, so this panel shows a canned sample.'));
      return;
    }

    const events = res.body.events;
    if (events.length === 0) {
      out.appendChild(el('p', null, 'The audit trail is empty. Run Demo A or Demo B, then refresh.'));
      return;
    }
    const list = el('ul', 'hist-list');
    for (const record of events) {
      const li = el('li');
      li.appendChild(chipNode(laneFor(record), 'hist-lane'));
      li.appendChild(el('span', 'hist-time', timeFor(record.ts)));
      li.appendChild(el('span', null, textFor(record)));
      list.appendChild(li);
    }
    out.appendChild(list);
  }

  // ---------------------------------------------------------------- demo D: statuses (offline)

  const STATUS_STATES = {
    'exposed': {
      badge: ['chip-exposed', 'Exposed'],
      hint: 'The value in the config is still the plain-text key, and any agent that reads the config sees it.',
      fix: 'fix-cloak',
      fixableLine: 0,
      lines: [
        ['OPENAI_API_KEY=', 'sk-demo-4f8a9c2e7b1d6a3f'],
        ['OPENAI_BASE_URL=', 'https://api.openai.com/v1'],
      ],
    },
    'protected': {
      badge: ['chip-protected', 'Protected'],
      hint: 'Nothing to fix. The Copy button copies the reference, never the key.',
      fix: 'fix-copy',
      fixableLine: -1,
      lines: [
        ['OPENAI_API_KEY=', 'CLOAK_REF_OPENAI_3e5631435bb1c1e6beaa215ba86f56b8'],
        ['OPENAI_BASE_URL=', 'http://127.0.0.1:8787/proxy/v1'],
      ],
    },
    'stale': {
      badge: ['chip-stale', 'Missing'],
      hint: 'The vault no longer knows this reference (it was deleted, or it came from somewhere else). The proxy refuses it with a 401 error. Re-cloak the key.',
      fix: 'fix-recloak',
      fixableLine: -1,
      lines: [
        ['OPENAI_API_KEY=', 'CLOAK_REF_OPENAI_deadbeefdeadbeefdeadbeefdeadbeef'],
        ['OPENAI_BASE_URL=', 'http://127.0.0.1:8787/proxy/v1'],
      ],
    },
    'drift-ref-url': {
      badge: ['chip-drift', 'Out of sync'],
      hint: 'The reference is paired with a vendor URL. Use Repair in Vault to check the proxy URL.',
      fix: 'fix-url',
      fixableLine: 1,
      lines: [
        ['OPENAI_API_KEY=', 'CLOAK_REF_OPENAI_3e5631435bb1c1e6beaa215ba86f56b8'],
        ['OPENAI_BASE_URL=', 'https://api.openai.com/v1'],
      ],
    },
    'drift-raw-proxy': {
      badge: ['chip-drift', 'Out of sync'],
      hint: 'The proxy only forwards a plain-text key it already knows from the vault, and this one was never cloaked. Cloak the key so it is vaulted and replaced by its reference.',
      fix: 'fix-cloak',
      fixableLine: 0,
      lines: [
        ['OPENAI_API_KEY=', 'sk-demo-4f8a9c2e7b1d6a3f'],
        ['OPENAI_BASE_URL=', 'http://127.0.0.1:8787/proxy/v1'],
      ],
    },
    'unassigned': {
      badge: ['chip-unassigned', 'Unassigned'],
      hint: 'The key is in the vault, but no scanned app config contains it. It still protects the key at rest. Pair a vendor URL to give the protect-only credential a destination.',
      fix: 'fix-pair',
      fixableLine: -1,
      lines: [
        ['(no app config on this machine contains this key)', ''],
        ['Vault record: ', 'CLOAK_REF_OPENAI_3e5631435bb1c1e6beaa215ba86f56b8, protect-only, no paired URL'],
      ],
    },
  };

  function renderStatusState(name) {
    const state = STATUS_STATES[name];
    if (!state) return;

    const badge = $('status-badge');
    badge.className = `status-chip ${state.badge[0]}`;
    badge.textContent = state.badge[1];

    $('status-hint').textContent = state.hint;

    const well = clearNode($('status-config'));
    state.lines.forEach((line, index) => {
      const row = el('div');
      row.appendChild(document.createTextNode(line[0]));
      if (index === state.fixableLine) {
        row.appendChild(el('span', 'fixable fix-target', line[1]));
      } else {
        row.appendChild(document.createTextNode(line[1]));
      }
      well.appendChild(row);
    });

    const wellLabel = `Mock app config for the ${state.badge[1]} state`;
    well.setAttribute('aria-label', wellLabel);

    for (const btn of document.querySelectorAll('#statuses .state-btn[id^="fix-"]')) {
      btn.classList.remove('fix-btn-highlight');
    }
    const target = $(state.fix);
    if (target) target.classList.add('fix-btn-highlight');

    for (const btn of document.querySelectorAll('.state-btns .state-btn')) {
      btn.setAttribute('aria-pressed', btn.dataset.state === name ? 'true' : 'false');
    }
  }

  // ---------------------------------------------------------------- wiring

  $('swap-run').addEventListener('click', async () => {
    try { await runSwapDemo(); } catch { /* the result panel stays honest */ }
  });

  $('test-run').addEventListener('click', async () => {
    try { await runTestDemo(); } catch { /* the result panel stays honest */ }
  });

  $('history-run').addEventListener('click', async () => {
    try { await runHistoryDemo(); } catch { /* the result panel stays honest */ }
  });

  for (const btn of document.querySelectorAll('.state-btns .state-btn')) {
    btn.addEventListener('click', () => renderStatusState(btn.dataset.state));
  }

  renderStatusState('exposed');
  loadPicker();
})();

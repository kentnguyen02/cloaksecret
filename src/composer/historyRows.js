'use strict';

const createHistoryRows = ({
  document, state, hist, mkBtn, reducedMotion, historyAttention, credentialReadNotice, openHistoryTarget,
}) => {
  const historyDetailMotions = new WeakMap();

  // Owner-ratified bubble color formula (counts per event; single events use 1/0 or 0/1):
  //   all success (failed === 0, success > 0) → green
  //   0 < failed < success                    → orange
  //   failed > success > 0                    → red
  //   failed > 0 && success === 0             → dark purple (filled)
  //   nothing succeeded AND nothing failed (all skipped, 2026-11-07 owner call) → orange:
  //   a run where nothing got cloaked needs attention even though nothing failed.
  function histColorClass(success, failed, skipped = 0) {
    // Semantic severity: red = failed,
    // amber = skipped/partial, green = all success. The saturated all-failed purple is gone.
    if (failed > 0) return 'hist-red';
    if (skipped > 0) return 'hist-amber';
    if (success > 0) return 'hist-green';
    return '';
  }

  function histTimeLabel(ts) {
    const d = new Date(ts);
    if (!ts || isNaN(d.getTime())) return String(ts || '');
    const p = (n) => String(n).padStart(2, '0');
    return `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  }

  // Chat layout (owner spec 2026-11-07): bubble LEFT, HH:MM:SS label to its RIGHT on the
  // same row (right-aligned; muted mono, small). The bubble is a chat bubble, max ~72%
  // width with a larger corner on the timestamp side, never a full-width slab.
  function histItem(colorClass, ts) {
    const item = document.createElement('div');
    item.className = 'hist-item';
    const bubble = document.createElement('div');
    bubble.className = 'hist-bubble' + (colorClass ? ` ${colorClass}` : '');
    const time = document.createElement('span');
    time.className = 'hist-time';
    time.textContent = histTimeLabel(ts);
    item.append(bubble, time);
    return { item, bubble };
  }

  function histVerdictClass(verdict) {
    const v = String(verdict || '').toLowerCase();
    if (['success', 'cloaked', 'ok', 'working'].includes(v)) return 'hist-v-ok';
    if (['failed', 'fail', 'error', 'auth-rejected', 'unreachable'].includes(v)) return 'hist-v-fail';
    return 'hist-v-skip';
  }

  // "Probe attempts" subsection (owner spec 2026-11-07): the probe requests a cloak run or
  // fix fired are full details of that run, they live INSIDE its expander, not as separate
  // bubbles. Each row is the same compact line a standalone proxy bubble carries.
  function probeAttemptsSection(probes) {
    const wrap = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'hist-detail-title';
    title.textContent = `Probe attempts (${probes.length})`;
    wrap.appendChild(title);
    for (const p of probes) {
      const q = p.req || {};
      const row = document.createElement('div');
      row.className = 'hist-krow';
      row.textContent = `${q.method || '?'} ${q.path || ''} → ${q.destination || '?'} · ${q.status === undefined || q.status === null ? '?' : q.status}`;
      wrap.appendChild(row);
    }
    return wrap;
  }

  function cloakRunDetails(ev, probes = []) {
    const r = ev.run || {};
    const wrap = document.createElement('div');
    wrap.className = 'hist-detail' + (hist.expanded.has(ev.id) ? '' : ' hidden');

    const keysTitle = document.createElement('div');
    keysTitle.className = 'hist-detail-title';
    keysTitle.textContent = 'Per key';
    wrap.appendChild(keysTitle);
    for (const pk of (r.perKey || [])) {
      const row = document.createElement('div');
      row.className = 'hist-krow';
      const app = document.createElement('b');
      app.textContent = pk.app || '(unknown app)';
      const key = document.createElement('span');
      key.textContent = ` · ${pk.keyMask || '?'}`;
      const verdict = document.createElement('span');
      verdict.className = histVerdictClass(pk.verdict);
      verdict.textContent = ` · ${pk.verdict || '?'}`;
      row.append(app, key, verdict);
      if (pk.reason) {
        const reason = document.createElement('span');
        reason.className = 'hist-reason';
        reason.textContent = ` · ${pk.reason}`;
        row.appendChild(reason);
      }
      wrap.appendChild(row);
    }

    const changes = r.changes || [];
    if (changes.length) {
      const chTitle = document.createElement('div');
      chTitle.className = 'hist-detail-title';
      chTitle.textContent = 'Changes';
      wrap.appendChild(chTitle);
      for (const c of changes) {
        const row = document.createElement('div');
        row.className = 'hist-crow';
        const file = document.createElement('b');
        file.textContent = c.file || '?';
        const rest = document.createElement('span');
        rest.textContent = `: ${c.from} → ${c.to}`;
        row.append(file, rest);
        wrap.appendChild(row);
      }
    }

    if (probes.length) wrap.appendChild(probeAttemptsSection(probes));
    return wrap;
  }

  function animateHistoryDetail(detail, open) {
    const previous = historyDetailMotions.get(detail);
    const currentHeight = previous ? detail.getBoundingClientRect().height : (open ? 0 : detail.scrollHeight);
    const currentOpacity = previous ? getComputedStyle(detail).opacity : (open ? '0' : '1');
    previous?.cancel();
    historyDetailMotions.delete(detail);
    if (open) detail.classList.remove('hidden');
    if (reducedMotion() || typeof detail.animate !== 'function') {
      detail.classList.toggle('hidden', !open);
      detail.style.height = '';
      detail.style.overflow = '';
      return;
    }
    const targetHeight = open ? detail.scrollHeight : 0;
    detail.style.overflow = 'clip';
    const motion = detail.animate([
      { height: `${currentHeight}px`, opacity: currentOpacity },
      { height: `${targetHeight}px`, opacity: open ? 1 : 0 },
    ], { duration: 170, easing: 'cubic-bezier(.22, 1, .36, 1)' });
    historyDetailMotions.set(detail, motion);
    motion.finished.then(() => {
      if (historyDetailMotions.get(detail) !== motion) return;
      historyDetailMotions.delete(detail);
      motion.cancel();
      detail.style.height = '';
      detail.style.overflow = '';
      if (!open) detail.classList.add('hidden');
    }).catch(() => {});
  }

  function attachExpander(bubble, detail, ev) {
    const btn = mkBtn(hist.expanded.has(ev.id) ? 'details ▴' : 'details ▾', 'secondary small hist-details', () => {
      const open = !hist.expanded.has(ev.id);
      if (open) hist.expanded.add(ev.id); else hist.expanded.delete(ev.id);
      btn.textContent = open ? 'details ▴' : 'details ▾';
      btn.setAttribute('aria-expanded', String(open));
      if (detail) animateHistoryDetail(detail, open);
    });
    btn.setAttribute('aria-expanded', String(hist.expanded.has(ev.id)));
    if (detail) bubble.append(btn, detail);
    return btn;
  }

  function appendRepeatFold(bubble, ev, group) {
    const detail = document.createElement('div');
    detail.className = 'hist-fold' + (hist.expanded.has(ev.id) ? '' : ' hidden');
    const titleEl = document.createElement('div');
    titleEl.className = 'hist-detail-title';
    titleEl.textContent = `Repeated ${group.count} times`;
    const row = document.createElement('div');
    row.className = 'hist-krow';
    row.textContent = `first ${histTimeLabel(ev.ts)} → last ${histTimeLabel(new Date(group.lastTs).toISOString())} · ×${group.count}`;
    detail.append(titleEl, row);
    attachExpander(bubble, detail, ev);
  }

  function historyAppMention(name, unknown = false) {
    const span = document.createElement('span');
    span.className = 'hist-app' + (unknown ? ' hist-app-unknown' : '');
    span.textContent = name;
    return span;
  }

  function activityDetails(ev, probes = [], group = null) {
    const a = ev.activity || {}, q = ev.req || {}, e = ev.event || {};
    const detail = document.createElement('div');
    detail.className = 'hist-detail' + (hist.expanded.has(ev.id) ? '' : ' hidden');
    const rows = [ ['Time', ev.ts], ['Activity', a.type || 'Legacy event'], ['Action', e.action || a.action],
      ['Actor', a.actor === 'Cloak' ? 'CredLoop' : a.actor], ['Target app', a.appName || a.appId], ['Configured app', q.bindingAppId], ['Binding', q.bindingId || a.bindingId],
      ['Observed caller', q.probe ? 'CredLoop probe' : q.caller?.state === 'verified' ? q.caller.appName : (ev.kind === 'proxy-request' ? 'Unknown app' : null)],
      ['Caller evidence', q.caller?.evidence || q.caller?.reason], ['Identity update', q.enriched ? 'Linked after the request was recorded' : null],
      ['HTTP status', q.status],
      ['Requests using this key at dispatch (including this request)', q.concurrentAtStart],
      ['Destination check', Number.isFinite(q.resolutionMs) ? q.resolutionMs + ' ms' : null],
      ['Vault read', Number.isFinite(q.vaultReadMs) ? q.vaultReadMs + ' ms' : null],
      ['Response filter setup', Number.isFinite(q.scrubberSetupMs) ? q.scrubberSetupMs + ' ms' : null],
      ['Upstream request started', Number.isFinite(q.upstreamStartMs) ? q.upstreamStartMs + ' ms from proxy entry' : null],
      ['Waiting for headers', Number.isFinite(q.upstreamStartMs) && Number.isFinite(q.upstreamHeadersMs) ? (q.upstreamHeadersMs - q.upstreamStartMs) + ' ms' : null],
      ['Next step', q.status === 429 ? 'Check the limit at the response source before retrying.' :
        q.status === 401 ? 'Check the configured credential and endpoint.' :
        q.deliveryOutcome === 'interrupted' ? 'Check the app connection and retry.' : null],
      ['Upstream headers', Number.isFinite(q.upstreamHeadersMs) ? `${q.upstreamHeadersMs} ms` : null],
      ['First byte from upstream', Number.isFinite(q.upstreamFirstByteMs) ? `${q.upstreamFirstByteMs} ms` : null],
      ['First byte sent by CredLoop', Number.isFinite(q.firstForwardedByteMs) ? `${q.firstForwardedByteMs} ms` : null],
      ['Total time in CredLoop', Number.isFinite(q.totalMs) ? `${q.totalMs} ms` : null], ['Response source', q.responseSource || (ev.kind === 'proxy-request' ? 'Unknown (older event)' : null)],
      ['Delivery', q.deliveryOutcome || (ev.kind === 'proxy-request' ? 'Not recorded' : null)], ['Request', q.method ? `${q.method} ${q.path || ''}` : null],
      ['Destination', q.destination], ['Result', e.result || e.verdict], ['Configuration', e.configuration], ['Reason', e.reason || q.reason],
      ['Operation', a.operationId], ['Credential record', a.credentialId || q.credentialId], ['Key record', a.keyId] ];
    for (const [label, value] of rows) {
      if (value === undefined || value === null || value === '') continue;
      const row = document.createElement('div');
      row.className = 'hist-krow';
      const title = document.createElement('b');
      title.textContent = label + ': ';
      row.append(title, document.createTextNode(String(value)));
      detail.appendChild(row);
    }
    if (e.summary) {
      const row = document.createElement('div'); row.className = 'hist-krow';
      row.textContent = e.action === 'quick-scan' ? `${e.summary.apps || 0} apps · ${e.summary.raw || 0} raw keys · ${e.summary.cloaked || 0} cloaked keys`
        : e.action === 'deep-scan' ? `${e.summary.completedFiles || 0} of ${e.summary.totalFiles || 0} sources checked · ${e.summary.skipped || 0} skipped` +
          (e.summary.savedSelection ? ' · ' + e.summary.activeKeys + ' saved active API keys · Routes unverified'
            : e.summary.serviceChecked === true ? ` · ${e.summary.activeKeys} matched API keys · ${e.summary.unroutedKeys} without a supported route · ${e.summary.unmatchedKeys || 0} unmatched · ${e.summary.skippedRows} rows skipped`
            : e.summary.serviceChecked === false ? ' · ' + credentialReadNotice(e.summary.credentialBlock) : '')
          : e.action === 'diagnostics' ? `${e.summary.success || 0} checks passed · ${e.summary.warning || 0} warnings · ${e.summary.failed || 0} failed`
            : `${e.summary.success || 0} succeeded · ${e.summary.failed || 0} failed · ${e.summary.skipped || 0} skipped`;
      detail.appendChild(row);
    }
    if (e.action === 'diagnostics' && Array.isArray(e.report)) {
      for (const check of e.report) {
        const row = document.createElement('div'); row.className = 'hist-krow';
        row.textContent = `${check.id}: ${check.status}` + (check.summary ? ` · ${check.summary}` : '');
        detail.appendChild(row);
      }
    }
    for (const target of e.targets || []) {
      if (target.result) {
        const result = document.createElement('div');
        result.textContent = (target.appName || target.appId) + ' · ' + target.result.replaceAll('-', ' ');
        detail.appendChild(result);
      }
      detail.appendChild(mkBtn(`Open ${target.appName || target.appId || 'key'} →`, 'secondary small hist-target', () => void openHistoryTarget(target)));
    }
    for (const related of ev.related || []) {
      if (related.kind === 'cloak-run') {
        const runDetail = cloakRunDetails({ ...related, id: ev.id }, []);
        runDetail.classList.remove('hidden');
        detail.appendChild(runDetail);
      }
      else if (related.event && !related.req) {
        const row = document.createElement('div'); row.className = 'hist-krow';
        row.textContent = `${related.event.action}: ${related.event.verdict || 'recorded'}` + (related.event.reason ? ` · ${related.event.reason}` : '');
        detail.appendChild(row);
      }
    }
    if (probes.length) detail.appendChild(probeAttemptsSection(probes));
    if (group?.count > 1) {
      const row = document.createElement('div'); row.className = 'hist-krow';
      row.textContent = `Repeated ${group.count} times · ${histTimeLabel(new Date(group.firstTs).toISOString())} → ${histTimeLabel(new Date(group.lastTs).toISOString())}`;
      detail.appendChild(row);
    }
    if (!e.targets?.length && (a.appId || a.keyId || a.credentialId || q.credentialId)) {
      detail.appendChild(mkBtn('Open current app / key →', 'secondary small hist-target', () => void openHistoryTarget({ ...a, bindingId: q.bindingId || a.bindingId, appId: q.bindingAppId || a.appId, credentialId: a.credentialId || q.credentialId })));
    }
    return detail;
  }

  function historyEventNode(ev, probes = [], group = null) {
    if (ev.kind === 'operation') {
      const e = ev.event || {}, a = ev.activity || {};
      const attention = historyAttention([ev]) > 0;
      const failed = e.verdict === 'fail' || e.verdict === 'failed';
      const { item, bubble } = histItem(failed ? 'hist-red' : attention ? 'hist-amber' : e.verdict === 'success' ? 'hist-green' : '', ev.ts);
      const line = document.createElement('div'); line.className = 'hist-line';
      const labels = { cloak: 'Key saved in CredLoop', 'credential-created': 'Key added to CredLoop', 'handoff-created': 'Setup instructions prepared', 'handoff-copied': 'Setup handoff copied', install: 'Install configuration', fix: 'Repair configuration', 'fix-all': 'Repair configurations', 'cloak-all': 'Protect configurations', 'connection-test': 'Connection check by CredLoop', pair: 'Pair provider', rotate: 'Rotate key', delete: 'Delete credential', uncloak: 'Restore configuration', disconnect: 'Key disconnect', reconnect: 'Reconnect key', 'remove-provider': 'Delete from app', 'quick-scan': 'Quick Scan', 'deep-scan': 'Deep Scan', diagnostics: 'Diagnostics', 'shield-toggle': 'Shield setting', 'service-restart': 'Service restart' };
      const installed = e.action === 'install' && e.targets?.length;
      const headline = installed ? e.targets.map(target => {
        const result = { 'awaiting-connection': 'installed, waiting for first call', 'already-cloaked': 'already configured',
          cloaked: 'installed', skipped: 'skipped', failed: 'install failed' }[target.result] || target.result || 'check details';
        return (target.appName || target.appId) + ' · ' + result;
      }).join(' / ') : (labels[e.action] || e.action || 'Activity') + ' · ' + (e.verdict || 'recorded');
      line.append(document.createTextNode(headline));
      const appName = a.appName || (state.scan?.apps || []).find(app => app.id === a.appId)?.name || a.appId;
      if (appName && !installed) line.append(document.createTextNode(' · '), historyAppMention(appName));
      bubble.appendChild(line);
      attachExpander(bubble, activityDetails(ev, probes, group), ev);
      return item;
    }
    if (ev.kind === 'cloak-run') {
      const r = ev.run || {};
      const success = Number(r.success) || 0;
      const failed = Number(r.failed) || 0;
      const skipped = Number(r.skipped) || 0;
      const { item, bubble } = histItem(histColorClass(success, failed, skipped), ev.ts);
      const line = document.createElement('div');
      line.className = 'hist-line';
      // Plain-language headline: the run hash and
      // the per-key raw log live behind the details expander, not in the headline.
      const total = success + failed + skipped;
      const failures = (r.perKey || []).filter(pk => pk.verdict === 'failed');
      const failWhy = failures.slice(0, 2).map(f => `${f.app} — ${f.reason || 'failed'}`).join(', ');
      const parts = [];
      parts.push(total > 0 ? `Cloaked ${success} of ${total} keys` : 'Nothing to cloak');
      if (failed > 0) parts.push(`${failed} failed${failWhy ? `: ${failWhy}` : ''}`);
      if (skipped > 0) parts.push(`${skipped} skipped (details)`);
      line.textContent = parts.join('. ') + '.';
      line.title = line.textContent;
      bubble.append(line, attachExpander(bubble, cloakRunDetails(ev, probes), ev));
      return item;
    }
    if (ev.kind === 'event') {
      const e = ev.event || {};
      const ok = ['success', 'enabled', 'disabled', 'granted', 'already-cloaked'].includes(String(e.verdict));
      const attention = historyAttention([ev]) > 0;
      const { item, bubble } = histItem(attention ? 'hist-amber' : ok ? 'hist-green' : '', ev.ts);
      const line = document.createElement('div');
      line.className = 'hist-line';
      const rep = (group && group.count > 1) ? ` ×${group.count}` : '';
      line.textContent = e.action === 'decoy-hit' ? 'Security alert · A decoy key was used. Review access to this device.' + rep
        : e.action === 'credential-decrypt' && ok && e.reason === 'proxy' ? 'Vault supplied the key to the local proxy.' + rep
          : `${e.action || 'event'} ${e.subject || ''}: ${e.verdict || '?'}` + (e.reason ? ` — ${e.reason}` : '') + rep;
      // Compact one-line bubble; vault-sync repeats say "boot summary ×N" (view-folded 2026-11-10).
      line.title = rep
        ? `${line.textContent} — ${group.count} identical boot/sync summaries (view-folded; the audit log keeps every one)`
        : line.textContent;
      bubble.appendChild(line);
      if (group && group.count > 1) appendRepeatFold(bubble, ev, group);
      // A fix event whose probe attempts were grouped into it gets an expander too —
      // the probes are part of the fix's full detail (owner spec 2026-11-07).
      if (e.action === 'fix' && probes.length) {
        const detail = document.createElement('div');
        detail.className = 'hist-detail' + (hist.expanded.has(ev.id) ? '' : ' hidden');
        detail.appendChild(probeAttemptsSection(probes));
        attachExpander(bubble, detail, ev);
      }
      return item;
    }
    if (ev.kind === 'internal-error') {
      const e = ev.err || {};
      const { item, bubble } = histItem('', ev.ts);
      const line = document.createElement('div');
      line.className = 'hist-line';
      line.textContent = `internal error at ${e.where || '?'}: ${e.message || ''}`;
      line.title = line.textContent;
      bubble.appendChild(line);
      return item;
    }
    if (ev.kind === 'proxy-request') {
      const q = ev.req || {};
      const ok = q.outcome === 'success';
      const { item, bubble } = histItem(q.deliveryOutcome === 'interrupted' ? 'hist-amber' : histColorClass(ok ? 1 : 0, ok ? 0 : 1), group?.count > 1 ? new Date(group.lastTs).toISOString() : ev.ts);
      const line = document.createElement('div');
      line.className = 'hist-line';
      const caller = q.probe ? 'CredLoop probe' : q.caller?.state === 'verified' ? q.caller.appName : 'Unknown app';
      line.append(historyAppMention(caller, caller === 'Unknown app'), document.createTextNode(` → ${q.destination || 'destination not established'} · `));
      const connected = q.modelResult === 'confirmed' && q.deliveryOutcome === 'completed';
      if (!q.probe && q.bindingAppId && (q.caller?.state !== 'verified' || q.caller.appId !== q.bindingAppId)) {
        const app = state.scan?.apps?.find(a => a.id === q.bindingAppId);
        line.append(document.createTextNode('Connection configured for ' + (app?.name || q.bindingAppId) + ' · '));
      }
      const message = connected ? 'Connected' : q.deliveryOutcome === 'interrupted' ? 'Response interrupted'
        : q.modelResult === 'error' ? 'Upstream returned a model error'
        : q.modelResult === 'unconfirmed' && ok ? 'Model response not confirmed'
        : q.status === 429 ? `Request limited${q.responseSource === 'cloak' ? ' by CredLoop' : q.responseSource === 'upstream' ? ' by upstream' : ''}`
          : q.destination === '(local discovery)' ? 'Local capability check answered'
            : q.responseSource === 'cloak' && !ok ? 'Request refused by CredLoop'
              : ok && q.deliveryOutcome === 'completed' ? 'Response delivered' : 'HTTP response recorded';
      const suffix = group?.count > 1 ? ` · ×${group.count}` : '';
      const elapsed = Number.isFinite(q.totalMs) && !suffix ? ' · Proxy ' + q.totalMs + ' ms' : '';
      line.append(document.createTextNode(`${message} · HTTP ${q.status ?? '?'}${suffix}${elapsed}`));
      line.title = line.textContent;
      bubble.appendChild(line);
      attachExpander(bubble, activityDetails(ev, probes, group), ev);
      return item;
    }
    // Unknown kind: render honestly instead of dropping it.
    const { item, bubble } = histItem('', ev.ts);
    bubble.textContent = `(${ev.kind || 'unknown event'})`;
    return item;
  }

  return historyEventNode;
};

if (typeof module !== 'undefined') module.exports = { createHistoryRows };

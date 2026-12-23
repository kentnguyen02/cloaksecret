'use strict';

const cloakHistoryView = (() => {
  // Operation IDs, not timing, establish which probes belong to a receipt.

  function assignProbeAttempts(chrono) {
    const probesByAnchor = new Map();
    const claimed = new Set();
    for (const anchor of chrono) {
      const operationId = anchor.activity?.operationId;
      if (!operationId || anchor.activity?.role !== 'receipt') continue;
      const probes = chrono.filter(p => p !== anchor && p.kind === 'proxy-request' && p.req?.probe === true && p.req?.operationId === operationId);
      for (const probe of probes) claimed.add(probe);
      probes.push(...(anchor.related || []).filter(p => p.kind === 'proxy-request' && p.req?.probe === true && p.req?.operationId === operationId));
      if (probes.length) probesByAnchor.set(anchor, probes);
    }
    return { probesByAnchor, claimed };
  }

  // View-only repeat folding (2026-11-08, the /proxy/mcp 405 storm): a retrying MCP bridge
  // emits one identical proxy failure every few seconds; the JSONL audit keeps EVERY event,
  // but the feed collapses CONSECUTIVE identical proxy requests (method + path + destination
  // + status + outcome within 10 minutes) into a single row marked ×N. Claimed probe
  // attempts are untouched; every other event renders as before.
  const HIST_REPEAT_WINDOW_MS = 10 * 60 * 1000;

  function foldProxyRepeats(chrono, claimed) {
    const out = [];
    for (const ev of chrono) {
      if (claimed.has(ev)) continue;
      const last = out[out.length - 1];
      if (last && ev.kind === 'proxy-request' && last.ev.kind === 'proxy-request'
        && ev.req && last.ev.req
        && ev.req.caller?.state === 'verified' && last.ev.req.caller?.state === 'verified'
        && ev.req.caller.appId === last.ev.req.caller.appId
        && ev.req.bindingId === last.ev.req.bindingId
        && ev.req.credentialId && ev.req.credentialId === last.ev.req.credentialId
        && ev.req.responseSource === last.ev.req.responseSource
        && ev.req.deliveryOutcome === last.ev.req.deliveryOutcome
        && ev.req.probe === last.ev.req.probe
        && ev.req.operationId === last.ev.req.operationId
        && ev.req.method === last.ev.req.method
        && ev.req.path === last.ev.req.path
        && ev.req.destination === last.ev.req.destination
        && ev.req.status === last.ev.req.status
        && ev.req.outcome === last.ev.req.outcome) {
        const t = Date.parse(ev.ts);
        if (Number.isFinite(t) && Math.abs(t - last.firstTs) <= HIST_REPEAT_WINDOW_MS) {
          last.count += 1;
          last.lastTs = t;
          continue; // folded into the previous row
        }
      }
      const t = Date.parse(ev.ts);
      out.push({ ev, count: 1, lastTs: Number.isFinite(t) ? t : 0, firstTs: Number.isFinite(t) ? t : 0 });
    }
    return out;
  }

  // View-only fold: a transient failure immediately followed by a SUCCESS on the same call
  // (method + path + destination, e.g. a vendor 429 then the app's automatic retry returned 200)
  // reads as ONE "retried · succeeded" row instead of a lone red "failed call". The audit log
  // keeps BOTH events — this changes only the History view, never the recorded truth.
  // (#5): 60 s was tighter than real vendor rate-limit backoffs; 5 min covers them.
  const HIST_RETRY_WINDOW_MS = 5 * 60 * 1000;
  const TRANSIENT = new Set([408, 425, 429, 500, 502, 503, 504]);

  function markRetrySuccess(groups) {
    for (let i = 0; i < groups.length - 1; i++) {
      const fail = groups[i], ok = groups[i + 1];
      if (!fail.ev || !ok.ev || fail.ev.kind !== 'proxy-request' || ok.ev.kind !== 'proxy-request') continue;
      const f = fail.ev.req || {}, s = ok.ev.req || {};
      if (f.bindingId !== s.bindingId || !f.retryGroupId || f.retryGroupId !== s.retryGroupId || !f.credentialId || f.credentialId !== s.credentialId) continue;
      if (f.caller?.state !== 'verified' || s.caller?.state !== 'verified' || f.caller.appId !== s.caller.appId) continue;
      if (f.responseSource !== s.responseSource || f.probe !== s.probe || s.deliveryOutcome === 'interrupted') continue;
      if (f.outcome !== 'fail' || s.outcome !== 'success' || !TRANSIENT.has(f.status)) continue;
      if (f.method !== s.method || f.path !== s.path || f.destination !== s.destination) continue;
      const tf = Date.parse(fail.ev.ts), ts = Date.parse(ok.ev.ts);
      if (!Number.isFinite(tf) || !Number.isFinite(ts) || ts - tf < 0 || ts - tf > HIST_RETRY_WINDOW_MS) continue;
      fail.retriedTo = s.status;   // renders the fail row green with "· retried → 200"
      ok.absorbedByRetry = true;   // the success row is hidden; its status lives on the fail row
    }
    return groups;
  }

  // View-only folding for the service's OWN boot/sync audit summaries (2026-11-10
  // polish): every service restart re-loads every credential and emits one identical
  // "vault-sync … success — boot" event per cycle; two boots in a minute read as
  // duplicate noise. Consecutive identical summaries (same subject + verdict + reason,
  // within 10 minutes) collapse into one ×N bubble — the audit log keeps every one.
  const HIST_VAULTSYNC_WINDOW_MS = 10 * 60 * 1000;

  function foldEventRepeats(groups) {
    const out = [];
    for (const grp of groups) {
      const last = out[out.length - 1];
      const isVaultSync = (grp) => grp.ev.kind === 'event' && grp.ev.event && grp.ev.event.action === 'vault-sync';
      if (last && isVaultSync(grp) && isVaultSync(last)
          && grp.ev.event.subject === last.ev.event.subject
          && grp.ev.event.verdict === last.ev.event.verdict
          && grp.ev.event.reason === last.ev.event.reason) {
        const t = Date.parse(grp.ev.ts);
        if (Number.isFinite(t) && Math.abs(t - last.firstTs) <= HIST_VAULTSYNC_WINDOW_MS) {
          last.count += 1;
          last.lastTs = t;
          continue; // folded into the previous row
        }
      }
      out.push({ ev: grp.ev, count: grp.count, lastTs: grp.lastTs, firstTs: grp.lastTs });
    }
    return out;
  }

  // Peek attention count: failed runs, skipped keys, non-success events, internal errors.
  function historyAttention(events) {
    let n = 0;
    for (const ev of events || []) {
      if (!ev) continue;
      if (typeof ev.activity?.attention === 'boolean') { if (ev.activity.attention) n++; continue; }
      if (ev.kind === 'cloak-run') {
        const r = ev.run || {};
        if ((Number(r.failed) || 0) > 0 || (Number(r.skipped) || 0) > 0) n++;
      } else if (ev.kind === 'event') {
        if (['fail', 'failed', 'error', 'blocked', 'refused', 'denied', 'detected', 'skipped', 'skip', 'auth-rejected', 'unreachable', 'rate-limited', 'partial'].includes(String((ev.event || {}).verdict))) n++;
      } else if (ev.kind === 'internal-error') {
        n++;
      } else if (ev.kind === 'proxy-request') {
        if (String((ev.req || {}).outcome) !== 'success') n++;
      }
    }
    return n;
  }

  function groupHistoryEvents(events) {
    const chrono = [...(events || [])].reverse();
    const { probesByAnchor, claimed } = assignProbeAttempts(chrono);
    const groups = markRetrySuccess(foldEventRepeats(foldProxyRepeats(chrono, claimed)));
    return { probesByAnchor, groups };
  }

  return { groupHistoryEvents, historyAttention, markRetrySuccess, HIST_RETRY_WINDOW_MS };
})();

if (typeof module !== 'undefined') module.exports = cloakHistoryView;

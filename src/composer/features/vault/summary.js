'use strict';

const createComposerVaultSummary = ({
  $, state, warnStripText, statusGroup, keysOf, isRealKey, acFacts, setOverview, isIgnored, openHistoryReceipt,
}) => {
  function scannedRefSet() {
    const primary = new Map((state.creds || []).map(c => [c.id, c.reference]));
    const refs = new Set();
    for (const app of ((state.scan && state.scan.apps) || [])) {
      for (const k of [...(app.configs || []).flatMap(cfg => cfg.keys || []), ...(app.serviceKeys || [])]) {
        if (k.reference) refs.add(k.reference);
        if (k.bindingId && k.credentialId && primary.has(k.credentialId)) refs.add(primary.get(k.credentialId));
      }
    }
    return refs;
  }

  function appNameOf(id) {
    const app = ((state.scan && state.scan.apps) || []).find(a => a.id === id);
    return app ? (app.name || id) : id;
  }

  function allRealKeys() {
    return (state.scan?.apps || []).flatMap(app => keysOf(app).filter(isRealKey));
  }

  function countByGroup() {
    const counts = { raw: 0, cloaked: 0, stale: 0, drift: 0 };
    for (const k of allRealKeys()) counts[statusGroup(k)]++;
    return counts;
  }

  function statusCounts() {
    const counts = {};
    for (const k of allRealKeys()) counts[k.status] = (counts[k.status] || 0) + 1;
    return counts;
  }

  function unassignedCreds() {
    const scannedRefs = scannedRefSet();
    return (state.creds || []).filter(c => !c.hasDisconnectedBinding && !scannedRefs.has(c.reference))
      .sort((a, b) => (Date.parse(b.createdAt) || 0) - (Date.parse(a.createdAt) || 0)
        || (b.copyOrder || 0) - (a.copyOrder || 0));
  }

  function keyAction(appId, key) {
    if (!key.targetId || !key.mask || key.mask === 'none' || key.serviceDuplicate || key.readOnly || isIgnored(appId, key)) return null;
    return key.disconnected ? 'reconnect' : key.action;
  }

  function actionTargets(action) {
    const ids = [];
    for (const app of state.scan?.apps || []) {
      for (const key of acFacts(app).keys) {
        if (keyAction(app.id, key) === action) ids.push(key.targetId);
      }
    }
    return ids;
  }

  function cloakableCount() {
    return actionTargets('cloak').length;
  }

  function healableCount() {
    return actionTargets('repair').length;
  }

  function updateActionButtons() {
    const counts = countByGroup();
    const raw = cloakableCount();

    // ONE obvious next action: the PRIMARY button
    // is the most urgent fix (broken cloaks first, they 401 now); the other stays as a
    // secondary. The why + what-to-do line sits under both.
    const healable = healableCount();
    const primaryIsRepair = healable > 0;
    const needsUrl = actionTargets('endpoint').length;

    const cloakAll = $('btn-cloak-all');
    // Idle fallback deliberately does NOT say "Rescan" (Rescan lives only in
    // the Vault tab), the wording names what it checks for.
    // the count is a subset of Exposed, so the label names the action
    // ("new") instead of repeating the tile's number.
    cloakAll.textContent = raw > 0 ? `Cloak ${raw} new key${raw === 1 ? '' : 's'}` : 'Check for new keys';
    cloakAll.title = raw > 0
      ? 'Protect new keys with a known destination. Ignored and disconnected keys stay unchanged.'
      : 'Re-read every installed app\'s config for keys';
    cloakAll.classList.toggle('primary', !primaryIsRepair);
    cloakAll.classList.toggle('secondary', primaryIsRepair);

    // Two repair buttons (owner pic 2026-11-08; owner decision 2026-11-09: ONE name),
    // the Home overview's "Repair N" and the Vault toolbar's "Repair N", same action,
    // same count, same disabled logic (single source; the gate can never diverge).
    const n = healable;
    for (const id of ['btn-fix-all', 'btn-fix-all-vault']) {
      const fixAll = $(id);
      if (!fixAll || fixAll.dataset.busy === '1') continue;
      const clay = primaryIsRepair || id === 'btn-fix-all-vault';
      fixAll.classList.toggle('primary', clay);
      fixAll.classList.toggle('secondary', !clay);
      fixAll.textContent = `Repair ${n} broken`;
      fixAll.disabled = n === 0;
      fixAll.title = n > 0
        ? 'Restore the selected broken key connections across apps. Ignored and disconnected keys stay unchanged.'
        : 'No connections can be repaired automatically. Review individual key issues in Vault.';
    }

    const unassigned = unassignedCreds();
    $('protection-count').textContent = counts.raw + ' exposed';
    const pairs = [
      ['stat-raw', counts.raw], ['stat-cloaked', counts.cloaked],
      ['stat-stale', counts.stale], ['stat-drift', counts.drift],
      ['stat-unassigned', unassigned.length],
      ['vstat-raw', counts.raw], ['vstat-cloaked', counts.cloaked],
      ['vstat-stale', counts.stale], ['vstat-drift', counts.drift],
    ];
    for (const [id, v] of pairs) { const el = $(id); if (el) el.textContent = String(v); }

    // Badge semantics: a RED badge = act now
    // (raw + drift on Vault); the Unassigned badge stays muted, it is a total, not an alarm.
    const cntVault = $('tab-cnt-vault');
    const attn = counts.raw + counts.drift;
    cntVault.textContent = String(attn);
    cntVault.hidden = attn === 0;
    cntVault.classList.toggle('attn', attn > 0);
    const cntUn = $('tab-cnt-unassigned');
    cntUn.textContent = String(unassigned.length);
    cntUn.hidden = unassigned.length === 0;
    cntUn.classList.add('info');

    const why = $('overview-why');
    const whyInfo = $('overview-why-info');
    if (why) {
      // ONE compact line (owner correction 2026-11-14: no paragraph), the longer
      // explanations live in the tiles and the row hints.
      // the warning hides behind the (i) in the scan line below.
      const sc = statusCounts();
      const bits = [];
      if (counts.raw) bits.push(counts.raw + ' exposed');
      if (healable) bits.push(healable + ' connections ready for Repair');
      if (sc['stale ref']) bits.push(sc['stale ref'] + ' missing keys to restore in the app');
      if (counts.drift) bits.push(counts.drift + ' out of sync or disconnected');
      if (needsUrl) bits.push(needsUrl + ' need an endpoint in Vault');
      const warn = bits.length ? bits.join(' · ') + '.' : '';
      why.textContent = warn || (state.scan?.apps?.length ? 'Everything is healthy — nothing needs action.' : 'Scan for apps or add an app to check its configuration.');
      const open = whyInfo && whyInfo.getAttribute('aria-expanded') === 'true';
      why.classList.toggle('hidden', !!warn && !open);
      if (whyInfo) {
        whyInfo.classList.toggle('hidden', !warn);
        if (!warn) whyInfo.setAttribute('aria-expanded', 'false');
      }
    }

    updateWarnStrip();
  }

  function updateWarnStrip() {
    const strip = $('home-warn-strip');
    const run = state.lastRun;
    if (!run || !run.skipped) { strip.classList.add('hidden'); return; }
    strip.classList.remove('hidden');
    const count = $('warn-strip-count');
    count.textContent = `${run.skipped} key${run.skipped === 1 ? '' : 's'} skipped`;
    count.title = warnStripText(run).replace(/^ — /, '');
    $('btn-warn-fix').hidden = healableCount() === 0;
  }

  function bindWarnStrip() {
    $('btn-warn-history').addEventListener('click', () => void openHistoryReceipt(state.lastRun?.historyEventId));
    $('btn-warn-fix').addEventListener('click', () => {
      setOverview('keys');
      const fixAll = $('btn-fix-all');
      fixAll.scrollIntoView({ behavior: 'smooth', block: 'center' });
      fixAll.focus();
      const tile = $('tile-overview');
      tile.classList.remove('flash');
      void tile.offsetWidth; // restart the animation on repeated clicks
      tile.classList.add('flash');
    });
  }

  return {
    appNameOf, countByGroup, unassignedCreds, keyAction, actionTargets, cloakableCount, updateActionButtons, updateWarnStrip, bindWarnStrip,
  };
};

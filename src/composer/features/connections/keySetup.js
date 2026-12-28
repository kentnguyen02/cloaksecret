'use strict';

const createComposerKeySetup = ({
  $, state, detectSecrets, isReference, authHeaders, api, setStatus, keysOf, acLaneModel,
  renderAppConnect, loadMatrix, loadCreds, renderMatrix, toast, openHistoryReceipt,
}) => {
  const acEndpoint = $('ac-endpoint');
  const acProtocol = $('ac-protocol');
  const acModel = $('ac-model');
  const acModels = $('ac-models');
  const findModels = $('ac-find-models');
  const acKey = $('ac-key');
  let acNameValue = '';
  const acAutoCloaked = new Set(); // values minted or minting this session, the create route never dedupes
  const acSaveFlights = new Map();
  let acInstallPending = false;
  const acReceipt = $('ac-receipt');
  const acWrite = $('btn-ac-write');

  // ---- App Connect: write the composer-cloaked key into the apps you pick -----------------
  // Owner scope 2026-11-24: one key, cloaked once in the task composer, is written into the
  // picked apps' own configs. That write (reference in the key line, proxy base URL in the
  // URL line) is the manual paste this replaces. The server owns matching and probing: the
  // page never sends an app's key anywhere.
  function acSecret() {
    const typed = acKey ? acKey.value.trim() : '';
    if (!typed && state.acCapture) return state.acCapture;
    if (typed && !isReference(typed)) return state.storedSecrets.find(s => s.value === typed) || { value: typed, reference: null, provider: 'generic' };
    return null;
  }

  function acProxyBase(rawUrl) {
    const base = (state.scan && state.scan.proxyUrl) || '';
    let p = '';
    try { p = new URL(rawUrl || '').pathname || ''; } catch { p = ''; }
    if (!base) return '';
    const root = base.replace(/\/+$/, '');
    const tail = p && p !== '/' ? p.replace(/\/+$/, '') : '';
    return root + tail;
  }

  // The v1.56 paste auto-cloak, carried into the key well (owner flow contract 2026-11-26):
  // pasting the real key vaults it within ~150 ms so composer 2 shows the REAL cloak key
  // immediately instead of a promise to mint one. One credential per distinct value per
  // session; /admin/credentials never dedupes, so the guard lives here. The mint stays
  // UNBOUND on purpose: the endpoint field may still be half-typed, and a credential
  // bound to the wrong destination can never be repointed (destination_mismatch at pick).
  async function acSaveKey(typed, { name, provider, upstreamUrl } = {}) {
    const captureId = !typed && state.acCapture?.captureId;
    const existing = typed && state.storedSecrets.find(s => s.value === typed);
    if (existing && existing.reference && (!upstreamUrl || existing.upstreamUrl === upstreamUrl)) return existing;
    if (acSaveFlights.has(typed)) {
      const pending = await acSaveFlights.get(typed);
      if (!upstreamUrl || pending.upstreamUrl === upstreamUrl) return pending;
    }
    const flight = (async () => {
      const res = await api('/admin/swap', {
        method: 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ ...(captureId ? { captureId } : { value: typed }), provider: provider || 'generic', name, upstreamUrl: upstreamUrl || undefined }),
      });
      if (res.status !== 200) throw new Error((res.body && res.body.error) || ('HTTP ' + res.status));
      if (!res.body.reference) {
        throw new Error(res.body.note || 'No CredLoop reference was created for this value.');
      }
      if (upstreamUrl && (res.body.routing !== 'proxy' || /already-bound/.test(res.body.note || ''))) {
        throw new Error(res.body.note || 'The stored key is not bound to the selected endpoint.');
      }
      const secret = { id: res.body.id, saveProof: res.body.saveProof, value: typed, reference: res.body.reference, provider: res.body.provider || 'generic',
        routing: res.body.routing, upstreamHost: res.body.upstreamHost, note: res.body.note, upstreamUrl: upstreamUrl || existing?.upstreamUrl,
        historyEventId: res.body.historyEventId };
      if (captureId) return secret;
      const existingIndex = state.storedSecrets.findIndex(s => s.value === typed);
      if (existingIndex >= 0) state.storedSecrets[existingIndex] = { ...state.storedSecrets[existingIndex], ...secret };
      else state.storedSecrets.push(secret);
      acAutoCloaked.add(typed);
      renderAppConnect();
      void loadMatrix();
      return secret;
    })();
    acSaveFlights.set(typed, flight);
    try { return await flight; }
    finally { acSaveFlights.delete(typed); }
  }

  async function acAutoCloak(value) {
    const typed = value === undefined ? (acKey ? acKey.value.trim() : '') : value.trim();
    if (!typed || isReference(typed)) return;
    if (state.storedSecrets.some(s => s.value === typed) || acSaveFlights.has(typed)) return;
    const findings = detectSecrets ? detectSecrets(typed).filter(f => !isReference(f.value)) : [];
    const tokenShaped = /^[A-Za-z0-9_-]{16,}$/.test(typed);
    if (!findings.length && !tokenShaped) return;
    acAutoCloaked.add(typed);
    try {
      await acSaveKey(typed);
      if (acKey.value.trim() === typed && !acInstallPending && !state.copyingHandoff) toast('Key saved in Vault.', 'ok');
    } catch {
      acAutoCloaked.delete(typed);
      if (acKey.value.trim() === typed) toast('Could not save the pasted key. Check the CredLoop service.', 'err');
    }
  }
  const debouncedAcAutoCloak = (() => {
    let t = null;
    return value => {
      clearTimeout(t);
      t = value === null ? null : setTimeout(() => void acAutoCloak(value), 150);
    };
  })();

  function acReferenceDisplay(secret) {
    if (!secret) return '—';
    if (secret.reference) return secret.reference;
    const typed = acKey ? acKey.value.trim() : '';
    if (typed && acAutoCloaked.has(typed)) {
      const findings = detectSecrets ? detectSecrets(typed).filter(f => !isReference(f.value)) : [];
      const tag = (((findings[0] && findings[0].provider) || 'generic').toString().toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 24)) || 'GENERIC';
      return 'CREDLOOP-' + tag + '_…';
    }
    return 'will be minted on write';
  }

  function acFacts(app) {
    const keys = keysOf(app);
    return { keys, cloaked: keys.filter(k => !k.readOnly && k.status === 'cloaked' && !k.disconnected) };
  }

  // Path A: the app's logo, catalog's official SVG, a machine-
  // extracted PNG (data URI from the scan), or ONE neutral generic tile. No letter
  // marks, no crafted art, no runtime fetch.
  function receiveShieldCopy(copy, reloaded = performance.getEntriesByType('navigation')[0]?.type === 'reload', request) {
    // Poll, focus and SSE replies can arrive out of order.
    if (request !== undefined) {
      if (request < state.lastShieldReply) return;
      state.lastShieldReply = request;
    }
    if (acInstallPending || state.copyingHandoff) return;
    const first = !state.copyInitialized;
    state.copyInitialized = true;
    if (!copy && state.acCapture) {
      state.acCapture = null;
      acKey.placeholder = 'sk-…';
      renderAppConnect();
    }
    if (!copy || state.lastCopy === copy.captureId) return;
    state.lastCopy = copy.captureId;
    if (first && reloaded) return;
    if (state.acCapture?.id !== copy.id) {
      acEndpoint.value = '';
      acProtocol.value = '';
      acNameValue = '';
      clearModels();
      state.acSelected.clear();
    }
    state.acCapture = copy;
    acKey.value = '';
    acKey.placeholder = '••••••••••••••••  ·  Protected by Shield';
    setKeyMasked(true);
    renderAppConnect();
    if (!first) {
      toast('Shield saved a key. Set its endpoint in Cloak Keys.', 'ok');
      void loadCreds().then(ok => { if (ok) renderMatrix(); });
    }
  }

  function acResolvedProtocol(apps, upstreamUrl) {
    const hints = new Set();
    for (const app of apps) {
      for (const target of builtinMatches(app, upstreamUrl)) {
        if (['openai', 'anthropic'].includes(target.protocol)) hints.add(target.protocol);
      }
      for (const key of acFacts(app).keys) {
        const selected = key.apiProtocol;
        if (!['openai', 'anthropic'].includes(selected) || !key.cloakEligibility?.ready) continue;
        const hint = resolveProtocol({ url: key.baseUrl, selected });
        if (hint.baseUrl && hint.baseUrl === resolveProtocol({ url: upstreamUrl, selected }).baseUrl) hints.add(selected);
      }
    }
    return hints;
  }

  function acReceiptData() {
    const apps = (state.scan && state.scan.apps) || [];
    const picked = [...state.acSelected].map(id => apps.find(a => a.id === id)).filter(Boolean);
    const keys = picked.length ? acFacts(picked[0]).keys.filter(k => !k.readOnly && k.cloakEligibility?.ready !== false) : [];
    const endpoint = acEndpoint.value.trim();
    const raw = !endpoint && picked.length === 1 && keys.length === 1 ? keys[0] : {};
    const typed = acNameValue.trim();
    const url = endpoint || raw.baseUrl || '';
    const resolved = resolveProtocol({ url });
    const upstreamUrl = resolved.baseUrl || url;
    const providerId = raw.providerBlock || raw.provider || customProviderId('', upstreamUrl);
    const detected = acSecret() && endpoint && !resolved.protocol && resolved.error === 'protocol-required'
      ? acResolvedProtocol(apps, upstreamUrl) : new Set();
    const automatic = endpoint && acSecret() ? resolved.protocol : null;
    const dual = detected.size === 2;
    const selectedHints = dual ? acResolvedProtocol(picked, upstreamUrl) : detected;
    const inferred = automatic || (selectedHints.size === 1 ? [...selectedHints][0] : null);
    const manual = acProtocol.value && acProtocol.value !== 'auto' ? acProtocol.value : null;
    const existingProtocol = !endpoint && (raw.apiProtocol || resolved.protocol);
    const protocol = manual || inferred || existingProtocol || 'auto';
    const matches = picked.map(app => builtinMatches(app, upstreamUrl));
    const first = matches[0]?.[0];
    const builtinOnly = matches.length > 0 && matches.every(rows => rows.length === 1);
    const fixed = builtinOnly && matches.every(([row]) => row.id === first.id && row.name === first.name);
    const labels = matches.map((rows, i) => rows.length === 1 ? picked[i].name + ' · ' + rows[0].name + ' (' + rows[0].id + ', Built-in)'
      : rows.length > 1 ? picked[i].name + ' · Multiple matches' : '').filter(Boolean);
    if (URL.canParse(upstreamUrl)) {
      const host = new URL(upstreamUrl).hostname;
      for (const app of picked) {
        if (app.serviceKeys?.some(key => key.hosts.includes(host))) labels.push(app.name + ' · Service key on this host');
      }
    }
    return { picked, fixed, builtinOnly, mixedProviders: !builtinOnly && matches.some(rows => rows.length === 1),
      labels, providerId: fixed ? first.id : providerId,
      providerName: fixed ? first.name : typed || raw.providerName || providerId || '',
      upstreamUrl, protocol, inferred, dual, modelId: acModel.value.trim(), baseUrl: upstreamUrl ? acProxyBase(upstreamUrl) : '' };
  }

  function renderAcReceipt() {
    if (!acReceipt) return;
    const restoreNameFocus = document.activeElement?.id === 'ac-prov-name';
    const nameSelection = restoreNameFocus ? [document.activeElement.selectionStart, document.activeElement.selectionEnd, document.activeElement.selectionDirection] : null;
    const secret = acSecret();
    const { fixed, builtinOnly, mixedProviders, labels, providerId, providerName,
      baseUrl, inferred, dual } = acReceiptData();
    if (acProtocol.options?.[0]) {
      acProtocol.options[0].textContent = dual ? 'OpenAI + Anthropic' : inferred === 'anthropic' ? 'Anthropic Messages'
        : inferred === 'openai' ? 'OpenAI-compatible' : inferred === 'gemini' ? 'Gemini · Unsupported'
          : 'Choose protocol';
    }
    acReceipt.textContent = '';

    const nameDt = document.createElement('dt');
    nameDt.textContent = 'name';
    const nameDd = document.createElement('dd');
    const nameInput = document.createElement('input');
    nameInput.className = 'prov-name';
    nameInput.id = 'ac-prov-name';
    nameInput.type = 'text';
    nameInput.spellcheck = false;
    nameInput.autocomplete = 'off';
    nameInput.setAttribute('aria-label', mixedProviders ? 'Custom provider name' : 'Provider name');
    nameInput.value = builtinOnly && !fixed ? 'Set by each app' : providerName;
    nameInput.readOnly = builtinOnly;
    nameInput.placeholder = providerId || 'Provider name';
    const fitName = () => { nameInput.style.width = Math.max(14, (nameInput.value || nameInput.placeholder).length + 1) + 'ch'; };
    nameInput.addEventListener('input', () => {
      if (nameInput.readOnly) return;
      acNameValue = nameInput.value;
      fitName();
    });
    nameInput.addEventListener('blur', () => {
      if (!nameInput.value.trim()) {
        acNameValue = '';
        nameInput.value = acReceiptData().providerName;
        fitName();
      }
    });
    nameDd.appendChild(nameInput);
    if (labels.length) {
      const hint = document.createElement('span');
      hint.className = 'dim';
      hint.textContent = fixed ? ' · Built-in' : ' · ' + labels.join(' · ');
      nameDd.appendChild(hint);
    }
    acReceipt.append(nameDt, nameDd);
    fitName();

    const rows = [
      ['provider id', builtinOnly && !fixed ? 'Set by each app' : providerId || '—', !builtinOnly && !providerId],
      ['base_url', baseUrl || '—', !baseUrl],
      ['reference', acReferenceDisplay(secret), !secret],
    ];
    for (const [label, value, dim] of rows) {
      const dt = document.createElement('dt');
      dt.textContent = label;
      const dd = document.createElement('dd');
      if (dim) dd.classList.add('dim');
      if (label === 'reference') dd.classList.add('ref');
      dd.textContent = value;
      acReceipt.append(dt, dd);
    }
    if (restoreNameFocus) {
      const replacement = $('ac-prov-name');
      replacement.focus({ preventScroll: true });
      replacement.setSelectionRange(...nameSelection);
    }
  }
  function offerRepoStar(results) {
    if (!results.some(r => r.status === 'cloaked') ||
        results.some(r => !['cloaked', 'already-cloaked'].includes(r.status))) return;
    const banner = $('repo-invite');
    const dismiss = $('dismiss-repo-invite');
    if (!banner || !dismiss) return;
    try {
      const key = 'credloop.starInvitationShown';
      if (localStorage.getItem(key)) return;
      localStorage.setItem(key, '1');
    } catch { return; }
    dismiss.onclick = () => { banner.hidden = true; };
    banner.hidden = false;
  }

  async function acWriteToApps() {
    const key = acKey ? acKey.value.trim() : '';
    const lane = acLaneModel();
    const apps = lane.live.filter(app => state.acSelected.has(app.id) && lane.tickable(app)).map(app => app.id);
    const captureId = !key && state.acCapture?.captureId;
    if (captureId && !acEndpoint.value.trim()) return setStatus('warn', 'Enter a provider endpoint first.');
    if (!captureId && (!key || isReference(key))) { setStatus('warn', 'Paste the plain-text key and its endpoint first.'); if (acKey) acKey.focus(); return; }
    if (!apps.length) { setStatus('warn', 'Pick at least one app that should receive this key.'); return; }
    if (acInstallPending) return;
    const snapshot = { key, modelId: acModel.value.trim(), protocol: acProtocol.value, endpoint: acEndpoint.value.trim(), name: acNameValue.trim(), apps };
    const effectiveProtocol = acReceiptData().protocol;
    if (resolveProtocol({ url: snapshot.endpoint }).protocol === 'gemini') {
      setStatus('warn', 'Gemini Native is not supported here. Use an OpenAI-compatible or Anthropic Messages endpoint.');
      return;
    }
    acInstallPending = true;
    acWrite.disabled = true;
    try {
      const submit = (apps, confirmReplacement) => api('/admin/apps/cloak-pick', {
        method: 'POST',
        headers: authHeaders({ 'content-type': 'application/json' }),
        body: JSON.stringify({ ...(captureId ? { captureId } : { value: snapshot.key }), displayName: snapshot.name,
          modelId: snapshot.modelId || undefined, upstreamUrl: snapshot.endpoint || undefined,
          protocol: snapshot.endpoint || snapshot.protocol ? effectiveProtocol : undefined, apps, confirmReplacement }),
      });
      const res = await submit(snapshot.apps);
      if (!res.ok) {
        const hint = res.body && res.body.hint ? ' — ' + res.body.hint : '';
        setStatus('error', 'Write failed: ' + ((res.body && res.body.error) || ('HTTP ' + res.status)) + hint + '. Nothing was written.', 'Install failed. Check the details in Cloak Keys.');
        return;
      }
      const body = res.body;
      let latestScan = body.scan;
      let receiptId = body.historyEventId;
      const appsById = new Map((state.scan?.apps || []).map(app => [app.id, app.name]));
      const unchanged = () => snapshot.modelId === acModel.value.trim() && snapshot.protocol === acProtocol.value && snapshot.key === acKey.value.trim() && snapshot.endpoint === acEndpoint.value.trim()
        && snapshot.name === acNameValue.trim() && snapshot.apps.length === state.acSelected.size
        && snapshot.apps.every(id => state.acSelected.has(id));
      for (const result of body.results || []) {
        if (result.error !== 'confirmation-required' || !snapshot.apps.includes(result.app)) continue;
        const { app, providerId, confirmationToken: token } = result;
        const name = result.appName || appsById.get(app) || app;
        const accepted = unchanged() && await new Promise(resolve => askConfirm(
          'Replace the existing key for ' + providerId + ' in ' + name + '? This changes the key the app uses.',
          () => resolve(true), () => resolve(false)));
        if (!accepted || !unchanged()) {
          result.detail = 'The existing key was kept.';
          continue;
        }
        try {
          const retry = await submit([app], { app, providerId, token });
          latestScan = retry.ok ? retry.body.scan : null;
          if (retry.body?.historyEventId) receiptId = retry.body.historyEventId;
          const updated = retry.ok && retry.body.results?.find(row => row.app === app);
          if (updated && updated.error !== 'confirmation-required') Object.assign(result, updated, { detail: updated.detail, error: updated.error });
          else result.detail = 'Check the current app settings before trying again.';
        } catch { latestScan = null; result.detail = 'Could not confirm the change. Rescan the app.'; }
      }
      const outcomes = new Map();
      for (const result of body.results || []) {
        const group = outcomes.get(result.app) || { successes: [], issues: [] };
        if (result.status === 'inserted' || result.status === 'cloaked') group.successes.push(result.status);
        else if (result.status === 'already-cloaked') group.successes.push('already');
        else group.issues.push({ status: result.status, detail: result.detail || result.error || 'No reason was provided.' });
        outcomes.set(result.app, group);
      }
      const failedIds = new Set((body.results || []).filter(r => !['inserted', 'cloaked', 'already-cloaked'].includes(r.status)).map(r => r.app));
      const resultIds = new Set((body.results || []).map(r => r.app));
      const successfulIds = new Set(snapshot.apps.filter(id => resultIds.has(id) && !failedIds.has(id)));
      const selectionUnchanged = unchanged();
      if (selectionUnchanged) for (const appId of successfulIds) state.acSelected.delete(appId);
      const summary = snapshot.apps.map(id => {
        const name = appsById.get(id) || id;
        const group = outcomes.get(id);
        if (!group) return name + ': failed — no result was returned.';
        const parts = [];
        if (group.successes.includes('inserted')) parts.push('installed · awaiting connection');
        else if (group.successes.includes('cloaked')) parts.push('installed');
        if (group.successes.includes('already')) parts.push('already configured');
        for (const issue of group.issues) parts.push((issue.status || 'failed') + ' — ' + issue.detail);
        return name + ': ' + parts.join('; ');
      });
      const hasIssue = snapshot.apps.some(id => !successfulIds.has(id));
      if (!hasIssue && selectionUnchanged && snapshot.modelId === acModel.value.trim() && snapshot.protocol === acProtocol.value && snapshot.key === acKey.value.trim() && snapshot.endpoint === acEndpoint.value.trim() && snapshot.name === acNameValue.trim()) {
        acKey.value = '';
        if (captureId) { state.acCapture = null; acKey.placeholder = 'sk-…'; }
        clearModels();
        state.acSelected.clear();
        setKeyMasked(true);
      }
      renderAppConnect();
      if (body.credentialId) summary.unshift('Key saved in Vault');
      setStatus(hasIssue ? 'warn' : 'cloaked', summary.join('\n'), null);
      toast(summary.join(' · '), hasIssue ? 'warn' : 'ok', receiptId
        ? { actionLabel: 'History → details', actionFn: () => void openHistoryReceipt(receiptId) } : undefined);
      if (!hasIssue && selectionUnchanged) offerRepoStar(body.results || []);
      void loadMatrix({ scan: latestScan });
    } catch (e) {
      setStatus('error', e && e.message ? 'Service unreachable or credential save failed — ' + e.message : 'Service unreachable — nothing was written.', 'Could not confirm installation. Check Vault before retrying.');
    } finally {
      acInstallPending = false;
      acWrite.disabled = !acSecret() || !state.acSelected.size;
    }
  }

  function acHandoffText(secret, names, providerName, providerId, baseUrl, handoff = {}) {
    const apps = (handoff.apps || []).map(app => `- ${app.name || app.id}: ${app.reference || 'reference assigned during install'}`);
    const appLines = apps.length ? apps : names.map(name => `- ${name}: reference assigned during install`);
    return `CredLoop setup for: ${names.join(', ')}\nProvider name: ${providerName || providerId}\nProvider ID: ${providerId}\nProtocol: ${handoff.protocol || 'auto'}\nModel: ${handoff.modelId || '(selected app model)'}\nProxy URL: ${handoff.proxyUrl || baseUrl}\nVault reference: ${secret.reference}\nHandoff ID: ${handoff.handoffId || '(not available)'}\nApp destinations and references:\n${appLines.join('\n')}\n\nInstruction for the receiving AI agent:\nUse only the approved handoff scope above. Configure the listed apps through the CredLoop MCP tools, using each app's own reference; do not install into any other app. Do not request, reveal, log, or write the real API key, and do not read consumer config values. Call cloak_verify_consumer after installation and report only app, reference, protocol, model, proxy URL, and verification status.`;
  }

  // ---- Confirm before any destructive App Connect action --------------------------------
  let acConfirmAction = null;
  function askConfirm(text, fn, cancel, installDetails) {
    const dlg = $('ac-dialog');
    if (!dlg) return cancel?.();
    if (acConfirmAction) closeAcConfirm();
    const action = text.match(/^(Repair|Forget|Disconnect|Remove|Delete|Replace|Reconnect|Restore|Install|Cloak|Undo)\b/)?.[1];
    $('btn-ac-confirm').textContent = action || (text.includes('local OpenCode') ? 'Allow scan' : 'Continue');
    const message = $('ac-dialog-text');
    message.textContent = text;
    if (installDetails) {
      const title = document.createElement('strong');
      title.textContent = text;
      const detail = document.createElement('span');
      detail.textContent = installDetails.description;
      const note = document.createElement('small');
      note.textContent = 'Undo supported changes in Settings within 10 minutes in this tab.';
      message.replaceChildren(title, detail);
      if (installDetails.model) {
        const model = document.createElement('span');
        model.textContent = 'Model · ' + installDetails.model;
        message.append(model);
      }
      message.append(note);
    }
    acConfirmAction = { fn, cancel };
    dlg.classList.remove('hidden');
    dlg.showModal();
    $('btn-ac-cancel').focus();
  }
  function closeAcConfirm() {
    const dlg = $('ac-dialog');
    if (dlg) { dlg.close(); dlg.classList.add('hidden'); }
    $('btn-ac-cancel').textContent = 'Cancel';
    $('btn-ac-confirm').hidden = false;
    $('btn-ac-confirm').disabled = false;
    $('restore-choices').replaceChildren();
    const pending = acConfirmAction;
    acConfirmAction = null;
    pending?.cancel?.();
  }
  function previewInstall() {
    const lane = acLaneModel();
    const apps = lane.live.filter(a => state.acSelected.has(a.id) && lane.tickable(a));
    if (!apps.length || !acSecret()) return;
    const snapshot = () => JSON.stringify([acKey.value, state.acCapture?.captureId, acModel.value, acProtocol.value,
      acReceiptData().protocol, acEndpoint.value, acNameValue, [...state.acSelected]]);
    const before = snapshot();
    askConfirm('Install in ' + apps.map(a => a.name).join(', ') + '?', () => {
      if (before === snapshot()) void acWriteToApps();
      else toast('Selection changed. Review the apps again.', 'warn');
    }, undefined, {
      description: 'The selected apps will use this key through CredLoop’s local proxy.',
      model: acModel.value.trim(),
    });
  }

  let modelRevision = 0;
  function clearModels() {
    modelRevision++;
    acModels.replaceChildren();
    acModel.value = '';
  }
  // A11 (audit 2026-11-28, finding F05-2): the pasted key is masked by default so it is not
  // legible on screen, on a screen share, or in a screenshot. The reveal is explicit and
  // keyboard reachable; it only flips the field's rendering type, never the value the rest
  // of the page reads (acSecret/auto-cloak see the same string either way).
  // the eye button is gone; the field itself is the reveal control.
  // Hover shows the key in place, leaving or blurring masks it again. The reveal only
  // flips the field's rendering type, never the value the rest of the page reads.
  function setKeyMasked(masked) {
    if (!acKey) return;
    acKey.type = masked ? 'password' : 'text';
  }
  const isInstallPending = () => acInstallPending;
  const focusKeyInput = () => acKey.focus({ preventScroll: true });

  function updateInstallButton() {
    acWrite.textContent = 'Install to your AI agent';
    acWrite.disabled = acInstallPending || !acSecret() || !state.acSelected.size;
  }

  function bindCloakOnly() {
    const acCloakOnly = $('btn-ac-cloak-only');
    if (acCloakOnly) acCloakOnly.addEventListener('click', async () => {
      const key = acKey ? acKey.value.trim() : '';
      if (!state.acCapture && (!key || isReference(key))) { setStatus('warn', 'Paste the plain-text key first, not a CredLoop reference.'); if (acKey) acKey.focus(); return; }
      const receipt = acReceiptData();
      const selected = receipt.picked;
      if (!receipt.upstreamUrl || !receipt.baseUrl) { setStatus('warn', 'Enter a provider endpoint before copying the handoff.'); return; }
      if (!selected.length) { setStatus('warn', 'Pick at least one app for the handoff.'); return; }
      acCloakOnly.disabled = state.copyingHandoff = true;
      let secret;
      try { secret = await acSaveKey(key, { name: acNameValue.trim() || undefined, provider: receipt.providerId || undefined, upstreamUrl: receipt.upstreamUrl }); }
      catch (e) {
        setStatus('error', 'Could not vault the key — ' + ((e && e.message) || 'CredLoop service unavailable.'), 'Could not save the key. Check the CredLoop service.');
        acCloakOnly.disabled = state.copyingHandoff = false;
        return;
      }
      try {
        if (secret.note && secret.note.startsWith('already-bound:')) {
          setStatus('warn', 'This credential is already bound to a different destination. Nothing was copied.');
          return;
        }
        const handoffRes = await api('/admin/history/handoff', { method: 'POST', headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify({ credentialId: secret.id, saveProof: secret.saveProof, apps: selected.map(app => app.id), providerId: receipt.providerId,
            providerName: receipt.providerName, protocol: receipt.protocol, modelId: receipt.modelId || undefined,
            upstreamUrl: receipt.upstreamUrl, proxyUrl: receipt.baseUrl }) });
        if (!handoffRes.ok || !handoffRes.body?.handoffId) throw new Error(handoffRes.body?.error || 'Could not save the approved handoff scope.');
        const text = acHandoffText(secret, selected.map(app => app.name), receipt.providerName, receipt.providerId, receipt.baseUrl, handoffRes.body);
        await navigator.clipboard.writeText(text);
        const ack = await api('/admin/history/handoff/copied', { method: 'POST', headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify({ handoffId: handoffRes.body.handoffId }) }).catch(() => null);
        setStatus('cloaked', 'CredLoop setup instructions copied for ' + selected.map(app => app.name).join(', ') + '.', null);
        if (ack?.ok && ack.body?.historyEventId) {
          toast('Setup handoff copied. App configurations were not changed.', 'ok', {
            actionLabel: 'History → details', actionFn: () => void openHistoryReceipt(ack.body.historyEventId),
          });
        } else {
          toast('Setup handoff copied, but its activity receipt could not be saved.', 'warn');
        }
      } catch (e) {
        setStatus('error', e && e.name === 'NotAllowedError' ? 'Clipboard permission denied — the key remains safely vaulted; try copying again.' : 'Could not copy the CredLoop handoff. The key remains safely vaulted.' + (e && e.message ? ' ' + e.message : ''), 'Key saved in Vault. Setup instructions were not copied.');
      } finally { acCloakOnly.disabled = state.copyingHandoff = false; }
    });
  }

  function bindConfirmation() {
    $('btn-ac-cancel').addEventListener('click', closeAcConfirm);
    $('btn-ac-confirm').addEventListener('click', () => {
      const fn = acConfirmAction?.fn;
      acConfirmAction = null;
      closeAcConfirm();
      if (fn) void fn();
    });
    $('ac-dialog').addEventListener('cancel', ev => { ev.preventDefault(); closeAcConfirm(); });

    const restoreSwitch = $('restore-connections');
    restoreSwitch?.closest('details')?.addEventListener('toggle', () => {
      if (restoreSwitch.getAttribute('aria-checked') === 'true' &&
          state.scan?.apps?.some(a => acFacts(a).cloaked.length)) {
        restoreSwitch.disabled = false;
        restoreSwitch.setAttribute('aria-checked', 'false');
      }
    });
    restoreSwitch?.addEventListener('click', () => {
      const choices = (state.scan?.apps || []).map(app => ({
        id: app.id, name: app.name,
        targets: keysOf(app).filter(k => k.kind === 'ref' && k.status === 'cloaked').map(k => k.targetId),
      })).filter(a => a.targets.length);
      const selected = new Set(choices.map(a => a.id));
      const result = $('restore-result');
      askConfirm(choices.length
        ? 'Restore selected apps? They will use the original endpoints and may store keys as plain text. Vault entries stay saved.'
        : 'Restore connections · No connected apps listed. Check again before finishing.', async () => {
        const apps = choices.filter(a => selected.has(a.id)).map(({ id, targets }) => ({ id, targets }));
        if (choices.length && !apps.length) return;
        restoreSwitch.disabled = true;
        result.textContent = 'Checking connections…';
        let completed = false;
        try {
          const res = await api('/admin/apps/restore-connections', { method: 'POST',
            headers: authHeaders({ 'content-type': 'application/json' }),
            body: JSON.stringify(apps.length ? { apps } : { checkEmpty: true }) });
          completed = res.ok && res.body?.ok === true && res.body?.remaining === false && apps.length === choices.length;
          restoreSwitch.setAttribute('aria-checked', String(completed));
          const lines = (res.body?.results || []).filter(r => r.app).map(r =>
            (choices.find(a => a.id === r.app)?.name || r.app) + (r.ok ? ' · Restored' : ' · Review in Vault'));
          result.textContent = lines.join('\n') || (completed ? 'No remaining connections.' : 'Rescan and review the connections in Vault.');
          if (lines.length && res.body?.remaining !== false) result.textContent += '\nOther connections need review in Vault.';
          if (apps.length && lines.length) result.textContent += '\nReload changed apps.';
        } catch {
          result.textContent = 'Could not verify the result. Review Vault before retrying.';
        } finally {
          restoreSwitch.disabled = completed;
          await loadMatrix({ force: true }).catch(() => {});
        }
      });
      const list = $('restore-choices');
      for (const choice of choices) {
        const label = document.createElement('label');
        const box = document.createElement('input');
        box.type = 'checkbox';
        box.checked = true;
        box.addEventListener('change', () => {
          if (box.checked) selected.add(choice.id);
          else selected.delete(choice.id);
          $('btn-ac-confirm').disabled = selected.size === 0;
        });
        label.append(box, choice.name + ' · ' + choice.targets.length + (choice.targets.length === 1 ? ' key' : ' keys'));
        list.appendChild(label);
      }
    });
  }

  function bindInputs() {
    $('btn-ac-write').addEventListener('click', previewInstall);
    acKey.addEventListener('input', clearModels);
    acProtocol.addEventListener('change', clearModels);
    findModels.addEventListener('click', async () => {
      const value = acKey.value.trim(), upstreamUrl = acEndpoint.value.trim();
      const captureId = !value && state.acCapture?.captureId;
      if ((!value && !captureId) || !upstreamUrl) return setStatus('warn', 'Enter a key and endpoint first.');
      const protocol = acReceiptData().protocol;
      if (protocol === 'auto') return setStatus('warn', 'Choose an API protocol first.');
      const revision = modelRevision;
      findModels.disabled = true;
      findModels.textContent = 'Loading…';
      try {
        const res = await api('/admin/apps/models', {
          method: 'POST', headers: authHeaders({ 'content-type': 'application/json' }),
          body: JSON.stringify({ ...(captureId ? { captureId } : { value }), upstreamUrl, protocol }),
        });
        if (revision !== modelRevision || protocol !== acReceiptData().protocol) return;
        if (res.body?.error === 'protocol-required') return setStatus('warn', 'Choose an API protocol first.');
        if (!res.ok) throw new Error();
        acModels.replaceChildren(...res.body.models.map(id => new Option(id, id)));
        if (!res.body.models.length) return setStatus('warn', 'No models listed. Enter a model ID manually.');
        acModel.focus();
        setStatus('idle', res.body.models.length + ' models found. Choose one in Model ID.');
      } catch {
        if (revision === modelRevision) setStatus('warn', 'Could not list models. Enter a model ID manually.');
      } finally {
        findModels.disabled = false;
        findModels.textContent = 'Find models';
      }
    });
    acEndpoint.addEventListener('input', () => {
      clearModels();
      acProtocol.value = '';
      renderAcReceipt();
    });
    acProtocol.addEventListener('change', () => renderAcReceipt());
    acKey.addEventListener('input', (event) => {
      if (state.acCapture) { state.acCapture = null; acKey.placeholder = 'sk-…'; }
      renderAcReceipt();
      acWrite.disabled = acInstallPending || !acSecret() || !state.acSelected.size;
      if (event.inputType === 'insertFromPaste') debouncedAcAutoCloak(acKey.value.trim());
      else debouncedAcAutoCloak(null);
    });

    if (acKey) {
      // the hover state lives in a flag rather than a :hover query at paste time, so the
      // paste handler never depends on a CSS state lookup inside the event.
      let keyHovered = false;
      setKeyMasked(true);
      acKey.addEventListener('mouseenter', () => { keyHovered = true; setKeyMasked(false); });
      acKey.addEventListener('mouseleave', () => { keyHovered = false; setKeyMasked(true); });
      acKey.addEventListener('blur', () => setKeyMasked(true));
      // pasting masks again so a shoulder doesn't catch the value; but when the pointer is
      // already over the field no new mouseenter fires, so a blanket mask would leave it
      // stuck masked while hovered.
      acKey.addEventListener('paste', () => { if (!keyHovered) setKeyMasked(true); });
    }
  }

  return {
    receiveShieldCopy, acFacts, renderAcReceipt,
    focusKeyInput, isInstallPending, updateInstallButton, askConfirm, bindCloakOnly, bindConfirmation, bindInputs,
  };
};

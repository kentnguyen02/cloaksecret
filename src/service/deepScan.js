'use strict';

const fs = require('node:fs');
const crypto = require('node:crypto');
const { approvedDeepFile, fileStamp } = require('../cloak-core/agentDiscovery');

const MAX_FILES = 8;
const MAX_BYTES = 8 * 1024 * 1024;
const MAX_JOBS = 64;
const DEADLINE_MS = 8000;
const MAX_PUBLIC_ROUTES_PER_PROVIDER = 12;
const PUBLIC_ENDPOINT_SEGMENTS = new Set([
  'api', 'chat', 'completions', 'embeddings', 'inference', 'messages', 'models',
  'openai', 'anthropic', 'proxy', 'responses', 'v1', 'v1beta', 'v2',
]);
const DEEP_SCAN_REASONS = Object.freeze({
  'service-version': 'This service version is unverified. Only metadata was read.',
  'service-registration': 'Restart OpenCode Desktop and scan again to refresh its registration.',
  'saved-selection-unavailable': 'Could not read saved active API keys from the local database.',
  'service-owner': 'Open Desktop under your account, then rescan to confirm its local process.',
  'service-permission': 'Check your account permissions, then restart Desktop and rescan.',
  'service-unavailable': 'Open Desktop and wait for its local service, then rescan.',
  'service-api': 'Update Cloak to read this service response, then rescan.',
  'service-limit': 'The local service returned too much data. Narrow the provider or model list, then rescan.',
  'service-changed': 'The local service changed during the scan. Rescan apps.',
  'config-changed': 'A selected file changed during the scan. Rescan apps.',
  'scope-changed': 'Folder access changed during the scan. Approve the folder again and rescan.',
  'service-read-failed': 'Could not read the local service. Check that OpenCode Desktop is running.',
  'scan-no-readable-config': 'Deep Scan could not read the selected files. Check file access and rescan.',
  'scan-timeout': 'Deep Scan timed out. Select fewer files and rescan.',
  'scan-read-failed': 'Deep Scan could not read the selected files. Check file access and rescan.',
});
const { maskKeyShapes } = require('../cloak-core/detector');
const currentStamp = item => approvedDeepFile(item.file, item.scope, item.reason === 'missing-endpoint')?.stamp;

function deepScanErrorReason(error) {
  return DEEP_SCAN_REASONS[error] || 'Deep Scan could not finish. Check the selected files and rescan.';
}

function publicText(value) {
  return typeof value === 'string' ? maskKeyShapes(value).slice(0, 160) : null;
}

function publicEndpoint(route) {
  let parsed;
  try { parsed = new URL(route.baseUrl); } catch { return null; }
  if (!/^https?:$/.test(parsed.protocol) || parsed.username || parsed.password || parsed.search || parsed.hash) return null;
  const parts = parsed.pathname.split('/').filter(Boolean);
  let suffix = '';
  if (parts.length) {
    const safe = parts.map(part => {
      try { return decodeURIComponent(part).toLowerCase(); } catch { return ''; }
    });
    suffix = safe.every(part => PUBLIC_ENDPOINT_SEGMENTS.has(part)) ? '/' + safe.join('/') : '/[custom-path]';
  }
  return `${parsed.protocol}//${publicText(parsed.hostname)}${parsed.port ? ':' + parsed.port : ''}${suffix}`;
}

function serviceSummary(view) {
  const routes = Array.isArray(view.routes) ? view.routes : [];
  const routesByProvider = new Map();
  for (const route of routes) {
    if (!routesByProvider.has(route.provider)) routesByProvider.set(route.provider, []);
    routesByProvider.get(route.provider).push({
      integration: publicText(route.integration), model: publicText(route.model),
      host: publicText(route.host), endpoint: publicEndpoint(route),
      endpointSource: ['model', 'provider', 'package'].includes(route.endpointSource) ? route.endpointSource : 'package',
      support: route.support === 'supported' ? 'supported' : 'unsupported',
      protocol: ['openai', 'anthropic'].includes(route.protocol) ? route.protocol : null,
      apiMode: ['chat-completions', 'responses', 'messages'].includes(route.apiMode) ? route.apiMode : null,
    });
  }
  const authIntegrations = new Set();
  const providerDetails = (Array.isArray(view.providerDetails) ? view.providerDetails : []).map(provider => {
    const list = routesByProvider.get(provider.id) || [];
    const counts = provider.auth && typeof provider.auth === 'object' ? provider.auth : null;
    const integration = counts?.integration || provider.integration;
    const authShared = !!counts && authIntegrations.has(integration);
    if (counts) authIntegrations.add(integration);
    const auth = counts && !authShared ? {
      integration: publicText(counts.integration),
      ...Object.fromEntries(['key', 'oauth', 'external'].map(kind => [kind, {
        active: Number.isSafeInteger(counts[kind]?.active) && counts[kind].active >= 0 ? counts[kind].active : 0,
        inactive: Number.isSafeInteger(counts[kind]?.inactive) && counts[kind].inactive >= 0 ? counts[kind].inactive : 0,
      }])),
    } : null;
    return {
      id: publicText(provider.id), name: publicText(provider.name), integration: publicText(provider.integration),
      canonical: publicText(provider.canonical), package: publicText(provider.package),
      activation: ['auto', 'enabled', 'disabled'].includes(provider.activation) ? provider.activation : null,
      origin: 'unverified', auth, authShared, routeCount: list.length,
      routes: list.slice(0, MAX_PUBLIC_ROUTES_PER_PROVIDER),
      omittedRoutes: Math.max(0, list.length - MAX_PUBLIC_ROUTES_PER_PROVIDER),
    };
  });
  return {
    ...(['approval-required', 'integration-mismatch', 'model-mismatch'].includes(view.credentialBlock)
      && { credentialBlock: view.credentialBlock }),
    ...(view.offline && { offline: true }),
    skippedRows: view.skippedRows || 0, version: publicText(view.serviceVersion), credentials: view.credentials === 'verified' ? 'verified' : 'unverified',
    providers: Number.isSafeInteger(view.providers) ? view.providers : providerDetails.length,
    models: routes.length, endpoints: new Set(routes.map(route => route.host).filter(Boolean)).size,
    activeKeys: Number.isSafeInteger(view.activeKeys) ? view.activeKeys : 0, providerDetails,
    unmatchedKeys: view.unmatchedKeys || 0,
    unroutedKeys: (view.slots || []).filter(slot => !slot.routes.some(route => route.integration === slot.integration)).length,
  };
}

function createDeepScan({ inspectService, inspect, onUpdate, onComplete, scopeRevision }) {
  const jobs = new Map();
  const approvals = new Map();
  let sequence = 0;
  let approvalScope;

  function currentApprovals(scope) {
    if (scope !== approvalScope) {
      approvals.clear();
      approvalScope = scope;
    }
    return approvals;
  }

  function publish(job, update) {
    Object.assign(job.view, update, { sequence: ++sequence });
    const view = { ...job.view };
    const receipt = onUpdate(view);
    if (receipt?.id) { job.view.historyEventId = receipt.id; view.historyEventId = receipt.id; }
  }

  function cancel(appId) {
    const job = jobs.get(appId);
    if (!job) return null;
    if (job.view.status === 'running') {
      job.controller.abort();
      publish(job, { status: 'cancelled' });
    }
    return { ...job.view };
  }

  async function run(job, files) {
    const deadline = AbortSignal.timeout(DEADLINE_MS);
    const signal = AbortSignal.any([job.controller.signal, deadline]);
    const approved = new Map(currentApprovals(scopeRevision?.()).get(job.view.appId));
    const scopeMatches = () => !scopeRevision || scopeRevision() === job.scope;
    let parsedFiles = 0, discovery, serviceError;
    try {
      if (job.registration) {
        let view;
        try { view = await inspectService(job.registration, signal); }
        catch (err) {
          signal.throwIfAborted();
          if (['config-changed', 'scope-changed'].includes(err?.message)) throw err;
          serviceError = ['saved-selection-unavailable', 'service-registration', 'service-permission', 'service-owner', 'service-unavailable',
            'service-api', 'service-limit', 'service-version', 'service-changed'].includes(err?.message)
            ? err.message : 'service-read-failed';
        }
        signal.throwIfAborted();
        if (!scopeMatches()) throw new Error('scope-changed');
        if (view) {
          if (job.registration.rememberService) view.rememberService = true;
          discovery = view;
          job.view.service = serviceSummary(view);
          job.view.completedFiles++;
          parsedFiles++;
        }
      }
      for (const item of files) {
        signal.throwIfAborted();
        if (!scopeMatches()) throw new Error('scope-changed');
        if (currentStamp(item) !== item.stamp) throw new Error('config-changed');
        const handle = await fs.promises.open(item.file, 'r');
        try {
          if (fileStamp(await handle.stat()) !== item.stamp) throw new Error('config-changed');
          signal.throwIfAborted();
          if (!scopeMatches()) throw new Error('scope-changed');
          const buffer = Buffer.alloc(item.size);
          let bytesRead = 0;
          while (bytesRead < item.size) {
            signal.throwIfAborted();
            if (!scopeMatches()) throw new Error('scope-changed');
            const part = await handle.read(buffer, bytesRead, item.size - bytesRead, bytesRead);
            if (!part.bytesRead) throw new Error('config-changed');
            bytesRead += part.bytesRead;
          }
          signal.throwIfAborted();
          if (fileStamp(await handle.stat()) !== item.stamp) throw new Error('config-changed');
          signal.throwIfAborted();
          if (!scopeMatches()) throw new Error('scope-changed');
          if (inspect(item.format, buffer.toString('utf8')).parseOk) {
            approved.set(item.file, item.stamp);
            parsedFiles++;
          }
        } finally {
          await handle.close();
        }
        signal.throwIfAborted();
        publish(job, { completedFiles: job.view.completedFiles + 1 });
      }
      if (!scopeMatches()) throw new Error('scope-changed');
      signal.throwIfAborted();
      if (files.some(item => currentStamp(item) !== item.stamp)) throw new Error('config-changed');
      if (jobs.get(job.view.appId) !== job) return;
      if (parsedFiles === 0) {
        const error = serviceError || 'scan-no-readable-config';
        publish(job, { status: 'failed', error, errorReason: deepScanErrorReason(error) });
        return;
      }
      approvals.set(job.view.appId, approved);
      if (discovery) job.discovery = discovery;
      publish(job, { status: 'completed', ...(serviceError && { error: serviceError, errorReason: deepScanErrorReason(serviceError) }), skippedFiles: job.view.totalFiles - parsedFiles });
      onComplete(job.registration?.rememberService && discovery?.credentials === 'verified' ? job.view.appId : null);
    } catch (err) {
      if (job.controller.signal.aborted) return;
      const error = deadline.aborted ? 'scan-timeout'
        : ['scope-changed', 'config-changed'].includes(err?.message) ? err.message : 'scan-read-failed';
      publish(job, { status: 'failed', error, errorReason: deepScanErrorReason(error) });
    }
  }

  function start(appId, candidateFiles, scope, registration) {
    const current = jobs.get(appId);
    if (scopeRevision && scope !== scopeRevision()) return { error: 'scope-changed' };
    if (current?.view.status === 'running') return { job: { ...current.view } };
    if ([...jobs.values()].filter(job => job.view.status === 'running').length >= 2) return { error: 'scan-busy' };
    const files = [];
    let size = 0;
    for (const item of candidateFiles || []) {
      if (files.length === MAX_FILES) break;
      if (size + item.size > MAX_BYTES) continue;
      size += item.size;
      files.push(item);
    }
    if (!files.length && !registration) return { error: 'no-approved-deep-files' };
    if (jobs.size >= MAX_JOBS && !jobs.has(appId)) {
      const oldest = [...jobs].find(([, job]) => job.view.status !== 'running');
      if (oldest) {
        jobs.delete(oldest[0]);
        approvals.delete(oldest[0]);
      }
    }
    const job = { controller: new AbortController(), files, scope, registration, view: { operationId: crypto.randomBytes(16).toString('hex'), appId, status: 'running', completedFiles: 0, totalFiles: files.length + Number(!!registration) } };
    jobs.set(appId, job);
    publish(job, {});
    setImmediate(() => void run(job, files));
    return { job: { ...job.view } };
  }

  function invalidate(appId, file, { keepService = false } = {}) {
    if (file) approvals.get(appId)?.delete(file);
    else approvals.delete(appId);
    const job = jobs.get(appId);
    if (!keepService && job?.registration && (!file || file === job.registration.file)) {
      delete job.discovery;
      if (job.view.status === 'running') cancel(appId);
    }
    if (job?.view.status === 'running' && (!file || job.files.some(item => item.file === file))) cancel(appId);
  }

  function discoveryFor(appId, registration, scope) {
    const job = jobs.get(appId);
    if (!job?.discovery || scope !== job.scope || !registration?.stamp ||
        registration.file !== job.registration.file || registration.stamp !== job.registration.stamp) return null;
    return job.discovery;
  }

  async function refreshService(appId, registration, scope) {
    const prior = discoveryFor(appId, registration, scope);
    if (!prior) return null;
    let view;
    try { view = await inspectService(jobs.get(appId).registration, AbortSignal.timeout(10000)); }
    catch { return null; }
    if (prior !== discoveryFor(appId, registration, scopeRevision?.()) || (!view.offline && view.credentials !== 'verified')) return null;
    const job = jobs.get(appId);
    if (job.registration.rememberService) view.rememberService = true;
    job.discovery = view;
    job.view.service = serviceSummary(view);
    return view.offline ? null : view;
  }

  // Re-open only a remembered source, using the current registration and identity checks.
  async function resume(appId, registration, scope) {
    const previous = jobs.get(appId);
    if (previous?.view.status === 'running' || !registration.stamp || registration.savedOnly ||
        scopeRevision() !== scope || jobs.size >= MAX_JOBS && !previous) return false;
    let view;
    try { view = await inspectService(registration, AbortSignal.timeout(DEADLINE_MS)); }
    catch { return false; }
    if (view?.credentials !== 'verified' || scopeRevision() !== scope || jobs.get(appId) !== previous) return false;
    view.rememberService = true;
    jobs.set(appId, { registration: { ...registration, rememberService: true }, scope, files: [], discovery: view,
      view: { appId, status: 'completed', totalFiles: 1, completedFiles: 1, service: serviceSummary(view), sequence: ++sequence } });
    return true;
  }

  // Recheck only previously approved services, never discover new sources here.
  async function refreshApproved() {
    const scope = scopeRevision?.();
    for (const [id, job] of [...jobs]) {
      const prior = discoveryFor(id, job.registration, scope);
      if (!prior?.offline && prior?.credentials !== 'verified') continue;
      if (await refreshService(id, job.registration, scope)) continue;
      if (jobs.get(id) !== job || job.discovery !== prior) continue;
      delete job.discovery;
      delete job.view.service;
      publish(job, { status: 'failed', error: 'service-changed', errorReason: deepScanErrorReason('service-changed') });
    }
  }

  return { start, cancel, invalidate, resume, discoveryFor, refreshService, refreshApproved, get approvals() { return currentApprovals(scopeRevision?.()); },
    currentApprovals, list: () => [...jobs.values()].map(job => ({ ...job.view })),
    close: () => { for (const appId of jobs.keys()) cancel(appId); } };
}

module.exports = { createDeepScan };

'use strict';

const crypto = require('node:crypto');
const { runHistoryOperation } = require('../cloak-core/history');

function operationFor(method, url) {
  const p = url.pathname;
  if (method === 'GET') return p === '/admin/apps/scan' && url.searchParams.get('force') === '1' ? { action: 'quick-scan', type: 'scans' } : null;
  const apps = /^\/admin\/apps\/(cloak-all|fix|fix-all|cloak-pick|uncloak|reconnect|remove-provider)$/.exec(p);
  if (apps) return { action: apps[1] === 'cloak-pick' ? 'install' : apps[1], type: 'keys' };
  const credential = /^\/admin\/credentials\/([^/]+)(?:\/(test|refresh|bind|discovery))?$/.exec(p);
  if (credential) return { action: method === 'DELETE' ? 'delete' : ({ test: 'connection-test', refresh: 'rotate', bind: 'pair', discovery: 'discovery' }[credential[2]]), type: credential[2] === 'discovery' ? 'system' : 'keys', credentialId: credential[1] };
  const actions = { '/admin/credentials': 'credential-created', '/admin/swap': 'cloak', '/admin/history/handoff': 'handoff-created', '/admin/history/handoff/copied': 'handoff-copied', '/admin/service/diagnostics': 'diagnostics', '/admin/service/restart': 'service-restart', '/admin/shield/toggle': 'shield-toggle' };
  const action = actions[p];
  return action ? { action, type: /^(shield|service|diagnostics)/.test(action) ? 'system' : 'keys' } : null;
}

function startOperation(history, req, res, url, fn) {
  const descriptor = operationFor(req.method, url);
  if (!descriptor?.action) return fn();
  const operation = { ...descriptor, operationId: crypto.randomBytes(16).toString('hex'), actor: 'Cloak', history, targets: [] };
  req._historyOperation = operation;
  res._historyOperation = operation;
  return runHistoryOperation(operation, fn);
}

function captureOperationTarget(req, buffer) {
  const op = req._historyOperation;
  if (!op) return;
  try {
    const payload = JSON.parse(buffer.toString('utf8'));
    for (const field of ['appId', 'keyId', 'credentialId']) if (typeof payload?.[field] === 'string' && payload[field].length <= 128) op[field] = payload[field];
    if (!op.appId && typeof payload?.app === 'string' && payload.app.length <= 128) op.appId = payload.app;
    if (Array.isArray(payload?.apps)) op.appIds = payload.apps.filter(id => typeof id === 'string' && /^[a-z0-9-]{1,128}$/.test(id)).slice(0, 100);
  } catch {}
}

function completeOperation(res, status, body) {
  const op = res._historyOperation;
  if (!op || op.complete) return body;
  op.complete = true;
  const checks = Array.isArray(body?.checks) ? body.checks : null;
  const summary = body?.summary || (Array.isArray(body?.results) ? {
    success: body.results.filter(r => ['cloaked', 'inserted', 'already-cloaked'].includes(r.status)).length,
    failed: body.results.filter(r => r.status === 'failed').length,
    skipped: body.results.filter(r => r.status === 'skipped').length,
  } : null) || (checks ? {
    success: checks.filter(check => check.status === 'ok').length,
    failed: checks.filter(check => check.status === 'fail').length,
    warning: checks.filter(check => check.status === 'warn').length,
  } : null);
  const failed = status >= 400 || body?.status === 'failed' || ['fail', 'failed', 'error', 'auth-rejected', 'unreachable', 'not-routable', 'rate-limited', 'blocked', 'vendor-error'].includes(body?.verdict) || Number(summary?.failed) > 0;
  const pendingRestart = body?.status === 'restarting';
  const partial = pendingRestart || body?.status === 'skipped' || body?.verdict === 'skip'
    || Number(summary?.skipped) > 0 || Number(summary?.warning) > 0
    || (body?.test && !['working', 'reachable'].includes(body.test.verdict));
  const verdict = failed ? 'fail' : partial ? 'partial' : 'success';
  const checkReasons = checks?.filter(check => check.status !== 'ok').map(check => `${check.id}: ${check.status}`).join(', ');
  if (op.action === 'uncloak' && body?.status === 'disconnected') op.action = 'disconnect';
  const writes = op.action === 'install' ? body?.results
    : op.action === 'fix' && body?.reference ? [{ ...body, app: op.appId }] : null;
  if (Array.isArray(writes)) {
    op.targets = writes.map(r => {
      const app = body.scan?.apps?.find(a => a.id === r.app);
      const key = r.reference && app?.configs?.flatMap(c => c.keys || []).find(k => k.reference === r.reference);
      return { appId: r.app, appName: app?.name || r.appName, keyId: key?.keyId || r.keyId, bindingId: key?.bindingId,
        credentialId: key?.credentialId, result: r.connectionStatus || r.status };
    });
  }
  const target = op.targets?.length === 1 ? op.targets[0] : {};
  const activity = { type: op.type, action: op.action, operationId: op.operationId, role: 'receipt', actor: 'Cloak',
    bindingId: op.bindingId || target.bindingId, appId: op.appId || target.appId, appName: op.appName || target.appName, keyId: target.keyId || op.keyId || body?.keyId, credentialId: op.credentialId || body?.credentialId || body?.id || target.credentialId, attention: failed || partial };
  const event = { action: op.action, verdict, reason: body?.error || body?.reason || (pendingRestart ? 'Restart scheduled; completion has not been verified' : checkReasons || null),
    ...(summary ? { summary } : {}), ...(op.appIds?.length ? { apps: op.appIds } : {}),
    ...(op.targets?.length ? { targets: op.targets } : {}),
    ...(body?.verdict || body?.status ? { result: body.verdict || body.status } : {}),
    ...(checks ? { report: checks.map(({ id, status, summary: detail }) => ({ id, status, summary: detail })) } : body?.report ? { report: body.report } : {}),
    ...(op.action === 'cloak' || op.action === 'credential-created' ? { configuration: 'Not written by this operation' } : {}),
    ...(op.action === 'handoff-copied' ? { configuration: 'Unchanged', evidence: 'Copy reported by dashboard after clipboard write' } : {}),
    ...(body?.test ? { test: body.test } : {}),
  };
  const receipt = op.history.append({ kind: 'operation', event, activity });
  return receipt && body && typeof body === 'object' ? { ...body, historyEventId: receipt.id } : body;
}

module.exports = { startOperation, captureOperationTarget, completeOperation };

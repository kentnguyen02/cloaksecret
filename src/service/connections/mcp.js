'use strict';

const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const { isReference } = require('../../cloak-core/reference');
const { sameEndpoint } = require('../../cloak-core/endpointProtocol');
const NEXT = require('../http/next');

function createConnectionsMcp({
  sendJson, mcpScopeFor, syncSecrets, registry, secretsById, installApps, refreshScan, scanApps,
  buildVaultView, scanRootsFor, ctx, keyIdSecret, probeCredential,
}) {
  return async function route(req, res, url, scope) {
    if (req.method === 'POST' && url.pathname === '/admin/mcp/install') {
      if (scope !== 'mcp') return sendJson(res, 403, { error: 'mcp_only' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const rawField = Object.keys(payload || {}).some(key => /^(?:value|secret|token|api[_-]?key|credential(?:value|secret)?|plaintext)$/i.test(key));
      if (rawField) return sendJson(res, 400, { error: 'raw-secret-not-accepted' });
      const selectedScope = mcpScopeFor(payload);
      if (selectedScope.error) return sendJson(res, 403, { error: selectedScope.error });
      const { scope: handoff, apps } = selectedScope.value;
      if (payload.references !== undefined && (typeof payload.references !== 'object' || Array.isArray(payload.references))) {
        return sendJson(res, 400, { error: 'invalid-references' });
      }
      const referenceByApp = {};
      for (const app of apps) {
        const suppliedReference = payload.references?.[app.id];
        if (suppliedReference !== undefined && !isReference(suppliedReference)) return sendJson(res, 400, { error: 'raw-secret-not-accepted' });
        if (suppliedReference !== undefined && suppliedReference !== app.reference) return sendJson(res, 403, { error: 'approval-scope' });
        referenceByApp[app.id] = app.reference;
      }
      syncSecrets();
      const rec = registry.get(handoff.credentialId);
      const value = secretsById.get(handoff.credentialId);
      if (!rec || !value || rec.status !== 'active' || rec.decoy) return sendJson(res, 409, { error: 'credential-unavailable' });
      let result;
      try {
        result = await installApps({ rec, value, supplied: handoff.upstreamUrl, wantedName: handoff.providerName,
          approvedProviderId: handoff.providerId, protocol: handoff.protocol, modelId: handoff.modelId,
          appIds: apps.map(app => app.id), referenceByApp });
      } catch {
        return sendJson(res, 500, { error: 'integration-failed' });
      }
      refreshScan();
      const safeResults = (result.results || []).map(row => ({
        app: row.app, appName: row.appName, status: row.status, error: row.error, detail: row.detail,
        reference: row.reference || referenceByApp[row.app], verified: row.verified === true,
        protocol: row.protocol || handoff.protocol, connectionStatus: row.connectionStatus,
      }));
      return sendJson(res, 200, { ok: true, handoffId: handoff.handoffId, results: safeResults,
        summary: { success: safeResults.filter(row => ['inserted', 'cloaked', 'already-cloaked'].includes(row.status)).length,
          skipped: safeResults.filter(row => row.status === 'skipped').length,
          failed: safeResults.filter(row => row.status === 'failed').length } });
    }
    if (req.method === 'POST' && url.pathname === '/admin/mcp/verify') {
      if (scope !== 'mcp') return sendJson(res, 403, { error: 'mcp_only' });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const selectedScope = mcpScopeFor(payload);
      if (selectedScope.error) return sendJson(res, 403, { error: selectedScope.error });
      const { scope: handoff, apps } = selectedScope.value;
      if (payload.probe !== undefined && typeof payload.probe !== 'boolean') return sendJson(res, 400, { error: 'invalid-probe-flag' });
      const scan = scanApps(buildVaultView(), { ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl, keyIdSecret, values: true });
      const results = [];
      for (const approvedApp of apps) {
        const scanned = scan.apps.find(app => app.id === approvedApp.id);
        const keys = (scanned?.configs || []).flatMap(config => config.keys || []).filter(key => key.reference === approvedApp.reference);
        const key = keys.length === 1 ? keys[0] : null;
        const installed = !!key && !key.disconnected && key.credentialId === handoff.credentialId;
        const verified = installed && key.status === 'cloaked' && sameEndpoint(key.baseUrl, handoff.proxyUrl)
          && (!approvedApp.modelId || key.observedModel === approvedApp.modelId)
          && (approvedApp.protocol === 'auto' || key.apiProtocol === approvedApp.protocol);
        const row = {
          app: approvedApp.id, appName: scanned?.name || approvedApp.name, reference: approvedApp.reference,
          installed, verified, status: key?.disconnected ? 'disconnected' : key?.status || 'missing',
          protocol: key?.apiProtocol || null, modelId: verified ? key.observedModel : null,
          proxyUrl: installed && sameEndpoint(key.baseUrl, handoff.proxyUrl) ? handoff.proxyUrl : null,
        };
        if (payload.probe === true && verified) {
          const record = registry.get(key.credentialId);
          if (record) {
            try {
              const probeProtocol = row.protocol === 'auto' ? undefined : row.protocol;
              const probe = await probeCredential({ ...record, reference: approvedApp.reference }, { rateLimited: false, protocol: probeProtocol });
              row.probe = { verdict: probe?.verdict || 'unknown', status: probe?.status || 0, authVerdict: probe?.authVerdict || 'unknown' };
            } catch { row.probe = { verdict: 'unavailable', status: 0, authVerdict: 'unknown' }; }
          } else row.probe = { verdict: 'unavailable', status: 0, authVerdict: 'unknown' };
        }
        results.push(row);
      }
      return sendJson(res, 200, { ok: true, handoffId: handoff.handoffId, results,
        summary: { verified: results.filter(row => row.verified).length, missing: results.filter(row => !row.installed).length } });
    }
    return NEXT;
  };
}

module.exports = { createConnectionsMcp };

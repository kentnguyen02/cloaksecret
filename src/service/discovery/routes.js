'use strict';

const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const { currentFileStamp } = require('../appCloak');
const NEXT = require('../http/next');

function createDiscoveryRoutes({
  timingSafeEqualStr, session, pageTokenExpired, pageOriginOk, adminToken, logger, sendJson,
  scanEventClients, deepScan, discovery, scanApps, buildVaultView, scanRootsFor, keyIdSecret, ctx,
  scanResultCache, registry, withKnownApps, rememberScan, ownerContext, refreshScan, serviceMemory,
  scanWithConnections, keyRows,
}) {
  return async function route(req, res, url, scope) {
    // ---- §9 wake-on-change stream: one 'scan-changed' event when the watched roots
    // change. EventSource cannot send headers, so the token may ride the query string.
    if (req.method === 'GET' && url.pathname === '/admin/apps/scan-events') {
      const raw = (/^Bearer\s+(.+)$/.exec(req.headers['authorization'] || '') || [])[1] || url.searchParams.get('token') || '';
      const esPageOk = raw && timingSafeEqualStr(raw, session.pageToken) && !pageTokenExpired() && pageOriginOk(req);
      const esScope = raw && timingSafeEqualStr(raw, adminToken) ? 'admin'
        : (esPageOk ? 'page' : null);
      if (!esScope) {
        logger.security('scan-events-denied', {});
        return sendJson(res, 401, { error: 'unauthorized' });
      }
      // F01-5 (audit 2026-11-28): this route writes its own head; no shared wrapper.
      res.writeHead(200, {
        'Content-Type': 'text/event-stream',
        'Cache-Control': 'no-cache, no-transform',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
        'referrer-policy': 'no-referrer',
      });
      res.write('retry: 4000\n\n');
      res.write('event: hello\ndata: {}\n\n');
      scanEventClients.add(res);
      const ka = setInterval(() => { try { res.write(': keep-alive\n\n'); } catch {  } }, 25000);
      if (ka.unref) ka.unref();
      req.on('close', () => { clearInterval(ka); scanEventClients.delete(res); });
      return true;
    }
    if (url.pathname === '/admin/apps/deep-scan' && ['GET', 'POST', 'DELETE'].includes(req.method)) {
      if (scope !== 'admin' && scope !== 'page') return sendJson(res, 403, { error: 'admin_only' });
      if (req.method === 'GET') return sendJson(res, 200, { jobs: deepScan.list() });
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let appId, approveService, approveSaved, rememberService;
      try { ({ appId, approveService, approveSaved, rememberService } = JSON.parse(rb.buffer.toString('utf8'))); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof appId !== 'string' || !/^[a-z0-9-]{1,64}$/.test(appId)) return sendJson(res, 400, { error: 'invalid_target' });
      if (req.method === 'DELETE') {
        const job = deepScan.cancel(appId);
        return sendJson(res, job ? 200 : 404, job ? { job } : { error: 'scan-not-found' });
      }
      const current = deepScan.list().find(job => job.appId === appId && job.status === 'running');
      if (current) return sendJson(res, 202, { job: current });
      const app = discovery.scanCache?.apps.find(app => app.id === appId && app.deepScanAvailable);
      if (!app) return sendJson(res, 409, { error: 'no-approved-deep-files' });
      let source = discovery.scanCache.scanSources.get(appId);
      if (source.registrations && (approveService !== true || source.registrations.length !== 1)) {
        return sendJson(res, 409, { error: 'service-approval-required' });
      }
      const previous = source.registrations?.[0];
      if (previous && (previous.savedOnly || currentFileStamp(previous.file) !== previous.stamp)) {
        const fresh = scanApps(buildVaultView(), { ...scanRootsFor('owner'), keyIdSecret,
          targetApps: new Set([appId]), proxyUrl: ctx.proxyBaseUrl });
        source = fresh.scanSources.get(appId);
        if (source?.registrations?.length !== 1 || source.registrations[0].root !== previous.root) {
          return sendJson(res, 409, { error: 'service-approval-required' });
        }
      }
      const result = deepScan.start(appId, source.deepFiles.values(), app.scopeRevision,
        source.registrations && { ...source.registrations[0], approveSaved: approveSaved === true, rememberService: rememberService === true });
      return sendJson(res, result.job ? 202 : 409, result);
    }
// ---- P3 App Matrix: AI tool inventory scan (client-token safe: masks only) ------------------
    if (req.method === 'GET' && url.pathname === '/admin/apps/scan') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('apps-scan-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The App Matrix is a dashboard surface.' });
      }
      const wantAll = url.searchParams.get('profiles') === 'all';
      if (wantAll && scope !== 'admin') {
        logger.security('apps-scan-all-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The all-profiles sweep is admin-only; the page token scans the owner profile.' });
      }
      const force = url.searchParams.get('force') === '1';
      if (force && !wantAll) await deepScan.refreshApproved();
      let quickScan = null;
      if (!wantAll && url.searchParams.get('uninstall') !== '1') {
        quickScan = await scanResultCache.getAsync('owner', force, async isCurrent => {
          const scopeRevision = ctx.scopeRevision();
          const records = registry.records;
          const scanned = await scanApps(buildVaultView(),
            { ...scanRootsFor('owner'), proxyUrl: ctx.proxyBaseUrl, keyIdSecret },
            () => isCurrent() && records === registry.records && scopeRevision === ctx.scopeRevision());
          if (!scanned || !isCurrent() || records !== registry.records || scopeRevision !== ctx.scopeRevision()) return null;
          return withKnownApps(rememberScan(scanned));
        });
      }
      const cached = quickScan || scanResultCache.get(wantAll ? 'all' : 'owner', force, () => withKnownApps(wantAll
        ? scanApps(buildVaultView(), { ...scanRootsFor('all'), proxyUrl: ctx.proxyBaseUrl, keyIdSecret, ownerProfile: ownerContext.ownerProfile })
        : refreshScan()));
      let scan = cached.value;
      if (!wantAll && !cached.hit && discovery.scanCache) {
        const current = discovery.scanCache;
        let restored = false;
        for (const app of current.apps) {
          const source = current.scanSources.get(app.id);
          if (!source || app.needsApproval || source.discovery?.credentials === 'verified' ||
              !serviceMemory.lookup(app.id, source, app.scopeRevision)) continue;
          if (await deepScan.resume(app.id, source.registrations[0], app.scopeRevision)) restored = true;
        }
        if (restored) {
          scanResultCache.invalidate();
          scan = scanResultCache.get('owner', true, () => withKnownApps(refreshScan())).value;
        }
      }
      logger.event('apps-scan', { apps: scan.summary.apps, raw: scan.summary.raw, cloaked: scan.summary.cloaked, profiles: wantAll ? 'all' : 'owner', cache: cached.hit ? 'hit' : 'miss' });
      res.setHeader('x-cloak-scan-cache', cached.hit ? 'hit' : 'miss');
      const view = scanWithConnections(scan);
      if (force && !wantAll && url.searchParams.get('uninstall') === '1') {
        const visible = new Set(keyRows(scan).filter(({ k }) => k.kind === 'ref').map(({ k }) => k.bindingId));
        const missing = new Set();
        for (const row of registry.list()) {
          if (row.status !== 'active') continue;
          for (const binding of registry.get(row.id)?.bindings || []) {
            if (!visible.has(binding.id)) missing.add(binding.appId || 'unknown');
          }
        }
        view.unresolvedApps = [...missing];
      }
      return sendJson(res, 200, { ...view, proxyUrl: ctx.proxyBaseUrl, deepScanJobs: deepScan.list() });
    }
    return NEXT;
  };
}

module.exports = { createDiscoveryRoutes };

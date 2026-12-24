'use strict';

const net = require('node:net');
const { providerNames } = require('../../cloak-core/policy');
const { checkShieldRunning } = require('../doctor');
const NEXT = require('../http/next');

function createSystemRoutes({
  logger, sendJson, demo, identityMode, vaultMode, store, registry, customProviders, modelBackendUrl,
  proxyBaseUrl, currentCopy, lastKnownArmed, shieldState, shieldRunningNow, reveal, alerts, syncSecrets,
  providers, ctx, shieldStateDir, runsAsTask, serviceTaskName, options, defaultRestartScheduler,
}) {
  return async function route(req, res, url, scope) {
    if (req.method === 'GET' && url.pathname === '/admin/status') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('status-read-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Status is a dashboard view.' });
      }
      return sendJson(res, 200, {
        ok: true,
        mode: demo ? 'demo' : 'production',
        // identity wall live mode: 'observe' | 'enforce'. the owner flips it for the doctor.
        identityMode,
        vaultMode,
        storageMode: store.storageModeName,
        credentialCount: registry.list().length,
        providers: providerNames(demo, customProviders()),
        modelBackendConfigured: demo || Boolean(modelBackendUrl),
        proxyBaseUrl,
        supportedSurface: 'cloak-composer',
        // shield state for the master switch: armed from the ack/arm file, connected from the pid file.
        shieldCapture: currentCopy(),
        shieldArmed: lastKnownArmed(),
        // tray pause: a PAUSE under the master, never a kill.
        shieldPaused: shieldState.shieldPausedReported === true,
        shieldConnected: shieldRunningNow(),
        shieldCommandPending: shieldState.shieldCommandQueue.length > 0,
        // Reveal protection (owner design 2026-11-13) + decoy state for the dashboard.
        revealMode: reveal.revealMode,
        revealSessionActive: reveal.revealSessionActive,
        decoyCount: registry.list().filter((r) => r.decoy).length,
        lastDecoyHit: alerts.lastDecoyHitAt,
      });
    }
    // ---- Service diagnostics (build contract §4; page or admin token, metadata only) ----
    // SERVICE-SIDE checks only: what the running service can honestly verify about itself
    // (vault integrity from its own open store/registry, storage mode, provider count, default
    // port, Shield pid liveness). NEVER any secret material, statuses, counts, names only.
    // The isolation boundary probe is a USER-context check and stays in `cloak doctor` (run
    // non-elevated); the response says so instead of pretending the boundary was tested here.
    if (req.method === 'POST' && url.pathname === '/admin/service/diagnostics') {
      // Scope: page + admin (metadata-only checks; the dashboard renders them).
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('diagnostics-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Diagnostics are a dashboard view.' });
      }
      const checks = [];
      // storage mode in plain words (audit A5): warn when the key file travels with the vault.
      checks.push({ id: 'storage', status: store.storageModeName === 'weak-fallback' ? 'warn' : 'ok', summary: `Vault storage: ${store.storageModeLabel}` });
      syncSecrets();
      const recs = registry.list();
      let good = 0;
      for (const rec of recs) {
        try { store.get(rec.id); good++; } catch {  }
      }
      checks.push(good === recs.length
        ? { id: 'vault', status: 'ok', summary: `Vault opens; ${good} credential(s) decrypt cleanly` }
        : { id: 'vault', status: 'fail', summary: `${recs.length - good} of ${recs.length} credential(s) fail to decrypt or are missing` });
      const custom = customProviders();
      checks.push(providers.customCache.errors.length
        ? { id: 'providers', status: 'warn', summary: `${providerNames(demo, custom).length} provider(s); ${providers.customCache.errors.length} custom provider(s) failed to load` }
        : { id: 'providers', status: 'ok', summary: `${providerNames(demo, custom).length} provider(s) configured` });
      // default-port occupancy: ok when THIS service owns 8787, in-use otherwise.
      const DEFAULT_PORT = 8787;
      if (ctx.boundPort === DEFAULT_PORT) {
        checks.push({ id: 'port', status: 'ok', summary: `Default port ${DEFAULT_PORT} is served by this service` });
      } else {
        const probe = await new Promise((resolve) => {
          const srv = net.createServer();
          srv.once('error', (e) => resolve({ inUse: true, code: e.code }));
          srv.listen(DEFAULT_PORT, '127.0.0.1', () => srv.close(() => resolve({ inUse: false })));
        });
        checks.push(probe.inUse
          ? { id: 'port', status: 'warn', summary: `Port ${DEFAULT_PORT} is in use by another process`, hint: 'The default service port is taken; this service runs on ' + ctx.boundPort + '.' }
          : { id: 'port', status: 'ok', summary: `Port ${DEFAULT_PORT} is free (this service runs on ${ctx.boundPort})` });
      }
      // shield pid liveness: the doctor's check, reused.
      const shieldCheck = checkShieldRunning(shieldStateDir);
      checks.push({
        id: 'shield',
        status: shieldCheck.status === 'ok' ? 'ok' : 'warn',
        summary: shieldCheck.summary,
        ...(shieldCheck.hint ? { hint: shieldCheck.hint } : {}),
      });
      const note = 'Service-side checks only. The isolation boundary probe is a USER-context check and lives in `cloak doctor` (run it non-elevated). No secret material is reported — statuses, counts and names only.';
      logger.event('service-diagnostics', { checks: checks.length });
      return sendJson(res, 200, { checks, note });
    }
    // ---- Service restart (build contract §4; client or admin token) --------------------------
    // The service restarts its own scheduled task (schtasks /End + /Run). It answers 202
    // FIRST (the response is flushed; the page toasts and reconnects), then schedules the
    // restart after ~300 ms. Guard: only meaningful when the service actually runs as the
    // isolated scheduled task, an inline `cloak run` is honestly refused (409).
    if (req.method === 'POST' && url.pathname === '/admin/service/restart') {
      // M5 (audit 2026-11-12): admin only. a restart wipes in-memory reveal grants and rate limits.
      if (scope !== 'admin') {
        logger.security('service-restart-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Restarting the service is an administrator action — open Cloak with the admin link.' });
      }
      if (!runsAsTask) {
        logger.security('service-restart-refused', { reason: 'inline-mode' });
        return sendJson(res, 409, { error: 'inline-mode', hint: 'restart via the task scheduler or the tray' });
      }
      logger.security('service-restart-requested', { taskName: serviceTaskName });
      sendJson(res, 202, { status: 'restarting', taskName: serviceTaskName });
      const t = setTimeout(() => {
        Promise.resolve((typeof options.restartScheduler === 'function' ? options.restartScheduler : defaultRestartScheduler)(serviceTaskName))
          .then((r) => logger.event('service-restart-scheduler', { ended: !!(r && r.ended), started: !!(r && r.started) }))
          .catch((e) => logger.security('service-restart-failed', { message: String(e?.message || e).slice(0, 120) }));
      }, 300);
      t.unref?.();
      return;
    }
    return NEXT;
  };
}

module.exports = { createSystemRoutes };

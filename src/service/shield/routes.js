'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const { isReference } = require('../../cloak-core/reference');
const { writeShieldTaskXml, resolveOwnerSid } = require('../shieldTask');
const { processAlive } = require('../../cloak-core/filelock');
const NEXT = require('../http/next');

function createShieldRoutes({
  logger, sendJson, shieldState, shieldAlertQueue, lastKnownArmed, reveal, ctx, issueShieldCommand,
  shieldConnectedNow, currentUpdate, updates, SHIELD_STALE_MS, syncSecrets, registry, secretsById,
  clipboard, copied, sendScanEvent, persistShieldCommand, persistArmState, shieldRunningNow,
  writeShieldLaunchWrapper, shieldRunner, options, ownerContext, shieldStateDir, shieldXmlCommand,
  shieldXmlArguments, shieldTaskXmlPath, shieldWrapperPath, identity, shieldPidPath, armBrokerPinSoon,
  enqueueShieldCommand, confirmation,
}) {
  return async function route(req, res, url, scope) {
    // ---- Shield arm command channel (build contract §4; page -> service -> Shield) -----------
    // GET (the Shield's poll): returns the ONE pending command and LEAVES it pending until the
    // ACK consumes it; doubles as the liveness heartbeat. POST from the page: stores a pending
    // {id, action, ts} (in memory + <dataDir>/shield-cmd.json, overwritten per command). If the
    // Shield has not polled within the stale window, the page gets an honest 'pending' instead
    // of 'sent'. ACK: the Shield reports it applied the command; the service consumes then.
    if (req.method === 'GET' && url.pathname === '/admin/shield/command') {
      // P4/P7 closed: the command channel (+ alert relay) is page -> service -> Shield.
      if (scope !== 'shield') {
        logger.security('shield-command-read-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only', hint: 'The command channel is the CredLoop Shield\'s own poll.' });
      }
      confirmation.expire();
      shieldState.shieldSeenAt = Date.now();
      const alert = shieldAlertQueue.shift() || null;
      return sendJson(res, 200, {
        command: shieldState.shieldCommandQueue[0] || null,
        pendingCommands: shieldState.shieldCommandQueue.length,
        armed: lastKnownArmed(),
        // the tray pause as this service last heard it.
        paused: shieldState.shieldPausedReported === true,
        alert,
        pendingAlerts: shieldAlertQueue.length,
        revealMode: reveal.revealMode,
        // A9 (audit 2026-11-28): the port we ACTUALLY bound. the Shield's broker needs it.
        port: ctx.boundPort,
        pipe: ctx.pipeLane ? ctx.pipeLane.pipeName : null,
      });
    }
    if (req.method === 'POST' && url.pathname === '/admin/shield/command') {
      // P4 closed: only admin mints arm/disarm directly; the page queues an update request.
      if (scope !== 'admin') {
        logger.security('shield-command-write-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Shield commands are an owner action — the dashboard switch or the admin link.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const action = payload?.action;
      if (action !== 'arm' && action !== 'disarm') return sendJson(res, 400, { error: 'invalid_action' });
      // finding 5 (2026-11-20): queue, never overwrite a pending command.
      const id = issueShieldCommand(action);
      const armed = action === 'arm';
      if (!shieldConnectedNow()) {
        return sendJson(res, 200, { status: 'pending', id, action, armed, note: 'shield not seen recently' });
      }
      return sendJson(res, 200, { status: 'sent', id, action, armed });
    }
    /* Queue and verify the update through Shield. */
    if (req.method === 'POST' && url.pathname === '/admin/shield/update') {
      // the one-UAC install is the tray's again. security boundary: a
      // page token may only QUEUE; the Shield polls with its own token and runs it.
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('shield-update-request-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Only the dashboard or the admin link can request an update.' });
      }
      const active = currentUpdate();
      if (active?.state === 'installing') return sendJson(res, 409, { error: 'update_in_progress' });
      if (active?.state === 'queued') return sendJson(res, 200, { status: 'pending', id: active.id });
      const inline = !shieldConnectedNow();
      if (inline && Date.now() - updates.inlineSeen >= SHIELD_STALE_MS) {
        logger.security('shield-update-refused-offline', {});
        return sendJson(res, 409, {
          error: 'shield_not_connected',
          hint: 'The CredLoop Shield is not connected to the service. Use the tray icon: CredLoop update.',
        });
      }
      const pending = shieldState.shieldCommandQueue.find((c) => c.action === 'update');
      const id = inline ? crypto.randomBytes(8).toString('hex') : (pending ? pending.id : issueShieldCommand('update'));
      updates.updateRequest = { id, state: 'queued', inline, at: Date.now() };
      logger.security('shield-update-requested', { id, connected: true });
      return sendJson(res, 200, { status: pending ? 'pending' : 'sent', id });
    }
    // ---- Shield state report ------------------------------------
    // The tray PAUSE lives in the Shield, so the Shield is the only truth for it. It is
    // REPORTED here on change and never commanded from this side (the master switch is
    // /admin/shield/toggle). The poll hands the cached value back, so a service restart
    // converges within one tick instead of silently forgetting a pause the Shield still has.
    if (req.method === 'POST' && url.pathname === '/admin/shield/state') {
      if (scope !== 'shield') {
        logger.security('shield-state-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only', hint: 'Shield state is reported by the CredLoop Shield itself.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (isReference(payload?.capturedReference)) {
        syncSecrets();
        const rec = registry.getByReference(payload.capturedReference);
        const value = rec && secretsById.get(rec.id);
        if (!value || rec.decoy || rec.bindingId || rec.status !== 'active' ||
            crypto.createHmac('sha256', value).update(rec.reference).digest('hex') !== payload.proof) {
          return sendJson(res, 409, { error: 'capture-unavailable' });
        }
        clipboard.latestCopy = { id: rec.id, reference: rec.reference, proof: payload.proof, order: ++clipboard.copyOrder,
          captureId: crypto.randomBytes(24).toString('hex') };
        copied.set(rec.id, clipboard.copyOrder);
        sendScanEvent('shield-copy', {});
      }
      if (typeof payload?.paused === 'boolean' && payload.paused !== shieldState.shieldPausedReported) {
        shieldState.shieldPausedReported = payload.paused;
        logger.event('shield-pause-reported', { paused: payload.paused });
      }
      if (payload?.updateId && currentUpdate()?.id === payload.updateId && !updates.updateRequest.inline
        && updates.updateRequest.state === 'installing' && ['cancelled', 'failed'].includes(payload.updateState)) {
        updates.updateRequest.state = payload.updateState;
      }
      return sendJson(res, 200, { ok: true, paused: shieldState.shieldPausedReported === true });
    }
    if (req.method === 'POST' && url.pathname === '/admin/shield/command/ack') {
      // the command ack is the SHIELD's own report; a page-token holder cannot consume it.
      if (scope !== 'shield') {
        logger.security('shield-command-ack-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only', hint: 'The command ack is the CredLoop Shield\'s own channel.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof payload?.id !== 'string' || !payload.id || typeof payload?.armed !== 'boolean') {
        return sendJson(res, 400, { error: 'invalid_ack' });
      }
      const ackedIdx = shieldState.shieldCommandQueue.findIndex((c) => c.id === payload.id);
      if (ackedIdx >= 0 && shieldState.shieldCommandQueue[ackedIdx].action !== 'action-confirm') {
        if (shieldState.shieldCommandQueue[ackedIdx].action === 'update' && updates.updateRequest?.id === payload.id) {
          updates.updateRequest.state = 'installing';
        }
        shieldState.shieldCommandQueue.splice(ackedIdx, 1);
        persistShieldCommand();
      }
      // tray pause is REPORTED by the Shield, never commanded.
      const pausedNow = typeof payload?.paused === 'boolean'
        ? payload.paused
        : (shieldState.shieldLastAck ? shieldState.shieldLastAck.paused === true : false);
      shieldState.shieldLastAck = { id: payload.id, armed: payload.armed, paused: pausedNow, at: new Date().toISOString() };
      shieldState.shieldPausedReported = pausedNow;
      persistArmState(payload.armed);
      logger.event('shield-command-acked', { armed: payload.armed, paused: pausedNow });
      return sendJson(res, 200, { ok: true });
    }
// ---- Shield MASTER toggle -----------------
    // {on:true} = start + arm (already-running -> armed via the channel; else create/ensure the
    //   CloakShield task, schtasks /Run, poll the pid file ~10 s, push arm). failures are
    //   honest: {status:'failed', hint}, never a fake success.
    // {on:false} = disarm + stop (disarm stays pending in shield-cmd.json; then /End +
    //   tree-kill + clear the pid file).
    // one toggle at a time (P1/P2 2026-11-08): concurrent POST -> 409. the OFF path carries a
    // supersession guard, a pid-generation guard, an honest 'stop-failed' 503, and clears its
    // own unacked quit (P1-1).
    if (req.method === 'POST' && url.pathname === '/admin/shield/toggle') {
      // the Shield switch is the MASTER control and NEVER asks (the
      // tray-confirm here added friction with no security). admin + page execute; shield/mcp
      // refused. identity BEFORE body.
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('shield-toggle-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The Shield switch is an owner control — the dashboard or the admin link.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof payload?.on !== 'boolean') {
        return sendJson(res, 400, { error: 'invalid_on', detail: 'Body must be {"on":true|false}.' });
      }
      // P1-2 fix (2026-11-08): one server-side slot. overlapping toggles get 409.
      if (shieldState.shieldToggleInFlight) {
        logger.security('shield-toggle-busy-refused', {});
        return sendJson(res, 409, { error: 'toggle_in_progress', detail: 'A Shield switch is already settling — wait for it to finish, then try again.' });
      }
      shieldState.shieldToggleInFlight = true;
      try {
      if (payload.on) {
        if (shieldRunningNow()) {
          // master semantics: ON = start + ARM. a running Shield with cloak off gets armed, not restarted.
          issueShieldCommand('arm');
          logger.event('shield-toggle-already-running', { armed: lastKnownArmed() });
          return sendJson(res, 200, { status: 'already-running' });
        }
        // ensure the task exists, lazily + idempotently. wrapper file + task XML are rewritten on version drift.
        let taskRegistration = null;
        try {
          writeShieldLaunchWrapper();
          const ex = await (shieldRunner.query ? shieldRunner.query() : shieldRunner.exists());
          if (!ex.ok) {
            let xmlCreated = false;
            const xmlPath = (typeof shieldRunner.createXml === 'function') ? writeShieldTaskXml({ resolveOwnerSid: () => resolveOwnerSid(options, ownerContext), shieldStateDir, shieldXmlCommand, shieldXmlArguments, shieldTaskXmlPath }) : null;
            if (xmlPath) {
              const created = await shieldRunner.createXml(xmlPath);
              if (created.ok) xmlCreated = true;
              else logger.security('shield-toggle-xml-create-failed', { output: String(created.output || '').slice(0, 200) });
            } else if (typeof shieldRunner.createXml === 'function') {
              logger.security('shield-toggle-owner-unresolved', { hint: 'no owner username — XML principal skipped, plain /Create fallback' });
            }
            if (!xmlCreated) {
              const created = await shieldRunner.create();
              if (!created.ok) {
                logger.security('shield-toggle-task-create-failed', { output: String(created.output || '').slice(0, 200) });
                return sendJson(res, 503, {
                  status: 'failed',
                  hint: 'Could not register the CloakShield task (XML and plain /Create both failed: ' + String(created.output || '').slice(0, 120) + '). Register the CloakShield task (elevated) or start via login autostart.',
                });
              }
              taskRegistration = 'plain-create';
            } else {
              taskRegistration = 'xml';
            }
          } else if (typeof shieldRunner.queryXml === 'function') {
            // stale-action refresh: an old registration is re-registered. never a fake success.
            let actual = '';
            try {
              const q = await shieldRunner.queryXml();
              actual = q && q.ok ? String(q.output || '') : '';
            } catch { actual = ''; }
            if (!actual) {
              // Unreadable definition: treat as stale and re-register (never a fake success).
              logger.security('shield-toggle-task-definition-unreadable', {});
            }
            const norm = actual.toLowerCase().replace(/&quot;/g, '"');
            const cmdStale = !norm.includes(`<command>${shieldXmlCommand.toLowerCase()}</command>`);
            const argsStale = !norm.includes(`<arguments>//nologo "${shieldWrapperPath.toLowerCase()}"</arguments>`);
            if (!actual || cmdStale || argsStale) {
              const xmlPath = (typeof shieldRunner.createXml === 'function') ? writeShieldTaskXml({ resolveOwnerSid: () => resolveOwnerSid(options, ownerContext), shieldStateDir, shieldXmlCommand, shieldXmlArguments, shieldTaskXmlPath }) : null;
              if (xmlPath) {
                const created = await shieldRunner.createXml(xmlPath);
                if (created.ok) {
                  taskRegistration = 'xml';
                  logger.event('shield-toggle-task-refreshed', { reason: !actual ? 'unreadable' : 'stale' });
                } else {
                  logger.security('shield-toggle-task-refresh-failed', { output: String(created.output || '').slice(0, 200) });
                }
              }
            }
          }
        } catch (e) {
          logger.security('shield-toggle-task-check-failed', { message: String(e?.message || e).slice(0, 120) });
          return sendJson(res, 503, {
            status: 'failed',
            hint: 'Could not register the CloakShield task (' + String(e?.message || e).slice(0, 80) + '). Register the CloakShield task (elevated) or start via login autostart.',
          });
        }
        // A1-R: who owns the broker port BEFORE we start the Shield.
        const brokerOwnerBefore = await identity.brokerOwner().catch(() => null);
        const started = await shieldRunner.start();
        if (!started.ok) {
          logger.security('shield-toggle-run-failed', { output: String(started.output || '').slice(0, 200) });
          return sendJson(res, 503, {
            status: 'failed',
            hint: 'schtasks /Run CloakShield failed. Register the CloakShield task (elevated) or start via login autostart.',
          });
        }
        // Poll the pid file for a live pid (the Shield writes shield.pid on boot).
        const timeoutMs = Number.isInteger(options.shieldStartTimeoutMs) ? options.shieldStartTimeoutMs : 10000;
        const stepMs = Number.isInteger(options.shieldStartPollMs) ? options.shieldStartPollMs : 250;
        const deadline = Date.now() + timeoutMs;
        let pid = null;
        while (Date.now() < deadline) {
          if (shieldRunningNow()) {
            try { pid = parseInt(fs.readFileSync(shieldPidPath, 'utf8'), 10) || null; } catch { pid = null; }
            break;
          }
          await new Promise(r => setTimeout(r, Math.min(stepMs, Math.max(1, deadline - Date.now()))));
        }
        if (!pid) {
          logger.security('shield-toggle-start-timeout', { pidFile: shieldPidPath, timeoutMs });
          return sendJson(res, 503, {
            status: 'failed',
            hint: `The Shield process did not appear within ${Math.round(timeoutMs / 1000)}s (no live pid in ${shieldPidPath}). Check shield.log and the CloakShield task in Task Scheduler.`,
          });
        }
        // master switch semantics: a fresh Shield boots ARMED regardless of any persisted state.
        issueShieldCommand('arm');
        logger.event('shield-toggle-started', { pid, registration: taskRegistration || 'existing-task' });
        armBrokerPinSoon(brokerOwnerBefore);
        // provenance: 'xml' when created via the owner-principal XML, else 'plain-create'.
        return sendJson(res, 200, taskRegistration === 'xml'
          ? { status: 'started', pid }
          : { status: 'started', pid, note: taskRegistration === 'plain-create'
            ? 'registered via plain /Create (no owner-principal XML) — verify the tray icon appears'
            : undefined });
      }
      // OFF: disarm + stop. graceful first; the kill is the backup.
      const shieldWasRunning = shieldRunningNow();
      const commandId = crypto.randomBytes(8).toString('hex');
      // finding 5: enqueue the quit, never overwrite.
      enqueueShieldCommand(shieldWasRunning
        ? { id: commandId, action: 'quit', disarm: true, ts: new Date().toISOString() }
        : { id: commandId, action: 'disarm', ts: new Date().toISOString() });
      let pid = null;
      try { pid = parseInt(fs.readFileSync(shieldPidPath, 'utf8'), 10) || null; } catch {  }
      const originalPid = pid;
      if (shieldWasRunning && originalPid) {
        // /End legitimately fails when no task instance is running; only called after the graceful path.
        await shieldRunner.end();
        // give the Shield's poll time to see 'quit', ack and exit before the kill.
        const graceMs = Number.isInteger(options.shieldStopGraceMs) ? options.shieldStopGraceMs : 6000;
        const stepMs = 200;
        let superseded = false;
        const graceDeadline = Date.now() + graceMs;
        while (Date.now() < graceDeadline && fs.existsSync(shieldPidPath) && shieldRunningNow()) {
          // supersession guard (P1-2): if OUR quit is no longer the head, a later toggle owns the stop.
          if (!shieldState.shieldCommandQueue.some((c) => c.id === commandId) && shieldState.shieldCommandQueue.length) { superseded = true; break; }
          await new Promise(r => setTimeout(r, Math.min(stepMs, Math.max(1, graceDeadline - Date.now()))));
        }
        if (superseded) {
          logger.event('shield-toggle-superseded', { commandId, pending: (shieldState.shieldCommandQueue[0] && shieldState.shieldCommandQueue[0].action) || null });
          return sendJson(res, 200, { status: 'superseded', note: 'A newer Shield command took over during the stop — kill skipped, pid file and heartbeat untouched.' });
        }
        try { pid = parseInt(fs.readFileSync(shieldPidPath, 'utf8'), 10) || null; } catch { pid = null; }
        if (pid && pid !== originalPid && processAlive(pid)) {
          // generation guard (P1-2): a DIFFERENT live Shield owning the pid file is never tree-killed.
          logger.event('shield-toggle-stale-generation', { commandId, originalPid, freshPid: pid });
          return sendJson(res, 200, { status: 'superseded', note: 'A fresh Shield process appeared mid-stop — it will consume the pending quit.' });
        }
      }
      // backup tree-kill, but ONLY the generation this OFF decided to stop.
      let stopTarget = null;
      if (shieldWasRunning && originalPid && pid === originalPid && shieldRunningNow()) stopTarget = originalPid;
      if (stopTarget !== null) {
        const killed = await shieldRunner.killPid(stopTarget);
        if (!killed.ok) logger.security('shield-toggle-kill-failed', { pid: stopTarget, output: String(killed.output || '').slice(0, 200) });
      }
      // honest stop answer (P2-1): a still-alive target reports failure, not success.
      if (stopTarget !== null && shieldRunningNow()) {
        // poison-quit clearing applies here too (P1-1).
        const poisonIdx = shieldState.shieldCommandQueue.findIndex((c) => c.id === commandId && c.action === 'quit');
        if (poisonIdx >= 0) {
          shieldState.shieldCommandQueue.splice(poisonIdx, 1);
          persistShieldCommand();
        }
        logger.security('shield-toggle-stop-failed', { pid: stopTarget });
        return sendJson(res, 503, { status: 'stop-failed', pid: stopTarget, note: 'The Shield process did not stop (kill failed). Pid file and heartbeat are left intact — try again.' });
      }
      // guarded pid-file cleanup (P2-2): never delete an entry a live foreign process owns.
      let currentPid = null;
      try { currentPid = parseInt(fs.readFileSync(shieldPidPath, 'utf8'), 10) || null; } catch { currentPid = null; }
      if (currentPid === null || currentPid === originalPid || !processAlive(currentPid)) {
        try { fs.rmSync(shieldPidPath, { force: true }); } catch {  }
      }
      if (!shieldRunningNow()) {
        shieldState.shieldSeenAt = 0;
      }
      // poison-quit clearing (P1-1): a quit that was never acked is cleared, so a stale
      // command cannot block the next logon autostart.
      const unackedQuitIdx = shieldState.shieldCommandQueue.findIndex((c) => c.id === commandId && c.action === 'quit');
      if (unackedQuitIdx >= 0) {
        shieldState.shieldCommandQueue.splice(unackedQuitIdx, 1);
        persistShieldCommand();
      }
      logger.event('shield-toggle-stopped', { pid: originalPid, graceful: !!(shieldWasRunning && !shieldRunningNow()) });
      return sendJson(res, 200, { status: 'stopped' });
      } finally {
        shieldState.shieldToggleInFlight = false;
      }
    }
    return NEXT;
  };
}

module.exports = { createShieldRoutes };

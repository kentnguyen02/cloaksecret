'use strict';

const crypto = require('node:crypto');
const path = require('node:path');
const fs = require('node:fs');
const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const { pruneExpired } = require('../../cloak-core/expiring');
const NEXT = require('../http/next');

function createShieldReveal({
  sendJson, reveal, shieldRunningNow, pendingConfirmAlive, confirmation, logger, confirmGrantValid,
  confirmAckPeerVerdict, CONFIRM_GRANT_MS, historyStore, shieldState, persistShieldCommand,
  systemCardMode, settleKeySeekIdentity, strikeKeySeeker, peerIdentity, dialogProofState,
  ATTESTATION_TTL_MS, ackPeerVerdict, attestations, identity, mintRevealFor, ctx, pendingConfirms,
  CONFIRM_CARD_TTL_MS, confirmWaiters, systemCardLauncher, brokerTicketValid, consumeConfirmGrant,
  issueConfirm, revealModePath, callerKey, revealTake, REVEAL_PASS_MAX, registry, fireDecoyHit,
  consumeAttestation, consumeRevealGrant, noteKeySeek, syncSecrets, store, plantDecoys,
  retiredDecoyValues, redactor, secretsById,
}) {
  return async function route(req, res, url, scope) {
    // the passphrase factor is REMOVED. reveal = decoy layer, or
    // tray confirm with a one-shot grant.
    if (req.method === 'GET' && url.pathname === '/admin/reveal/state') {
      return sendJson(res, 200, {
        mode: reveal.revealMode,
        sessionActive: reveal.revealSessionActive,
        shieldConnected: shieldRunningNow(),
        pendingConfirm: !!(pendingConfirmAlive() && confirmation.pendingConfirm.kind === 'reveal-session'),
      });
    }
    if (req.method === 'GET' && url.pathname === '/admin/confirm/state') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('confirm-state-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Confirm state is a dashboard view.' });
      }
      return sendJson(res, 200, {
        pending: pendingConfirmAlive() ? { kind: confirmation.pendingConfirm.kind, label: confirmation.pendingConfirm.label || null } : null,
        grantKind: confirmation.confirmGrant && confirmGrantValid(confirmation.confirmGrant.kind, confirmation.confirmGrant.params) ? confirmation.confirmGrant.kind : null,
      });
    }
    if (req.method === 'POST' && url.pathname === '/admin/confirm/ack') {
      // SHIELD ONLY (P2 closed): the keyboard-verified tray dialog reports the human's answer.
      if (scope !== 'shield') {
        logger.security('confirm-ack-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only', hint: 'Confirmations are granted only through the Cloak Shield tray dialog.' });
      }
      // 4.5: the token is a readable file, not an identity. the ack must come from the pinned process.
      const ackIdentity = await confirmAckPeerVerdict(req);
      if (!ackIdentity.ok) {
        logger.security('confirm-ack-identity-denied', {
          reason: ackIdentity.reason, pid: ackIdentity.pid, pinned: ackIdentity.pinned,
        });
        return sendJson(res, 403, {
          error: ackIdentity.error,
          hint: 'Confirmations are granted by the Cloak Shield process itself, not by a token holder.',
        });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof payload?.granted !== 'boolean' || typeof payload?.reqId !== 'string') return sendJson(res, 400, { error: 'invalid_ack' });
      if (pendingConfirmAlive() && confirmation.pendingConfirm.reqId === payload.reqId) {
        const kind = confirmation.pendingConfirm.kind;
        if (payload.granted) {
          confirmation.confirmGrant = { kind, params: confirmation.pendingConfirm.params, expiresAt: Date.now() + CONFIRM_GRANT_MS };
          logger.security('confirm-granted', { kind });
          if (kind === 'reveal-session') {
            reveal.revealSessionActive = true;
            historyStore.append({ kind: 'event', event: { action: 'reveal-session', subject: 'tray confirm', verdict: 'granted', reason: reveal.revealMode } });
          }
        } else {
          logger.security('confirm-denied', { kind });
        }
        confirmation.pendingConfirm = null;
        const confirmIdx = shieldState.shieldCommandQueue.findIndex((c) => c.reqId === payload.reqId);
        if (confirmIdx >= 0) { shieldState.shieldCommandQueue.splice(confirmIdx, 1); persistShieldCommand(); }
      }
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && url.pathname === '/admin/reveal/dialog/challenge') {
      if (systemCardMode) { await settleKeySeekIdentity(req); strikeKeySeeker(req, 'retired-route-probe'); return sendJson(res, 404, { error: 'route_retired', hint: 'Dialog challenges are issued by the SYSTEM attest lane.' }); }
      if (scope !== 'shield') {
        logger.security('reveal-dialog-challenge-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only', hint: 'Dialog challenges are issued only to the Cloak Shield.' });
      }
      const cb = await readBody(req, JSON_BODY_LIMIT);
      if (!cb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let cp;
      try { cp = JSON.parse(cb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof cp?.credId !== 'string' || !/^cred_[0-9a-f]{24}$/.test(cp.credId)) {
        return sendJson(res, 400, { error: 'invalid_challenge_request' });
      }
      const challenge = crypto.randomBytes(16).toString('hex');
      const asker = await peerIdentity(req, { fresh: true });
      dialogProofState.challenges.set(challenge, {
        credId: cp.credId, pid: asker && asker.pid ? asker.pid : null, expiresAt: Date.now() + ATTESTATION_TTL_MS,
      });
      return sendJson(res, 200, { ok: true, challenge });
    }
    if (req.method === 'POST' && url.pathname === '/admin/reveal/dialog/ack') {
      if (systemCardMode) { await settleKeySeekIdentity(req); strikeKeySeeker(req, 'retired-route-probe'); return sendJson(res, 404, { error: 'route_retired', hint: 'Dialog approvals are reported by the SYSTEM card over the attest pipe.' }); }
      if (scope !== 'shield') {
        logger.security('reveal-dialog-ack-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only', hint: 'Only the Cloak Shield reports a completed confirm card.' });
      }
      const db = await readBody(req, JSON_BODY_LIMIT);
      if (!db.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let dp;
      try { dp = JSON.parse(db.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof dp?.credId !== 'string' || !/^cred_[0-9a-f]{24}$/.test(dp.credId) ||
          typeof dp?.granted !== 'boolean' ||
          (dp.granted && (typeof dp?.proof !== 'string' || !/^[0-9a-f]{32}$/.test(dp.proof)))) {
        return sendJson(res, 400, { error: 'invalid_dialog_ack' });
      }
      if (dp.granted) {
        const ch = dialogProofState.challenges.get(dp.proof);
        if (!ch || ch.credId !== dp.credId || Date.now() > ch.expiresAt || dialogProofState.usedProofs.has(dp.proof)) {
          if (ch) dialogProofState.challenges.delete(dp.proof);
          logger.security('reveal-dialog-proof-denied', { id: dp.credId.slice(0, 12) });
          return sendJson(res, 403, { error: 'dialog_proof_invalid', hint: 'The confirm card did not return a valid physical proof for this request.' });
        }
        const ackPeer = await peerIdentity(req, { fresh: true });
        const verdict = await ackPeerVerdict(ackPeer, ch);
        if (!verdict.ok) {
          dialogProofState.challenges.delete(dp.proof);
          logger.security('reveal-dialog-identity-denied', {
            id: dp.credId.slice(0, 12), reason: verdict.reason, pid: ackPeer && ackPeer.pid,
          });
          return sendJson(res, 403, {
            error: verdict.error,
            // R2 (verification round): ackPeerVerdict already explains THIS refusal
            // (`broker-free-at-boot` needs a different action from `broker-owned-elsewhere`),
            // and the fixed string threw that away, so the one failure the user can fix
            // themselves arrived as a generic "not by a token holder".
            hint: verdict.hint || 'Dialog approvals are reported by the Cloak Shield process itself, not by a token holder.',
          });
        }
        dialogProofState.challenges.delete(dp.proof);
        pruneExpired(dialogProofState.usedProofs, (at) => at);
        dialogProofState.usedProofs.set(dp.proof, Date.now() + ATTESTATION_TTL_MS);
        dialogProofState.approvals.set(dp.credId, { expiresAt: Date.now() + ATTESTATION_TTL_MS });
        logger.security('reveal-dialog-approved', { id: dp.credId.slice(0, 12) });
      } else {
        dialogProofState.approvals.delete(dp.credId);
        attestations.delete(dp.credId);
      }
      return sendJson(res, 200, { ok: true });
    }
    if (req.method === 'POST' && url.pathname === '/admin/reveal/grant') {
      if (systemCardMode) { await settleKeySeekIdentity(req); strikeKeySeeker(req, 'retired-route-probe'); return sendJson(res, 404, { error: 'route_retired', hint: 'Reveal grants are minted by the SYSTEM attest lane.' }); }
      if (scope !== 'shield') {
        logger.security('reveal-grant-denied', { scope, viaPipe: !!req.viaPipe });
        return sendJson(res, 403, { error: 'shield_only', hint: 'Reveal grants are issued by the Cloak Shield after the tray confirmation.' });
      }
      if (req.viaPipe) {
        logger.security('reveal-grant-identity-denied', { reason: 'pipe-mint-retired' });
        return sendJson(res, 403, { error: 'mint_requires_verified_process', hint: 'Grant minting is kernel-verified: the Shield mints over the service API from its own process.' });
      }
      if (req.socket) {
        const ident = await identity.resolve(req.socket.remoteAddress, req.socket.remotePort, req.socket.localAddress, req.socket.localPort, { fresh: true });
        if (ident && ident.pid && ident.brokerPid && ident.pid !== ident.brokerPid) {
          const role = await identity.processRole(ident.pid);
          identity.strike(ident.pid, (role && role.image) || ident.image || null, 'grant-mint-identity');
        }
      }
      const gb = await readBody(req, JSON_BODY_LIMIT);
      if (!gb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let gp;
      try { gp = JSON.parse(gb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof gp?.grant !== 'string' || !/^[0-9a-f]{32}$/.test(gp.grant) ||
          typeof gp?.credId !== 'string' || !/^cred_[0-9a-f]{24}$/.test(gp.credId)) {
        return sendJson(res, 400, { error: 'invalid_grant' });
      }
      const approval = dialogProofState.approvals.get(gp.credId);
      if (!approval || Date.now() > approval.expiresAt) {
        if (approval) dialogProofState.approvals.delete(gp.credId);
        logger.security('reveal-grant-denied', { reason: 'no-dialog-approval', id: gp.credId.slice(0, 12) });
        return sendJson(res, 403, { error: 'mint_requires_dialog', hint: 'Grant minting requires a completed Cloak Shield confirm card for this credential.' });
      }
      dialogProofState.approvals.delete(gp.credId);
      if (!mintRevealFor(gp.credId, gp.grant)) return sendJson(res, 400, { error: 'invalid_grant' });
      return sendJson(res, 200, { ok: true, attestation: attestations.get(gp.credId).nonce });
    }

    if (req.method === 'POST' && url.pathname === '/admin/reveal/confirm/start') {
      if (!systemCardMode) return sendJson(res, 404, { error: 'route_retired' });
      if (!req.viaPipe || scope !== 'shield') {
        logger.security('confirm-start-denied', { scope, viaPipe: !!req.viaPipe });
        return sendJson(res, 403, { error: 'pipe_shield_only', hint: 'Confirm cards start only from the Shield over the verified secret pipe.' });
      }
      if (!ctx.attestLane || !ctx.attestLane.verified) {
        logger.security('confirm-start-denied', { reason: 'attest-lane-unverified' });
        return sendJson(res, 503, { error: 'attest_unavailable', hint: 'The SYSTEM attest lane did not verify its DACL.' });
      }
      const sb = await readBody(req, JSON_BODY_LIMIT);
      if (!sb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let sp;
      try { sp = JSON.parse(sb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (typeof sp?.credId !== 'string' || !/^cred_[0-9a-f]{24}$/.test(sp.credId) ||
          typeof sp?.grant !== 'string' || !/^[0-9a-f]{32}$/.test(sp.grant)) {
        return sendJson(res, 400, { error: 'invalid_confirm_request' });
      }
      for (const [key, pc] of pendingConfirms) {
        if (pc.credId === sp.credId && !pc.consumed && Date.now() <= pc.expiresAt) {
          return sendJson(res, 503, { error: 'confirm_busy' });
        }
        if (Date.now() > pc.expiresAt) { pendingConfirms.delete(key); }
      }
      const secret = crypto.randomBytes(16).toString('hex');
      const pending = { credId: sp.credId, secret, grant: sp.grant, expiresAt: Date.now() + CONFIRM_CARD_TTL_MS, consumed: false };
      pendingConfirms.set(secret, pending);
      const approved = await new Promise((resolve) => {
        const timer = setTimeout(() => {
          confirmWaiters.delete(secret);
          pendingConfirms.delete(secret);
          logger.security('confirm-card-timeout', { id: sp.credId.slice(0, 12) });
          resolve(false);
        }, CONFIRM_CARD_TTL_MS);
        timer.unref?.();
        confirmWaiters.set(secret, { resolve, timer });
        Promise.resolve().then(() => systemCardLauncher({
          psExe: `${process.env.SystemRoot || 'C:\\Windows'}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`,
          cardScript: path.join(__dirname, '..', '..', 'shield', 'helper.ps1'),
          secret, credId: sp.credId, grant: sp.grant,
          attestPipe: ctx.attestLane.pipeName,
          theme: sp.theme === 'light' ? 'light' : 'dark',
          log: logger,
        })).catch((e) => {
          logger.security('confirm-card-launch-failed', { error: String(e && e.message || e).slice(0, 200) });
          pending.consumed = true;
          pendingConfirms.delete(secret);
          const w = confirmWaiters.get(secret);
          if (w) { clearTimeout(w.timer); confirmWaiters.delete(secret); w.resolve(false); }
        });
      });
      return sendJson(res, 200, { ok: true, approved });
    }
    if (req.method === 'POST' && url.pathname === '/admin/broker/verify') {
      if (!req.viaPipe || scope !== 'shield') {
        logger.security('broker-ticket-verify-denied', { scope, viaPipe: !!req.viaPipe });
        return sendJson(res, 403, { error: 'pipe_shield_only' });
      }
      const tb = await readBody(req, JSON_BODY_LIMIT);
      if (!tb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let tp;
      try { tp = JSON.parse(tb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      if (brokerTicketValid(tp?.ticket)) return sendJson(res, 200, { ok: true });
      logger.security('broker-ticket-rejected', {});
      return sendJson(res, 403, { error: 'ticket_invalid' });
    }
    if (req.method === 'POST' && url.pathname === '/admin/reveal/mode') {
      if (scope !== 'admin' && scope !== 'page' && scope !== 'shield') {
        logger.security('reveal-mode-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Switching the reveal protection is an owner action — the Cloak Shield tray menu (Reveal protection) or the admin link.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const mode = payload?.mode;
      if (mode !== 'decoy' && mode !== 'tray') return sendJson(res, 400, { error: 'invalid_mode', hint: "mode must be 'decoy' or 'tray'" });
      if (scope === 'page' && !consumeConfirmGrant('reveal-mode', { mode })) {
        issueConfirm('reveal-mode', { mode }, `Allow switching reveal protection to ${mode}?`);
        return sendJson(res, 202, { status: 'pending', pending: true, detail: 'Confirm at the Cloak Shield tray dialog (Enter = allow), then try again.' });
      }
      reveal.revealMode = mode;
      reveal.revealSessionActive = false; // a mode switch re-arms the human gate
      try {
        fs.writeFileSync(revealModePath, JSON.stringify({ mode, switchedAt: new Date().toISOString() }), { mode: 0o600 });
      } catch {  }
      logger.security('reveal-mode-switched', { mode });
      historyStore.append({ kind: 'event', event: { action: 'reveal-mode', subject: mode, verdict: 'success', reason: null } });
      return sendJson(res, 200, { ok: true, mode: reveal.revealMode });
    }
    if (req.method === 'POST' && url.pathname === '/admin/reveal/session/start') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('reveal-session-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The reveal session is a dashboard flow.' });
      }
      if (reveal.revealMode !== 'tray') {
        return sendJson(res, 400, { error: 'not_tray_mode', hint: 'The once-per-session confirm only applies in tray mode; decoy mode needs no confirm.' });
      }
      if (!shieldRunningNow()) {
        return sendJson(res, 409, { error: 'shield_not_running', hint: 'Tray-confirm reveal needs the Cloak Shield running. Start the Shield, or switch the reveal protection to decoy mode in the Cloak Shield tray menu (Reveal protection).' });
      }
      if (!pendingConfirmAlive() || confirmation.pendingConfirm.kind !== 'reveal-session') issueConfirm('reveal-session', {}, 'Allow key reveals for this session?');
      return sendJson(res, 200, { ok: true, pending: true });
    }
    const revealMatch = /^\/admin\/credentials\/(cred_[0-9a-f]{24})\/reveal$/.exec(url.pathname);
    if (req.method === 'POST' && revealMatch) {
      if (scope === 'mcp') {
        logger.security('reveal-denied', { scope, reason: 'mcp-scope' });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The MCP scope is metadata-only — reveal is a dashboard action.' });
      }
      const id = revealMatch[1];
      const revealCaller = await callerKey(req);
      const perCred = revealTake(`${id}:${scope}:${revealCaller}`, 5);
      if (!perCred.allowed) {
        logger.security('reveal-rate-limited', { id: id.slice(0, 12), scope, caller: revealCaller, bucket: 'credential' });
        return sendJson(res, 429, { error: 'reveal_rate_limited', retryAfterMs: perCred.retryAfterMs });
      }
      const perPass = revealTake(`pass:${revealCaller}`, REVEAL_PASS_MAX);
      if (!perPass.allowed) {
        logger.security('reveal-rate-limited', { scope, caller: revealCaller, bucket: 'pass', count: perPass.count });
        return sendJson(res, 429, {
          error: 'reveal_rate_limited',
          retryAfterMs: perPass.retryAfterMs,
          hint: 'this caller has revealed more credentials in five minutes than the pass meter allows',
        });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      let rec = null;
      try { rec = registry.get(id); } catch {  }
      if (rec && rec.decoy) fireDecoyHit('reveal', id);
      // protection core step 4: a real key
      // never crosses TCP to page/shield scopes. over the pipe it needs BOTH the client grant
      // AND the service-issued attestation for this id. fail closed: an unknown record gets
      // the same gate; a null record never becomes a free reveal.
      const realKey = !rec || !rec.decoy;
      // protect the real key without friction. in DECOY mode the
      // decoy layer IS the protection; seeing a registered key from the dashboard is a plain
      // token-gated click. everything a thief looks like keeps the broker gate: a presented
      // grant (replay shape), an orphan with no record, every shield-scope pull.
      const ownerDirect = reveal.revealMode === 'decoy' && scope === 'page' && rec && !rec.decoy &&
        typeof payload?.grant !== 'string';
      if (realKey && !ownerDirect && (scope === 'page' || scope === 'shield') &&
          !(req.viaPipe && typeof payload?.grant === 'string' &&
            consumeAttestation(id) && consumeRevealGrant(payload.grant, id))) {
        if (typeof payload?.grant === 'string' && !req.viaPipe) {
          await settleKeySeekIdentity(req);
          noteKeySeek(req, 'reveal-probe');
        }
        logger.security('reveal-needs-broker', { id: id.slice(0, 12), scope });
        return sendJson(res, 403, { error: 'reveal_needs_broker', hint: 'In tray mode real keys are revealed by the Cloak Shield broker - the tray will ask once (click Confirm), then the key appears. Switch Reveal protection to decoy mode for click-and-see.' });
      }
      syncSecrets();
      let value;
      try {
        value = store.get(id);
      } catch (e) {
        if (/secret-not-found/.test(String(e?.message || ''))) {
          logger.security('reveal-not-found', { id: id.slice(0, 12) });
          return sendJson(res, 404, { error: 'not_found' });
        }
        logger.security('reveal-store-failed', { id: id.slice(0, 12) });
        return sendJson(res, 500, { error: 'store_unavailable' });
      }
      logger.security('reveal-granted', { id: id.slice(0, 12), mode: reveal.revealMode, decoy: rec ? rec.decoy === true : false });
      return sendJson(res, 200, { value });
    }
    // ---- Decoys (owner design 2026-11-13; ROADMAP Phase 8) ----------------------------------
    // plant:  {providers?: string[], count?: number} -> fake tokens into the vault.
    // rotate: retire every decoy (its VALUE stays a raw-key tripwire for this boot) and
    //         plant a fresh batch. These endpoints are owner-facing; agent-facing decoy
    //         behavior stays normal by design (the proxy/swap/reveal decoy checks).
    if (req.method === 'POST' && url.pathname === '/admin/decoys/plant') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('decoys-plant-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'Planting decoys is an owner action — the admin link.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const plantParams = { providers: payload?.providers ?? null, count: payload?.count ?? null };
      if (scope !== 'admin' && !consumeConfirmGrant('decoys-plant', plantParams)) {
        issueConfirm('decoys-plant', plantParams, 'Allow planting new decoy fake tokens?');
        return sendJson(res, 202, { status: 'pending', pending: true, detail: 'Confirm at the Cloak Shield tray dialog (Enter = allow), then try again.' });
      }
      const current = registry.list().filter((r) => r.decoy).length;
      if (current >= 20) {
        return sendJson(res, 409, { error: 'decoy_cap_reached', hint: '20 decoys max - rotate instead (POST /admin/decoys/rotate).' });
      }
      const planted = plantDecoys(payload?.providers, payload?.count);
      return sendJson(res, 200, { ok: true, planted });
    }
    if (req.method === 'POST' && url.pathname === '/admin/decoys/rotate') {
      if (scope !== 'admin' && scope !== 'shield') {
        if (scope !== 'page') {
          logger.security('decoys-rotate-denied', { scope });
          return sendJson(res, 403, { error: 'admin_only', hint: 'Rotating decoys is an owner action — the Cloak Shield tray menu (Reveal protection) or the admin link.' });
        }
        if (!consumeConfirmGrant('decoys-rotate', {})) {
          issueConfirm('decoys-rotate', {}, 'Allow rotating the decoy fake tokens?');
          return sendJson(res, 202, { status: 'pending', pending: true, detail: 'Confirm at the Cloak Shield tray dialog (Enter = allow), then try again.' });
        }
      }
      syncSecrets();
      let retired = 0;
      for (const rec of registry.list()) {
        if (!rec.decoy) continue;
        try {
          const v = store.get(rec.id);
          if (typeof v === 'string') { retiredDecoyValues.add(v); redactor.unregister(v); }
        } catch {  }
        try { store.remove(rec.id); } catch {  }
        registry.remove(rec.id);
        secretsById.delete(rec.id);
        retired++;
      }
      const planted = plantDecoys(null, null);
      historyStore.append({ kind: 'event', event: { action: 'decoy-rotate', subject: `${retired} retired, ${planted.length} planted`, verdict: 'success', reason: null } });
      return sendJson(res, 200, { ok: true, retired, planted: planted.length });
    }
    return NEXT;
  };
}

module.exports = { createShieldReveal };

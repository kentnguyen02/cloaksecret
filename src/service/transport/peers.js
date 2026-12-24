'use strict';

function createTransportPeers({
  identity, logger, shieldToken, isClosing,
}) {
  // honeypot trap (owner design 2026-11-23): an app that reaches for the real key is
  // stunned (5s/30s/5min ladder, then image-stun so respawning does not escape). reference
  // traffic never touches these offense sites.
  const keySeekWindowMs = 60000;
  const keySeekThreshold = 3;
  const keySeekAttempts = new Map();
  async function settleKeySeekIdentity(req) {
    const sock = req && req.socket;
    if (!sock || !sock._identityReady || (req.identity && req.identity.pid)) return;
    const settled = await Promise.race([
      sock._identityReady.catch(() => null),
      new Promise((r) => setTimeout(() => r(null), 1500)),
    ]);
    if (settled) req.identity = settled;
  }
  function strikeKeySeeker(req, reason) {
    if (identity.mode !== 'enforce' || !identity.available()) return;
    const id = req && req.identity;
    if (!id || !id.pid || id.platform !== 'win32') return;
    if (id.class === 'shield' || id.class === 'self') return;
    identity.strike(id.pid, id.image || null, reason, ownerCapFor(req));
  }
  // A1 (audit 2026-11-28, F02-1): the reveal dialog binds to the peer PID from the kernel
  // table, not to a nonce. a pipe call has no pid: identity is null there, never assumed.
  function peerIdentity(req, { fresh = false } = {}) {
    if (!identity.available() || !req || req.viaPipe) return null;
    const sock = req.socket;
    if (!sock || !sock.remotePort) return null;
    return identity.resolve(sock.remoteAddress, sock.remotePort, sock.localAddress, sock.localPort, { fresh })
      .catch(() => null);
  }
  // ack rule: the BOOT-TIME owner of the listening port is the Shield (A1-R). a peer that
  // binds the port later is refused. no pin = fail closed; the only late pin is a Shield
  // the SERVICE itself started.
  async function ackPeerVerdict(peer, challenge) {
    if (!identity.available()) return { ok: true };
    if (!peer || !peer.pid) return { ok: false, error: 'ack_peer_unknown', reason: 'no-kernel-pid' };
    const ownsBroker = Number.isInteger(peer.brokerPid) && peer.brokerPid === peer.pid;
    if (!ownsBroker) {
      return {
        ok: false,
        error: 'ack_peer_not_shield',
        reason: peer.brokerPid ? 'broker-owned-elsewhere' : 'broker-not-bound',
      };
    }
    await identity.awaitPin();
    await identity.reconcileBrokerPin().catch(() => null);
    const pin = identity.brokerPin();
    if (!pin || !Number.isInteger(pin.pid)) {
      return {
        ok: false,
        error: 'ack_peer_unpinned',
        reason: 'broker-free-at-boot',
        hint: 'Nothing held the Shield broker port when Cloak started, so this session has no pinned Shield. Start the Shield from Cloak\u2019s own toggle (not the desktop shortcut) and reveal works again.',
      };
    }
    if (peer.pid !== pin.pid) {
      return { ok: false, error: 'ack_peer_not_pinned', reason: 'port-taken-after-boot' };
    }
    if (Number.isInteger(challenge.pid) && challenge.pid !== peer.pid) {
      return { ok: false, error: 'ack_pid_mismatch', reason: 'challenge-pid' };
    }
    return { ok: true };
  }

  // 4.5 (2026-11-29): confirm ack gated on the kernel pid, not scope alone (the shield
  // token is a readable file). pipe calls pass on the hello pin; off-Windows the
  // scope-only rule stands for tests.
  async function confirmAckPeerVerdict(req) {
    if (!identity.available()) return { ok: true, reason: 'no-kernel-answer' };
    if (req && req.viaPipe) return { ok: true, reason: 'pipe-hello-verified' };
    const peer = await peerIdentity(req, { fresh: true }).catch(() => null);
    if (!peer || !peer.pid) {
      // "no kernel row" is not "you are the Shield": fail closed whenever a pin exists.
      await identity.awaitPin();
      const pinNow = identity.brokerPin();
      if (pinNow && Number.isInteger(pinNow.pid)) {
        logger.security('confirm-ack-unknown-peer', { pinned: pinNow.pid });
        return { ok: false, error: 'ack_peer_unknown', reason: 'no-kernel-row' };
      }
      return { ok: true, reason: 'no-kernel-answer' };
    }
    if (peer.pid === process.pid) return { ok: true, reason: 'self' };
    await identity.awaitPin();
    await identity.reconcileBrokerPin().catch(() => null);
    const pin = identity.brokerPin();
    if (!pin || !Number.isInteger(pin.pid)) return { ok: true, reason: 'unpinned' };
    if (peer.pid !== pin.pid) {
      return { ok: false, error: 'ack_peer_not_pinned', reason: 'port-taken-after-boot', pid: peer.pid, pinned: pin.pid };
    }
    return { ok: true, reason: 'pinned' };
  }

  // F06-1 (audit 2026-11-28): the pipe hello names its pid + a loopback port it holds;
  // the kernel must confirm that pid owns the port AND it is the boot pin. no pin = the
  // token-only rule stays, and the lane says so once per boot.
  let pipeUnpinnedLogged = false;
  async function pipePeerVerdict(hello, token) {
    if (typeof token !== 'string' || token.length === 0 || token !== shieldToken) return { ok: false, reason: 'token' };
    if (!identity.available()) return { ok: true };
    await identity.awaitPin();
    // an exited pin follows its replacement, else the pipe (and every command) stays severed for the whole boot (owner, 2026-11-29).
    await identity.reconcileBrokerPin().catch(() => null);
    const pin = identity.brokerPin();
    if (!pin || !Number.isInteger(pin.pid)) {
      if (!pipeUnpinnedLogged) {
        pipeUnpinnedLogged = true;
        logger.security('pipe-peer-unpinned', { hint: 'no broker owner at boot: the pipe lane falls back to the token alone for this boot' });
      }
      return { ok: true, reason: 'unpinned' };
    }
    const pid = Number(hello && hello.pid);
    const port = Number(hello && hello.port);
    if (!Number.isInteger(pid) || !Number.isInteger(port) || port <= 0) {
      logger.security('pipe-peer-unproven', { pinned: pin.pid, pid: Number.isInteger(pid) ? pid : null, port: Number.isInteger(port) ? port : null });
      return { ok: false, reason: 'no-process-proof' };
    }
    if (pid !== pin.pid) {
      logger.security('pipe-peer-not-shield', { pinned: pin.pid, claimed: pid, reason: 'not-the-pinned-process' });
      return { ok: false, reason: 'not-pinned-peer' };
    }
    const owner = await identity.pidOfLocalPort(port);
    if (owner !== pid) {
      logger.security('pipe-peer-not-shield', { claimed: pid, port, kernelPid: owner, reason: 'the port is not that process\'s' });
      return { ok: false, reason: 'kernel-pid-mismatch' };
    }
    return { ok: true };
  }

  // A1-R: pin the Shield we just started. brief poll, only an owner not already holding the port.
  // A1-R second half: the logon task starts the Shield after our boot read; watch and pin it once.
  const SHIELD_APPEAR_WINDOW_MS = 10 * 60 * 1000;
  let pinWatchStarted = false;
  function watchForLateShield() {
    if (pinWatchStarted || !identity.available()) return;
    pinWatchStarted = true;
    const startedAt = Date.now();
    const tick = async () => {
      if (isClosing()) return;
      const pin = identity.brokerPin();
      if (pin && Number.isInteger(pin.pid)) return;
      if (Date.now() - startedAt > SHIELD_APPEAR_WINDOW_MS) return;
      try {
        const owner = await identity.brokerOwner();
        if (owner) {
          const role = await identity.processRole(owner).catch(() => null);
          const cmd = String((role && role.cmdline) || '');
          if (identity.isShieldProcess(role)) {
            const armed = await identity.armBrokerPin().catch(() => null);
            if (armed && Number.isInteger(armed.pid)) {
              logger.security('broker-pin-late', { pid: armed.pid, via: 'port-appearance', cmd: cmd.slice(0, 80) });
              return;
            }
          }
        }
      } catch {  }
      setTimeout(() => { tick().catch(() => {}); }, 1000).unref?.();
    };
    tick().catch(() => {});
  }

  function armBrokerPinSoon(previousOwner) {
    let tries = 0;
    const tick = async () => {
      tries++;
      const pin = await identity.armBrokerPin({ notPid: previousOwner }).catch(() => null);
      if (pin && Number.isInteger(pin.pid)) return;
      if (tries >= 20) {
        logger.security('broker-pin-arm-timeout', { previousOwner, hint: 'the started Shield never took the broker port: reveals stay refused this boot' });
        return;
      }
      setTimeout(() => { tick().catch(() => {}); }, 250).unref?.();
    };
    tick().catch(() => {});
  }

  // a caller that PRESENTED a real token is the owner's own hand (dashboard tab, admin link).
  const OWNER_STUN_CAP_MS = 5000;
  function ownerCapFor(req) {
    const s = req && req.authScope;
    return (s === 'page' || s === 'admin') ? { maxStunMs: OWNER_STUN_CAP_MS } : undefined;
  }
  // a grant on the plain lane is a replay: real grants only cross the pipe.
  function noteKeySeek(req, reason) {
    if (identity.mode !== 'enforce' || !identity.available()) return;
    const id = req && req.identity;
    if (!id || !id.pid || id.platform !== 'win32') return;
    if (id.class === 'shield' || id.class === 'self') return;
    const t = Date.now();
    const arr = (keySeekAttempts.get(id.pid) || []).filter((x) => t - x <= keySeekWindowMs);
    arr.push(t);
    keySeekAttempts.set(id.pid, arr);
    if (arr.length >= keySeekThreshold) {
      keySeekAttempts.delete(id.pid);
      identity.strike(id.pid, id.image || null, reason, ownerCapFor(req));
    }
  }
  return {
    confirmAckPeerVerdict, settleKeySeekIdentity, strikeKeySeeker, peerIdentity, ackPeerVerdict,
    noteKeySeek, armBrokerPinSoon, pipePeerVerdict, watchForLateShield,
  };
}

module.exports = { createTransportPeers };

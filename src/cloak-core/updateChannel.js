'use strict';

// A separate per-install key authenticates only the inline Shield's update poll.
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const route = '/admin/shield/update-channel';

function sign(key, ...parts) {
  return crypto.createHmac('sha256', key).update(JSON.stringify(parts)).digest('hex');
}

function matches(value, expected) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/.test(value)
    && crypto.timingSafeEqual(Buffer.from(value), Buffer.from(expected));
}

function serviceChannel(key) {
  const seen = new Map();
  return (headers) => {
    if (!key || key.length !== 32) return null;
    const nonce = headers['x-update-nonce'];
    const state = headers['x-update-state'];
    const id = headers['x-update-id'] || '';
    const now = Date.now();
    if (!/^\d{13}-[a-f0-9]{32}$/.test(nonce) || Math.abs(now - Number(nonce.slice(0, 13))) > 15000
      || !['poll', 'installing', 'failed', 'cancelled'].includes(state)
      || (state === 'poll' ? id !== '' : !/^[a-f0-9]{16}$/.test(id))
      || !matches(headers['x-update-proof'], sign(key, 'request', nonce, state, id))) return null;
    for (const [n, expiry] of seen) if (expiry < now) seen.delete(n);
    if (seen.has(nonce) || seen.size >= 2048) return null;
    seen.set(nonce, now + 30000);
    return { state, id, reply: (value) => ({ id: value, proof: sign(key, 'reply', nonce, value) }) };
  };
}

function updateClient(key, baseUrl = 'http://127.0.0.1:8787') {
  if (key.length !== 32 || !/^http:\/\/127\.0\.0\.1:\d+$/.test(baseUrl)) throw new Error('invalid-update-channel');
  return async (state = 'poll', id = '') => {
    const nonce = Date.now() + '-' + crypto.randomBytes(16).toString('hex');
    const res = await fetch(baseUrl + route, {
      method: state === 'poll' ? 'GET' : 'POST', redirect: 'error', signal: AbortSignal.timeout(4000),
      headers: { 'x-update-nonce': nonce, 'x-update-state': state, 'x-update-id': id,
        'x-update-proof': sign(key, 'request', nonce, state, id) },
    });
    if (!res.ok) throw new Error('update-channel-refused');
    const body = await res.json();
    if (!matches(body.proof, sign(key, 'reply', nonce, body.id))) throw new Error('invalid-update-reply');
    return { id: body.id };
  };
}

function installedClient() {
  const runtime = process.env.CLOAK_RUNTIME_DIR || path.join(process.env.ProgramData || 'C:\\ProgramData', 'CloakRuntime');
  const stamp = JSON.parse(fs.readFileSync(path.join(runtime, 'deploy-stamp.json'), 'utf8').replace(/^\uFEFF/, ''));
  const wrapped = Buffer.from(stamp.updatePair, 'base64');
  return updateClient(require('./store').dpapiUnwrap(wrapped));
}

module.exports = { route, serviceChannel, updateClient, installedClient };

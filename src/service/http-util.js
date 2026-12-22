'use strict';

const http = require('node:http');
const https = require('node:https');
const net = require('node:net');

// one json responder for every lane; the security header set is not lane-optional.
function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'no-referrer',
  });
  res.end(body);
}

// dial-time resolver pinned to the validated addresses (audit 2026-11-20, S9 TOCTOU). never
// consults the real resolver, so a rebind cannot redirect the socket. empty set fails closed.
function makePinnedLookup(validatedAddrs) {
  const addrs = (validatedAddrs || [])
    .filter((a) => a && typeof a.address === 'string')
    .map((a) => ({ address: a.address, family: a.family === 6 || net.isIPv6(a.address) ? 6 : 4 }));
  return (host, opts, cb) => {
    if (!addrs.length) return cb(new Error('no-validated-address'));
    if (opts && opts.all) return cb(null, addrs);
    return cb(null, addrs[0].address, addrs[0].family);
  };
}

// one pinned upstream dial (S9 TOCTOU). http.request never follows redirects. F03-9 + owner
// 2026-12-09: the deadline guards the dial only, cleared when headers arrive; the stream's
// pace and length after that are the vendor's to decide. a buffer body carries an explicit content-length.
function dialUpstreamPinned(target, { method, headers, body, validatedAddrs, timeoutMs }) {
  const mod = target.protocol === 'https:' ? https : http;
  return new Promise((resolve, reject) => {
    const reqOpts = { method, headers };
    if (validatedAddrs) reqOpts.lookup = makePinnedLookup(validatedAddrs);
    if (body && body.length > 0) reqOpts.headers = { ...headers, 'content-length': String(body.length) };
    let timer = null;
    const timeoutErr = new Error('upstream_timeout');
    timeoutErr.name = 'TimeoutError';
    const ureq = mod.request(target, reqOpts, (ures) => {
      if (timer) { clearTimeout(timer); timer = null; } // headers arrived: the stream is free
      resolve(ures);
    });
    if (timeoutMs) {
      timer = setTimeout(() => ureq.destroy(timeoutErr), timeoutMs);
      timer.unref(); // an armed deadline never holds the process open (AbortSignal.timeout parity)
    }
    ureq.on('error', (e) => {
      if (timer) clearTimeout(timer);
      if (e === timeoutErr) { reject(timeoutErr); return; }
      reject(new Error('upstream dial failed', { cause: e }));
    });
    if (body && body.length > 0) ureq.end(body); else ureq.end();
  });
}

module.exports = { sendJson, makePinnedLookup, dialUpstreamPinned };

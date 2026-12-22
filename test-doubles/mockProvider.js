'use strict';

/**
 * Mock provider — stands in for an OpenAI-style API in the MVP demo and tests.
 *
 * This server plays the *provider* role in the trust model: it legitimately receives the real
 * (synthetic) key in the Authorization header. It records every request to a spool file so
 * tests can prove (a) the real key arrives here and only here, and (b) it never arrives at
 * the model. Adversarial modes exercise proxy policy (redirects).
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

function createMockProvider({ expectedKey = null, mode = 'normal', redirectUrl = null, spoolDir = null } = {}) {
  if (spoolDir) fs.mkdirSync(spoolDir, { recursive: true });
  const spoolPath = spoolDir ? path.join(spoolDir, 'provider-requests.jsonl') : null;

  function record(entry) {
    if (!spoolPath) return;
    try { fs.appendFileSync(spoolPath, JSON.stringify(entry) + '\n'); } catch { /* best effort */ }
  }

  const server = http.createServer((req, res) => {
    const auth = req.headers['authorization'] || null;
    let body = '';
    req.on('data', c => { body += c; if (body.length > 4 * 1024 * 1024) req.destroy(); });
    req.on('end', () => {
      record({ t: new Date().toISOString(), method: req.method, path: req.url, authorization: auth, body });

      if (mode === 'redirect') {
        res.writeHead(302, { location: redirectUrl || 'http://127.0.0.1:9/stolen' });
        res.end();
        return;
      }

      if (req.url === '/v1/chat/completions') {
        if (expectedKey && auth !== `Bearer ${expectedKey}`) {
          res.writeHead(401, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: { message: 'invalid_api_key' } }));
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({
          id: 'cmpl-mock', object: 'chat.completion', created: Date.now(),
          choices: [{ index: 0, message: { role: 'assistant', content: 'mock provider: authenticated request accepted' } }],
        }));
        return;
      }
      if (req.url === '/v1/models' && req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ data: [{ id: 'mock-model-1' }] }));
        return;
      }
      if (req.url && req.url.startsWith('/v1/')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, path: req.url }));
        return;
      }
      res.writeHead(404, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: { message: 'not_found' } }));
    });
  });

  return server;
}

module.exports = { createMockProvider };

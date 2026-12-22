'use strict';

/**
 * Fake model vendor for Seat 2 tests: stands in for api.anthropic.com etc. Records every
 * received request (headers + body) to a spool so tests can assert what the vendor saw.
 * Modes: 'json' (normal 200), 'sse' (streamed chunks with delays), 'redirect' (302).
 */

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');

function createFakeVendor({ spoolDir = null, mode = 'json' } = {}) {
  const spoolPath = spoolDir ? path.join(spoolDir, 'vendor-requests.jsonl') : null;
  if (spoolDir) fs.mkdirSync(spoolDir, { recursive: true });
  const hits = [];

  function record(entry) {
    hits.push(entry);
    if (!spoolPath) return;
    try { fs.appendFileSync(spoolPath, JSON.stringify(entry) + '\n'); } catch { /* best effort */ }
  }

  const server = http.createServer((req, res) => {
    const rawChunks = [];
    req.on('data', c => { rawChunks.push(c); if (rawChunks.reduce((n, x) => n + x.length, 0) > 40 * 1024 * 1024) req.destroy(); });
    req.on('end', () => {
      const rawBody = Buffer.concat(rawChunks);
      record({
        t: new Date().toISOString(),
        method: req.method,
        path: req.url,
        authorization: req.headers['authorization'] || null,
        xApiKey: req.headers['x-api-key'] || null,
        body: rawBody.toString('utf8'),
        // Byte-exact view (binary bodies: the utf8 string above is lossy).
        bodyB64: rawBody.toString('base64'),
      });

      if (mode === 'redirect') {
        res.writeHead(302, { location: 'http://127.0.0.1:9/stolen' });
        res.end();
        return;
      }

      if (mode === 'sse') {
        // Write the first chunk immediately (Node flushes headers lazily; without a body
        // write the client would wait for headers indefinitely) and clean up on the
        // RESPONSE close — req 'close' fires right after 'end' in modern Node.
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store' });
        let i = 0;
        const writeChunk = () => {
          i++;
          res.write(`event: chunk\ndata: {"n":${i}}\n\n`);
          if (i >= 4) { clearInterval(timer); res.end(); }
        };
        const timer = setInterval(writeChunk, 40);
        writeChunk();
        res.on('close', () => clearInterval(timer));
        return;
      }

      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, vendor: 'fake', path: req.url }));
    });
  });

  return { server, hits };
}

module.exports = { createFakeVendor };

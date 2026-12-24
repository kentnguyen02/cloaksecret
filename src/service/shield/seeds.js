'use strict';

const path = require('node:path');
const fs = require('node:fs');
const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const { encChromiumDecrypt, encKeyCachePath, wrapBackup } = require('../../cloak-core/appInventory');
const NEXT = require('../http/next');

function createShieldSeeds({
  demo, sendJson, logger, scanRootsFor,
}) {
  return async function route(req, res, url, scope) {
    if (req.method === 'POST' && url.pathname === '/admin/shield/enc-seed') {
      if (demo) return sendJson(res, 404, { error: 'not_found' });
      if (scope !== 'shield') {
        logger.security('enc-seed-denied', { scope });
        return sendJson(res, 403, { error: 'shield_only', hint: 'Only the Cloak Shield may seed the encrypted-store key.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const homeRaw = String(payload && payload.home || '');
      const home = path.resolve(homeRaw);
      const roots = scanRootsFor('owner').roots || [];
      let isDir = false;
      try { isDir = fs.statSync(home).isDirectory(); } catch { isDir = false; }
      const underRoot = isDir && roots.some(r => {
        const rr = path.resolve(r).toLowerCase();
        const hh = home.toLowerCase();
        return hh === rr || hh.startsWith(rr + path.sep);
      });
      let key = null;
      try { key = Buffer.from(String(payload && payload.keyB64 || ''), 'base64'); } catch { key = null; }
      if (!underRoot || !key || key.length !== 32) {
        logger.security('enc-seed-rejected', { underRoot });
        return sendJson(res, 400, { error: 'invalid_seed' });
      }
      let opened = false;
      try {
        const accountsDir = path.join(home, 'accounts');
        for (const acct of fs.readdirSync(accountsDir)) {
          const f = path.join(accountsDir, acct, 'third-party-providers.enc');
          if (!fs.existsSync(f)) continue;
          if (encChromiumDecrypt(fs.readFileSync(f), key)) { opened = true; break; }
        }
      } catch { opened = false; }
      if (!opened) {
        logger.security('enc-seed-rejected', { reason: 'key-does-not-open-store' });
        return sendJson(res, 400, { error: 'key_does_not_open_store' });
      }
      try {
        const cachePath = encKeyCachePath(home);
        fs.writeFileSync(cachePath, wrapBackup(key.toString('base64'), cachePath));
        logger.event('enc-seed-cached', { home: path.basename(home) });
        return sendJson(res, 200, { ok: true });
      } catch (e) {
        return sendJson(res, 500, { error: 'cache-write-failed' });
      }
    }
    return NEXT;
  };
}

module.exports = { createShieldSeeds };

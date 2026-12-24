'use strict';

const { readBody } = require('../requestBody');
const { JSON_BODY_LIMIT } = require('../http/limits');
const NEXT = require('../http/next');

function createCredentialsOutgoing({
  logger, sendJson, countLeaks, secretsById,
}) {
  return async function route(req, res, url, scope) {
    if (req.method === 'POST' && url.pathname === '/admin/verify-outgoing') {
      // M3 (audit 2026-11-12): admin scope only. answers "does this text contain a stored secret".
      if (scope !== 'admin') {
        logger.security('verify-outgoing-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The leak check is an administrator tool — open Cloak with the admin link.' });
      }
      const rb = await readBody(req, JSON_BODY_LIMIT);
      if (!rb.ok) return sendJson(res, 413, { error: 'body_too_large' });
      let payload;
      try { payload = JSON.parse(rb.buffer.toString('utf8')); } catch { return sendJson(res, 400, { error: 'invalid_json' }); }
      const text = typeof payload?.text === 'string' ? payload.text : '';
      const matched = countLeaks(text);
      return sendJson(res, 200, { clean: matched === 0, checkedSecrets: secretsById.size, matchedCount: matched });
    }
    return NEXT;
  };
}

module.exports = { createCredentialsOutgoing };

'use strict';


const NEXT = require('../http/next');

function createHistoryRoutes({
  logger, sendJson, historyStore,
}) {
  return async function route(req, res, url, scope) {
    if (req.method === 'GET' && url.pathname === '/admin/history') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('history-read-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'History is a dashboard view.' });
      }
      const limitRaw = Number(url.searchParams.get('limit'));
      const limit = Number.isInteger(limitRaw) && limitRaw > 0 ? Math.min(limitRaw, 1000) : 200;
      const includeAll = url.searchParams.get('all') === '1';
      const result = historyStore.query({ limit, includeAll, type: url.searchParams.get('type') || undefined,
        before: url.searchParams.get('before') || undefined, eventId: url.searchParams.get('eventId') || undefined });
      if (result.error) return sendJson(res, result.error === 'history_cursor_unavailable' ? 409 : 400, { error: result.error });
      logger.event('history-read', { count: result.events.length, includeAll });
      return sendJson(res, 200, result);
    }
    return NEXT;
  };
}

module.exports = { createHistoryRoutes };

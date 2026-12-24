'use strict';


const NEXT = require('../http/next');

function createSystemUpdates({
  logger, sendJson, versionDriftCache, currentUpdate,
}) {
  return async function route(req, res, url, scope) {
    // security-v2: the version view. The deployed version and staged flag come from the deploy
    // stamp; the git probe is cached for 60 s (fresh=1 bypasses it after an install) and is
    // injectable for tests. The page gets facts only, installing stays in the Shield's hands.
    if (req.method === 'GET' && url.pathname === '/admin/version') {
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('version-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The version check is a dashboard view.' });
      }
      const versionCache = await versionDriftCache(url.searchParams.get('fresh') === '1');
      // drift 'unknown' = the deploy stamp names a repository we cannot read.
      return sendJson(res, 200, {
        running: versionCache.running,
        available: versionCache.available,
        updateAvailable: versionCache.updateAvailable,
        drift: versionCache.drift,
        deployedVersion: versionCache.deployedVersion,
        buildVerified: versionCache.buildVerified,
        updateRequest: currentUpdate(),
      });
    }
    if (req.method === 'POST' && url.pathname === '/admin/update/run') {
      // the silent SYSTEM lane is closed. The update is ONE UAC prompt
      // from the Shield tray again (Cloak update), so the page cannot install behind it.
      if (scope !== 'admin' && scope !== 'page') {
        logger.security('update-run-denied', { scope });
        return sendJson(res, 403, { error: 'admin_only', hint: 'The update is a dashboard action.' });
      }
      logger.security('update-run-lane-closed', { scope });
      /* Queue and verify the update through Shield. */
      return sendJson(res, 410, { error: 'update_lane_closed', hint: 'Install the staged build from the Cloak Shield tray (Cloak update); Windows asks once.' });
    }
    return NEXT;
  };
}

module.exports = { createSystemUpdates };

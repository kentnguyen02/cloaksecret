'use strict';

// Design example only. No MCP registration, secret lookup or permission changes.
// Claude proposes a target. CredLoop supplies the local inventory and owns approval.
function previewAccess(target, { eligibleApps, connectedApps }) {
  if (!eligibleApps.includes(target)) return { status: 'unsupported' };
  if (connectedApps.includes(target)) return { status: 'already-connected' };

  // Review only. A future installer must recheck scope and obtain local approval.
  return {
    status: 'needs-owner-approval',
    add: [target],
    unchanged: [...connectedApps],
  };
}

module.exports = { previewAccess };

'use strict';

// Offline design example. No database URLs, passwords, network calls or grants.
// A future adapter must verify branch identity and environment independently of the agent.
function previewBranchAccess(request, binding, nowMs) {
  if (binding.environment !== 'development') return 'blocked-environment';
  const scope = ['projectId', 'branchId', 'agentId', 'role'];
  if (!scope.every(key => typeof binding[key] === 'string' && binding[key].trim()
    && binding[key] === request[key])) return 'scope-mismatch';

  // Local access may end before Neon removes the branch.
  const { accessExpiresMs, branchExpiresMs } = binding;
  if (![nowMs, accessExpiresMs, branchExpiresMs].every(Number.isFinite)) return 'invalid-time';
  if (nowMs >= Math.min(accessExpiresMs, branchExpiresMs)) return 'expired';
  return 'needs-owner-approval';
}

module.exports = { previewBranchAccess };

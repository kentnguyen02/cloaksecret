'use strict';

// Design prototype only. No runtime registration, file access or credential values.
// A future MCP tool could supply local status for one user-approved Codex binding.
function reviewCodexConnection({ authMode, approved, binding, protocol, routeMatches }) {
  if (authMode !== 'custom-provider' || approved !== true) return 'leave-unchanged';
  if (binding !== 'active') return 'review-access';
  if (protocol !== 'responses' || routeMatches !== true) return 'review-provider-settings';
  // Matching metadata cannot establish that the provider accepted a request.
  return 'await-model-call';
}

module.exports = { reviewCodexConnection };

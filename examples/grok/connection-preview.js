'use strict';

// Offline design example. Never read environment variables or accept key values.
// A future adapter must verify the CLI version and require explicit API-key mode.
function previewGrokConnection({ authMode, supportsCustomEndpoint, hasAppReference }) {
  if (authMode === 'account' || authMode === 'grok-build-key') return 'leave-unchanged';
  if (authMode !== 'xai-inference-key' || supportsCustomEndpoint !== true) return 'review-setup';
  if (hasAppReference !== true) return 'request-grok-reference';

  // Describe both settings together. This preview cannot apply them or grant access.
  return { XAI_API_KEY: 'app-reference', GROK_XAI_API_BASE_URL: 'local-proxy-url' };
}

module.exports = { previewGrokConnection };

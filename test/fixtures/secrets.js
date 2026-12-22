'use strict';

/**
 * SYNTHETIC test credentials only. These strings are invented for tests; they are not valid
 * credentials for any real provider and must never be replaced with real values.
 */

module.exports = {
  SYNTH_HUGGINGFACE: 'hf_' + 'A'.repeat(34),
  SYNTH_SLACK_BOT: 'xoxb-' + '1'.repeat(12) + '-' + '2'.repeat(12) + '-' + '3'.repeat(24),
  SYNTH_SLACK_USER: 'xoxp-' + '1'.repeat(12) + '-' + '2'.repeat(12) + '-' + '3'.repeat(24),
  SYNTH_STRIPE_LIVE: 'sk_live_' + 'A'.repeat(25),
  SYNTH_STRIPE_TEST: 'sk_test_' + 'B'.repeat(25),
  SYNTH_OPENAI: 'sk-proj-SYNTHETIC-TEST-4f8a2c91e7b3d605a9c1e2f3b4d5c6a7',
  SYNTH_ANTHROPIC: 'sk-ant-api03-SYNTHETIC-TEST-9d2b8e4f1a7c3b5d6e8f0a2c4b6d8e0f',
  SYNTH_GITHUB: 'ghp_SYNTHETICtest0123456789abcdefABCD',
  SYNTH_GENERIC_ASSIGNED: 'Tt9xQ2vLmZ8kR4wP7jN3bF6hC1sD5gY0',
  SYNTH_BEARER: 'EyB7sYNTHbearer9k2m4p6q8r0t2v4x6z8',
  SYNTH_JWT: 'eyJSYW5kb21QYXlsb2Fk.synth3tic-s1gn4tur3-p4yl04d.QXJlU3ludGhldGljU2ln',
  SYNTH_STRIPE: 'sk_test_SYNTHETIC51test0123456789',
  SYNTH_AWS: 'AKIASYNTHETICTEST123',
  // D8 stage 5: prefixed synthetic keys, so a bare `key` field survives the D7 cut.
  SYNTH_OPENROUTER: 'sk-or-v1-0123456789abcdef0123456789abcdef01234567',
  SYNTH_GENERIC_MSY: 'msy_SYNTHETICtest0123456789',
  SYNTH_GENERIC_LRSK: 'lrsk-SYNTHETIC-test-0123456789',
  SYNTH_GENERIC_RV: 'rv_SYNTHETICtest0123456789',
  SYNTH_GENERIC_XPL: 'xpl_SYNTHETICtest0123456789',
  SYNTH_GENERIC_FM: 'fm_SYNTHETICtest0123456789',

  // A high-entropy standalone token with no context (tests the entropy heuristic).
  SYNTH_ENTROPY: 'aB3xK9mQ7wR2tY5uI8oP1lJ4hG6fD0sA',

  // Distinct synthetic keys for tests that require rotation or key independence.
  SYNTH_GENERIC_CLAUDE: 'sk-cs4-SYNTHETIC-CLAUDE-0123456789',
  SYNTH_OTHER_KEY_NONSECRET: 'sk-synthetic-other-000',
  SYNTH_OPENAI_OLD: 'sk-proj-SYNTHETIC_OPENAI_OLD_00000000000000000000',
  SYNTH_OPENAI_NEW: 'sk-proj-SYNTHETIC_OPENAI_NEW_00000000000000000000',

  PLACEHOLDER_TEXTS: [
    'OPENAI_API_KEY=<your-api-key>',
    'OPENAI_API_KEY=${OPENAI_API_KEY}',
    'API_KEY=your-key-here',
    'API_KEY=xxx',
    'API_SECRET=changeme',
    'TOKEN=%APPDATA%',
    'KEY=null',
    'client: { apiKey: process.env.OPENAI_API_KEY }',
    'git commit 9f8b7c6d5e4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c fixed the build',
    'id: 3f6c9a2e-81b4-4d07-9e5a-c0f1d2e3a4b5',
  ],
};

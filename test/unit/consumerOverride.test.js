'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');

const descriptor = { kind: 'hermes', id: 'openrouter', env: 'OPENROUTER_API_KEY' };
const original = '# keep this comment\nproviders:\n  openrouter:\n    key_env: OPENROUTER_API_KEY\n  other:\n    key_env: OTHER_API_KEY\n';
const proxy = 'http://127.0.0.1:8787/v1';

test('Hermes catalogue override inserts an endpoint and reverses byte for byte', () => {
  const { plan } = require('../../src/cloak-core/consumerOverride');
  const changed = plan(original, descriptor, proxy);
  assert.match(changed, /base_url:\s*["']?http:\/\/127\.0\.0\.1:8787\/v1/);
  assert.equal(plan(changed, descriptor, proxy, true), original);
});

test('Hermes catalogue override refuses existing endpoints and ambiguous bindings', () => {
  const { plan } = require('../../src/cloak-core/consumerOverride');
  assert.throws(() => plan(original.replace('    key_env: OPENROUTER_API_KEY', '    key_env: OPENROUTER_API_KEY\n    base_url: https://example.org/v1'), descriptor, proxy));
  assert.throws(() => plan(original + '  duplicate:\n    key_env: OPENROUTER_API_KEY\n', descriptor, proxy));
  assert.throws(() => plan(original.replace('OPENROUTER_API_KEY', 'DIFFERENT_API_KEY'), descriptor, proxy));
});

test('Hermes removal refuses a changed override', () => {
  const { plan } = require('../../src/cloak-core/consumerOverride');
  const changed = plan(original, descriptor, proxy).replace(proxy, 'https://changed.example/v1');
  assert.throws(() => plan(changed, descriptor, proxy, true));
});

test('Hermes refuses a binding belonging to an unrecognized sibling', () => {
  const { plan } = require('../../src/cloak-core/consumerOverride');
  const text = 'providers:\n  openrouter:\n  "other":\n    key_env: OPENROUTER_API_KEY\n';
  assert.throws(() => plan(text, descriptor, proxy));
});

test('ZCode catalogue override preserves the provider and removes the inserted field', () => {
  const { plan } = require('../../src/cloak-core/consumerOverride');
  const descriptor = { kind: 'zcode', id: 'builtin:river' };
  const original = '{"provider":{"builtin:river":{"options":{"apiKey":"synthetic"}}}}';
  const changed = plan(original, descriptor, proxy);
  assert.equal(JSON.parse(changed).provider['builtin:river'].options.baseURL, proxy);
  assert.equal(plan(changed, descriptor, proxy, true), original);
  assert.throws(() => plan(changed, descriptor, proxy));
});

test('ZCode catalogue indexes template ids and builtin ids', () => {
  const { endpointsFromCatalogue, endpointForProvider } = require('../../src/cloak-core/builtinEndpoints');
  const catalogue = { config: { providerConfigRules: { templateRules: [
    { templateId: 'river', config: { api: { type: 'openai-chat-completions', baseUrl: 'https://example.org/v1' }, access: { type: 'api-key' } } },
  ], providerRules: [] } } };
  const index = endpointsFromCatalogue(catalogue);
  assert.equal(endpointForProvider(index, 'river'), 'https://example.org/v1');
  assert.equal(endpointForProvider(index, 'builtin:river'), 'https://example.org/v1');
});

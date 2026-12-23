'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { resolveProtocol, consumerProtocol, sameEndpoint } = require('../../src/cloak-core/endpointProtocol');

const gateway = 'https://gateway.example';
const base = gateway + '/v1';

test('sameEndpoint normalizes host case and default ports while preserving scheme, custom port and path', () => {
  assert.equal(sameEndpoint(base, 'https://GATEWAY.example:443/v1'), true);
  assert.equal(sameEndpoint(base, 'http://gateway.example/v1'), false);
  assert.equal(sameEndpoint(base, 'https://gateway.example:8443/v1'), false);
  assert.equal(sameEndpoint(base, 'https://gateway.example/team/v1'), false);
});

for (const [url, protocol, baseUrl = url] of [
  ['https://api.openai.com/v1', 'openai'],
  ['https://api.anthropic.com/v1', 'anthropic'],
  [gateway + '/anthropic/v1', 'anthropic'],
  [gateway + '/team/v1/messages', 'anthropic', gateway + '/team/v1'],
  [gateway + '/team/v1/chat/completions', 'openai', gateway + '/team/v1'],
  ['https://generativelanguage.googleapis.com/v1beta', 'gemini'],
  ['https://generativelanguage.googleapis.com/v1beta/openai', 'openai'],
  [gateway + '/team/v1beta/models/gemini-fixture:streamGenerateContent', 'gemini', gateway + '/team/v1beta'],
]) {
  test('endpoint protocol and exact base URL for ' + url, () => {
    const result = resolveProtocol({ url });
    assert.equal(result.protocol, protocol);
    assert.equal(result.baseUrl, baseUrl);
    assert.ok(!result.error);
  });
}

for (const [protocol, declared] of [
  ['anthropic', '@ai-sdk/anthropic'],
  ['openai', '@ai-sdk/openai-compatible'],
  ['gemini', '@ai-sdk/google'],
]) {
  test('generic endpoint takes the user selection or SDK declaration for ' + protocol, () => {
    for (const hints of [{ selected: protocol }, { declared }, { selected: protocol, declared }]) {
      const result = resolveProtocol({ url: base, ...hints });
      assert.equal(result.protocol, protocol);
      assert.equal(result.baseUrl, base);
      assert.ok(!result.error);
    }
  });
}

for (const [name, input, error] of [
  ['generic endpoint', { url: base }, 'protocol-required'],
  ['lookalike host', { url: 'https://api.openai.com.example/v1' }, 'protocol-required'],
  ['non-terminal action', { url: base + '/messages/archive' }, 'protocol-required'],
  ['selection conflicts with endpoint', { url: base + '/messages', selected: 'openai' }, 'protocol-conflict'],
  ['selection conflicts with SDK', { url: base, selected: 'anthropic', declared: '@ai-sdk/openai-compatible' }, 'protocol-conflict'],
  ['SDK conflicts with route', { url: base + '/chat/completions', declared: '@ai-sdk/anthropic' }, 'protocol-conflict'],
  ['unverified Google hostname', { url: 'https://other.googleapis.com/v1beta' }, 'protocol-required'],
  ['Google OpenAI endpoint conflicts with native selection', { url: 'https://generativelanguage.googleapis.com/v1beta/openai', selected: 'gemini' }, 'protocol-conflict'],
  ['unsupported selection', { url: base, selected: 'responses' }, 'unsupported-protocol'],
]) {
  test('endpoint resolution stops for ' + name, () => {
    const result = resolveProtocol(input);
    assert.equal(result.error, error);
    assert.equal(result.protocol, null);
  });
}
for (const route of ['/anthropic/v1/chat/completions', '/openai/v1/messages']) {
  test('action conflicts with normalized endpoint ' + route, () => {
    assert.equal(resolveProtocol({ url: gateway + route }).error, 'protocol-conflict');
  });
}

test('implicit selection cannot suppress a host and action conflict', () => {
  assert.equal(consumerProtocol({}, null, 'https://api.anthropic.com/v1/chat/completions').error, 'protocol-conflict');
});

test('configured SDK and catalogue must agree for a generic URL', () => {
  const providers = new Map([['vendor', { declared: '@ai-sdk/anthropic' }]]);
  const row = { providerId: 'vendor', catalogueSdk: '@ai-sdk/openai-compatible' };
  assert.equal(consumerProtocol({ providerLayout: { providers } }, row, base).error, 'protocol-conflict');
});

for (const [source, row, url, selected] of [
  ['explicit selection', {}, base, 'gemini'],
  ['endpoint detection', {}, 'https://generativelanguage.googleapis.com/v1beta'],
  ['SDK declaration', { catalogueSdk: '@ai-sdk/google' }, base],
]) {
  test('consumer rejects Gemini from ' + source, () => {
    assert.equal(consumerProtocol({}, row, url, selected).error, 'unsupported-protocol');
  });
}

test('unknown SDK is unsupported even with an explicit selection', () => {
  assert.equal(consumerProtocol({}, { catalogueSdk: '@example/unknown' }, base, 'openai').error, 'unsupported-protocol');
});

test('disabled provider is blocked even with a supported protocol', () => {
  const app = { providerLayout: { disabled: ['vendor'] } };
  assert.equal(consumerProtocol(app, { providerId: 'vendor' }, base, 'anthropic').error, 'provider-disabled');
});

test('the request protocol preserves a proven gateway authentication style and exact destination', () => {
  const { evaluateProxyRequest } = require('../../src/cloak-core/policy');
  const decision = evaluateProxyRequest({ provider: 'generic', protocol: 'openai',
    upstream: { baseUrl: 'https://gateway.example:8443/team/v1', authInjection: 'x-api-key' } },
  { method: 'POST', pathSuffix: '/team/v1/chat/completions' });
  assert.equal(decision.ok, true);
  assert.equal(decision.target.href, 'https://gateway.example:8443/team/v1/chat/completions');
  assert.equal(decision.authInjection, 'x-api-key');
});

'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const source = require('node:fs').readFileSync(require.resolve('../../src/composer/features/vault/credentials'), 'utf8');
test('health separates app evidence from the credential probe and ignores stale results', () => {
  const code = source.match(/  function connectionHealth\([\s\S]*?\n  }/);
  assert.ok(code);
  const health = new Function(code[0] + '\nreturn connectionHealth')();
  const key = { status: 'cloaked', bindingId: 'a', credentialId: 'one' };
  const probe = { verdict: 'working' };
  assert.match(health(key, true, probe, {}).join(' '), /Probe passed.*Awaiting/);
  assert.match(health(key, true, null, { a: 12000 }).join(' '), /Last successful/);
  assert.doesNotMatch(health({ ...key, disconnected: true }, true, probe, { a: 12000 }).join(' '), /Last successful/);
  assert.doesNotMatch(health(key, false, probe, { a: 12000 }).join(' '), /Last successful/);
});

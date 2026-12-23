'use strict';

// D8 stage 5 follow-up: a credential-ish field name must keep an
// unprefixed opaque key. The old name-attached probe used `name=value`, where the '='
// swallowed the whole token, so only vendor-prefixed values survived.
const test = require('node:test');
const assert = require('node:assert');
const { isKeyShaped } = require('../../src/cloak-core/keyShape');

// an opaque unprefixed key: >= 40 chars, mixed classes, no vendor prefix.
const OPAQUE = 's-51LroHKcndoxbv8mUMqffNOhbAvfSPb7zHnWWiZGtdNyOYuZl9PHDfFCsdjvCDN3FEM3I';

test('a credential-ish field name keeps an unprefixed opaque value', () => {
  for (const name of ['key', 'apiKey', 'SOME_API_KEY', 'access_token', 'credentialRef', 'password']) {
    assert.equal(isKeyShaped(OPAQUE, name), true, name);
  }
});

test('an id-named field still cuts the same opaque value', () => {
  for (const name of ['projectId', 'activeId', 'sessionId', 'sid']) {
    assert.equal(isKeyShaped(OPAQUE, name), false, name);
  }
});

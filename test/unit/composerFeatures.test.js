'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { handleComposerStatic } = require('../../src/service/composerStatic');

const root = path.resolve(__dirname, '../../src/composer');
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');

test('Composer loads feature scripts from the allowlist before starting', () => {
  const scripts = [...html.matchAll(/<script\s+src="([^"]+)"/g)].map(match => match[1]);
  const features = scripts.filter(route => /^\/(?:components|features|layout|state|api)\//.test(route));
  for (const route of [
    '/components/notifications.js',
    '/features/history/index.js',
    '/features/shield/index.js',
    '/features/diagnostics/index.js',
    '/features/settings/updates.js',
    '/features/discovery/index.js',
    '/features/discovery/scan.js',
    '/features/' + 'home/index.js',
    '/features/connections/index.js',
    '/features/connections/conveyor.js',
    '/features/connections/keySetup.js',
    '/features/discovery/switchboard.js',
    '/features/unassigned/index.js',
    '/features/vault/actions.js',
    '/features/vault/reveal.js',
    '/features/vault/summary.js',
    '/features/vault/credentials.js',
    '/features/vault/rows.js',
    '/features/vault/index.js',
    '/features/discovery/events.js',
    '/features/vault/editors.js',
    '/features/discovery/addApp.js',
    '/layout/navigation.js',
    '/api/client.js',
    '/features/settings/theme.js',
  ]) assert.ok(features.includes(route), route);
  assert.equal(new Set(features).size, features.length);
  for (const route of features) {
    assert.ok(scripts.indexOf(route) < scripts.indexOf('/composer.js'), route);
    const expected = fs.readFileSync(path.join(root, route.slice(1)));
    let status, headers, body;
    handleComposerStatic({ method: 'GET' }, {
      writeHead(code, values) { status = code; headers = values; },
      end(value) { body = value; },
    }, { pathname: route }, (_res, code) => { status = code; });
    assert.equal(status, 200, route);
    assert.match(headers['content-type'], /^text\/javascript/);
    assert.deepEqual(body, expected);
  }
});

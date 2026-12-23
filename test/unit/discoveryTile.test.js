const test = require('node:test');
const assert = require('node:assert/strict');
const source = require('node:fs').readFileSync(require.resolve('../../src/composer/features/vault/rows.js'), 'utf8');
const switchboard = require('node:fs').readFileSync(require.resolve('../../src/composer/features/discovery/switchboard.js'), 'utf8');
const fn = (name, text = source) => text.match(new RegExp('function ' + name + '\\([\\s\\S]*?\\n  }'))[0];
const badge = new Function('acFacts', 'isRealKey', fn('coverageFacts') + '\n' + fn('discoveryBadge', switchboard) + '\nreturn discoveryBadge')(app => app, () => true);

test('Discover Apps reports protection independently of setup readiness', () => {
  const label = (...statuses) => badge({ keys: statuses.map(status => ({ status })) });
  assert.equal(label('raw', 'raw copy'), '2 keys need protection');
  assert.equal(label('cloaked', 'raw'), '1 key needs protection');
  assert.equal(label('cloaked', 'cloaked'), 'All 2 keys protected');
  assert.doesNotMatch(label('cloaked', 'missing'), /All/);
  assert.equal(label(), 'No keys configured');
});

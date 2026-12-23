'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const source = require('node:fs').readFileSync(require.resolve('../../src/composer/features/vault/rows.js'), 'utf8');
function load(name) {
  const start = source.indexOf('  function ' + name + '(');
  assert.notEqual(start, -1);
  return new Function(source.slice(start, source.indexOf('\n  }',start)+4)+';return '+name)();
}
test('Requests separate shared keys and exclude probes, conflicts and unknown bindings', () => {
  const req = { bindingAppId:'a', bindingId:'one', outcome:'success' };
  const rows = [req, {...req,outcome:'fail'}, {...req,probe:true}, {...req,bindingId:null}, {...req,caller:{state:'verified',appId:'b'}}, {...req,bindingId:'two',bindingAppId:'b'}];
  const data = load('requestCounts')(rows.map(req => ({req,ts:new Date().toISOString()})));
  assert.equal(data.get('a').total,2);
  assert.equal(data.get('a').failed,1);
  assert.equal(data.get('a').today,2);
  assert.equal(data.get('b').total,1);
});
test('Discovery counts only confirmed exposed keys and separates disconnected keys', () => {
  const facts = load('coverageFacts')([{status:'raw'},{status:'cloaked'},{status:'cloaked', disconnected:true},{status:'unknown'}]);
  assert.deepEqual(facts,{protected:1,exposed:1,paused:1});
});

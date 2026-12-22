'use strict';

// The query scrub is the only request-side scrub wrapped in a catch: a throw there must
// refuse the request, never forward the raw query upstream. scrubText has no failure
// reachable over HTTP, so the throw is fault-injected here, before the service loads.
const scrubber = require('../../src/cloak-core/scrubber');
const realScrubText = scrubber.scrubText;
scrubber.scrubText = (text, opts) => {
  if (String(text).includes('scrub-tripwire')) throw new Error('scrub-tripwire');
  return realScrubText(text, opts);
};

const test = require('node:test');
const assert = require('node:assert');
const { startTestService, adminCreate, scopeFetch } = require('../helpers/servers');

const SECRET = 'sk-tripwire-query-0123456789abcdef';

test('query scrub failure: the request is refused, the raw query never reaches the upstream', async (t) => {
  const dials = [];
  const svc = await startTestService({
    upstreamDial: async (input) => { dials.push(input); throw new Error('must not dial'); },
    autoPlantDecoys: false,
  });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, SECRET, { provider: 'mock-provider' });

  const res = await scopeFetch(svc, 'page', 'POST', `/proxy/v1/chat/completions%3Fscrub-tripwire=1&api_key=${SECRET}`, {
    headers: { authorization: `Bearer ${cred.reference}`, 'content-type': 'application/json' },
    body: JSON.stringify({ messages: [] }),
  });

  assert.ok(!dials.some((d) => String(d.target && d.target.search).includes(SECRET)),
    'no unscrubbed query was dialled');
  assert.equal(dials.length, 0, 'a failed scrub dials nothing');
  assert.equal(res.status, 500, `a failed scrub refuses the request (got ${res.status})`);
  assert.equal((await res.json()).error, 'request_scrub_failed');
});

'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: llmPassDecodeFailed.test.js, llmPassDecodeOrder.test.js, llmQueryScrubPlus.test.js, llmUpstreamOverride.test.js

// ---- llmPassDecodeFailed.test.js ----
{
/** (R3-C approved): when a vendor response cannot be decoded (wrong codec
 *  order, or a promised layer missing) the request already dies safely on the decoder error
 *  path and nothing leaks. What was missing is visibility: the failure lived in a destroyed
 *  connection and nowhere else, so a vendor hitting this shape looks like random breakage.
 *  Fix under test: the exact wiring the handler uses logs one line before destroying. */

const test = require('node:test');
const assert = require('node:assert');
const { PassThrough } = require('node:stream');
const { attachResponseDecoders } = require('../../src/service/llmPass');

test('a decode failure logs llm-pass-decode-failed before destroying the response', () => {
  const logs = [];
  const logger = { event: (name, data) => logs.push({ name, data }) };
  let destroyed = false;
  const res = { destroy: () => { destroyed = true; } };
  const upstream = new PassThrough();
  upstream.headers = { 'content-encoding': 'gzip, br' };

  const decoders = attachResponseDecoders(upstream, res, logger, 'test-vendor');
  assert.equal(decoders.length, 2, 'both promised codecs are wired');

  decoders[1].emit('error', new Error('unexpected end of file'));
  assert.equal(destroyed, true, 'the response is still destroyed: the log adds no fail-open');
  assert.equal(logs.length, 1, 'exactly one line, not one per chunk or per decoder');
  assert.equal(logs[0].name, 'llm-pass-decode-failed');
  assert.equal(logs[0].data.upstream, 'test-vendor');
  assert.ok(String(logs[0].data.encoding).includes('br'), 'the encoding that failed is carried');
});

test('a clean decode logs nothing', () => {
  const logs = [];
  const logger = { event: (name, data) => logs.push({ name, data }) };
  const res = { destroy: () => {} };
  const upstream = new PassThrough();
  upstream.headers = { 'content-encoding': 'gzip' };
  const decoders = attachResponseDecoders(upstream, res, logger, 'test-vendor');
  assert.equal(decoders.length, 1);
  assert.equal(logs.length, 0, 'no line without a failure');
});
}

// ---- llmPassDecodeOrder.test.js ----
{
// WP8d (finding 10, F03-8): llmPass undoes response content-encoding decoders in HEADER order
// while proxyDial.js:21 undoes them REVERSED - the last codec applied is undone first, the
// HTTP-correct order. fixture: a canary body under content-encoding 'gzip, br' (gzip applied
// first, br last) piped through llmPass's decoder build in BOTH orders, wired exactly like
// the handler wires it (decoder error -> res.destroy, stream -> scrubber -> res).

const test = require('node:test');
const assert = require('node:assert');
const zlib = require('node:zlib');
const { PassThrough, Writable } = require('node:stream');
const { createProxyResponseScrubber } = require('../../src/cloak-core/scrubber');
const { responseDecoders } = require('../../src/service/llmPass');

const CANARY = 'CANARY-42-do-not-drop-me';

// gzip first, then br: exactly what the content-encoding list 'gzip, br' describes.
const BODY = zlib.brotliCompressSync(zlib.gzipSync(Buffer.from(CANARY, 'utf8')));

// the handler wiring (llmPass.js decoder loop + stream.pipe(scrubber).pipe(res)); settles on
// end or on the destroy path (res.destroy tears the writable down without a final).
function runPipeline(decoders, data) {
  return new Promise((resolve) => {
    const got = [];
    let destroyed = false;
    let ended = false;
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      resolve({ destroyed, bytes: Buffer.concat(got) });
    };
    const res = new Writable({
      write(chunk, enc, cb) { got.push(Buffer.from(chunk)); cb(); },
      final(cb) { ended = true; cb(); finish(); },
      destroy(err, cb) { destroyed = !ended; cb(err); },
    });
    res.on('close', finish);
    res.on('error', () => {});
    const upstream = new PassThrough();
    const scrubber = createProxyResponseScrubber(new Map());
    scrubber.on('error', () => res.destroy());
    upstream.on('error', () => res.destroy());
    let stream = upstream;
    for (const decoder of decoders) {
      decoder.on('error', () => res.destroy());
      stream = stream.pipe(decoder);
    }
    if (stream !== upstream) stream.on('error', () => res.destroy());
    stream.pipe(scrubber).pipe(res);
    upstream.end(data);
    setTimeout(finish, 5000).unref();
  });
}

test('llmPass decode order: the build undoes gzip, br reversed and the canary reaches the scrubber intact', async () => {
  const dec = responseDecoders('gzip, br');
  assert.ok(Array.isArray(dec) && dec.length === 2, 'both codecs decode (no unknown-encoding bail)');
  const out = await runPipeline(dec, BODY);
  assert.equal(out.destroyed, false, 'the correct order decodes cleanly, no res.destroy');
  assert.equal(out.bytes.toString('utf8'), CANARY, 'the canary arrives intact through the scrubber');
});

test('llmPass decode order: the header order is the wrong layer - it dies on the decoder error path and nothing leaks', async () => {
  const dec = responseDecoders('gzip, br');
  const out = await runPipeline([...dec].reverse(), BODY);
  assert.equal(out.destroyed, true, 'the wrong layer dies on the decoder error path (res.destroy)');
  assert.ok(!out.bytes.includes(CANARY), 'the canary never passes the scrubber in the wrong order');
});

test('llmPass decode order: a stream missing a promised layer dies on the decoder error path, never leaking past the scrubber', async () => {
  // the header promises two layers but the body carries only the inner one: the outer decode
  // sees the wrong bytes and errors.
  const dec = responseDecoders('gzip, br');
  const out = await runPipeline(dec, zlib.gzipSync(Buffer.from(CANARY, 'utf8')));
  assert.equal(out.destroyed, true, 'the invalid stream dies on the decoder error path (res.destroy)');
  assert.ok(!out.bytes.includes(CANARY), 'no canary bytes leak past the scrubber');
});
}

// ---- llmQueryScrubPlus.test.js ----
{
/** P2 (audit 2026-11-20): URLSearchParams decodes '+' as a SPACE, so a stored secret
 *  containing '+' never matched the decoded query value and the raw secret was forwarded.
 *  The decoded query form must match both the stored value and its '+'-decoded twin. */

const test = require('node:test');
const assert = require('node:assert');
const { scrubSearchWith } = require('../../src/service/llmPass');

const REF = `CLOAK_REF_TEST_${'0'.repeat(32)}`;
const STORED = new Map([['abc+def', REF]]);

test('query scrub: a stored secret containing + is matched and replaced (literal + in the URL)', () => {
  const r = scrubSearchWith('?key=abc+def', STORED);
  assert.equal(r.replaced, 1);
  assert.equal(r.search, `?key=${REF}`);
});

test('query scrub: the %2B-encoded form of the same secret is replaced too', () => {
  const r = scrubSearchWith('?key=abc%2Bdef', STORED);
  assert.equal(r.replaced, 1);
  assert.equal(r.search, `?key=${REF}`);
});

test('query scrub: functional params survive and non-stored values are untouched', () => {
  const r = scrubSearchWith('?alt=sse&key=unrelated&api-version=2024', STORED);
  assert.equal(r.replaced, 0);
  assert.equal(r.search, '?alt=sse&key=unrelated&api-version=2024');
});

test('query scrub: a CLOAK_REF param is dropped (unchanged contract)', () => {
  const r = scrubSearchWith(`?key=${REF}&alt=sse`, STORED);
  assert.equal(r.dropped, 1);
  assert.equal(r.replaced, 0);
  assert.equal(r.search, '?alt=sse');
});

test('query scrub: stored values without + keep matching exactly (no regression)', () => {
  const ref2 = `CLOAK_REF_TEST2_${'0'.repeat(32)}`;
  const stored = new Map([['plainvalue12345', ref2]]);
  const r = scrubSearchWith('?key=plainvalue12345', stored);
  assert.equal(r.replaced, 1);
  assert.equal(r.search, `?key=${ref2}`);
});
}

// ---- llmUpstreamOverride.test.js ----
{
/** P1 (audit 2026-11-20): the /llm lane forwards the CLI's REAL vendor auth header, so a
 *  CLOAK_UPSTREAM_*_URL env override is a credential-exfil primitive when applied verbatim.
 *  It must pass the same validation as the credential proxy's destinations: https + public
 *  domain, loopback only under CLOAK_ALLOW_LOCAL_UPSTREAMS. Invalid = ignored (default
 *  stays) + refusal reported. */

const test = require('node:test');
const assert = require('node:assert');
const { resolveUpstreams, LLM_UPSTREAMS } = require('../../src/service/llmPass');

/** Set env for one test body; every touched variable is restored afterwards (the operator's
 *  shell may carry real overrides — tests stay hermetic in both directions). */
async function withEnv(entries, fn) {
  const saved = entries.map(([name]) => [name, Object.prototype.hasOwnProperty.call(process.env, name), process.env[name]]);
  for (const [name, value] of entries) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  try {
    await fn();
  } finally {
    for (const [name, had, prev] of saved.reverse()) {
      if (had) process.env[name] = prev;
      else delete process.env[name];
    }
  }
}

test('llm upstream: loopback env override is refused without the escape', async () => {
  await withEnv([['CLOAK_ALLOW_LOCAL_UPSTREAMS', undefined], ['CLOAK_UPSTREAM_OPENAI_URL', 'http://127.0.0.1:9999']], async () => {
    const refusals = [];
    const r = resolveUpstreams(null, (name, why) => refusals.push([name, why]));
    assert.equal(r.openai, LLM_UPSTREAMS.openai, 'the invalid override is ignored — the default stays');
    assert.deepEqual(refusals, [['openai', 'loopback upstream requires CLOAK_ALLOW_LOCAL_UPSTREAMS=1']]);
  });
});

test('llm upstream: loopback env override passes under CLOAK_ALLOW_LOCAL_UPSTREAMS=1', async () => {
  await withEnv([['CLOAK_ALLOW_LOCAL_UPSTREAMS', '1'], ['CLOAK_UPSTREAM_OPENAI_URL', 'http://127.0.0.1:9999/']], async () => {
    assert.equal(resolveUpstreams().openai, 'http://127.0.0.1:9999');
  });
});

test('llm upstream: valid https public-domain env override passes', async () => {
  await withEnv([['CLOAK_UPSTREAM_OPENAI_URL', 'https://gateway.example.com']], async () => {
    assert.equal(resolveUpstreams().openai, 'https://gateway.example.com');
  });
});

test('llm upstream: hostile env override shapes are all refused', async () => {
  const hostile = [
    'ftp://gateway.example.com',
    'http://gateway.example.com',
    'https://192.0.2.9',
    'https://user:pass@gateway.example.com',
    'https://intranet',
    'https://box.local',
    'not a url',
  ];
  for (const u of hostile) {
    await withEnv([['CLOAK_UPSTREAM_OPENAI_URL', u]], async () => {
      const refusals = [];
      const r = resolveUpstreams(null, (name, why) => refusals.push(why));
      assert.equal(r.openai, LLM_UPSTREAMS.openai, `${u} must not be applied`);
      assert.equal(refusals.length, 1, `${u} must be reported`);
    });
  }
});

test('llm upstream: the explicit overrides object keeps the loopback allowance (tests/local vendors)', async () => {
  await withEnv([['CLOAK_UPSTREAM_OPENAI_URL', undefined], ['CLOAK_UPSTREAM_ANTHROPIC_URL', undefined]], async () => {
    assert.equal(resolveUpstreams({ openai: 'http://127.0.0.1:9999/' }).openai, 'http://127.0.0.1:9999');
    assert.equal(resolveUpstreams({ anthropic: 'http://localhost:1234' }).anthropic, 'http://localhost:1234');
  });
});

test('llm upstream: non-loopback overrides-object values are still validated', async () => {
  await withEnv([['CLOAK_UPSTREAM_OPENAI_URL', undefined]], async () => {
    const refusals = [];
    const r = resolveUpstreams({ openai: 'https://192.0.2.9' }, (name, why) => refusals.push(why));
    assert.equal(r.openai, LLM_UPSTREAMS.openai);
    assert.equal(refusals.length, 1);
  });
});
}

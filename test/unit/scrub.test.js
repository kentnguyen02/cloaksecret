'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: scrubber.test.js, redactorMaskShapes.test.js, sendGuard.test.js, warnStripReasons.test.js, revealKeyTagReMask.test.js, variants.test.js, stunCap.test.js

// ---- scrubber.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const { Readable } = require('node:stream');
const { scrubText, createProxyResponseScrubber } = require('../../src/cloak-core/scrubber');
const { Redactor } = require('../../src/cloak-core/redactor');
const { generateReference } = require('../../src/cloak-core/reference');
const S = require('../fixtures/secrets');

const storeOf = (pairs) => new Map(pairs);

test('scrubber: replaces every occurrence of a stored secret with its reference', () => {
  const ref = generateReference('openai');
  const r = scrubText(
    `intro ${S.SYNTH_OPENAI} middle ${S.SYNTH_OPENAI} end`,
    { stored: storeOf([[S.SYNTH_OPENAI, ref]]) },
  );
  assert.equal(r.replacements, 1);
  assert.ok(!r.text.includes(S.SYNTH_OPENAI));
  assert.equal(r.text.split(ref).length - 1, 2, 'both occurrences replaced');
});

test('scrubber: format-agnostic — works on openai/anthropic/google body shapes without parsing', () => {
  const ref = generateReference('openai');
  const bodies = [
    JSON.stringify({ model: 'gpt-x', messages: [{ role: 'user', content: `key=${S.SYNTH_OPENAI}` }] }),
    JSON.stringify({ model: 'claude-x', messages: [{ role: 'user', content: `key=${S.SYNTH_OPENAI}` }] }),
    JSON.stringify({ contents: [{ parts: [{ text: `key=${S.SYNTH_OPENAI}` }] }] }),
    `plain text body with ${S.SYNTH_OPENAI} inside`,
  ];
  for (const body of bodies) {
    const r = scrubText(body, { stored: storeOf([[S.SYNTH_OPENAI, ref]]) });
    assert.ok(!r.text.includes(S.SYNTH_OPENAI), `scrubbed: ${body.slice(0, 40)}`);
    assert.ok(r.text.includes(ref));
  }
});

test('scrubber: never rewrites references (idempotent)', () => {
  const ref = generateReference('openai');
  const once = scrubText(`k=${ref}`, { stored: storeOf([[S.SYNTH_OPENAI, ref]]) });
  const twice = scrubText(once.text, { stored: storeOf([[S.SYNTH_OPENAI, ref]]) });
  assert.equal(once.text, twice.text);
  assert.equal(twice.replacements, 0);
});

test('scrubber: autocloak=on stores and replaces new high-confidence secrets', () => {
  const stored = new Map();
  const r = scrubText(
    `use ${S.SYNTH_GITHUB} for ci`,
    { stored, autocloak: 'on', onNewSecret: (value, provider) => {
      assert.equal(provider, 'github');
      return generateReference('github');
    } },
  );
  assert.equal(r.newCloaked, 1);
  assert.ok(!r.text.includes(S.SYNTH_GITHUB));
  assert.ok(stored.has(S.SYNTH_GITHUB), 'new secret registered in the in-memory map');
});

test('scrubber: autocloak=strict blocks without forwarding', () => {
  const r = scrubText(`use ${S.SYNTH_GITHUB} for ci`, { stored: new Map(), autocloak: 'strict' });
  assert.equal(r.blocked, true);
  assert.equal(r.newCloaked, 0);
});

test('scrubber: low-confidence entropy findings are left and counted, not stored', () => {
  const stored = new Map();
  const r = scrubText(`random slug ${S.SYNTH_ENTROPY} here`, { stored, autocloak: 'on' });
  assert.equal(r.newCloaked, 0);
  assert.ok(r.leftDetected >= 1, 'low-confidence finding counted');
  assert.ok(r.text.includes(S.SYNTH_ENTROPY), 'left untouched');
  assert.equal(stored.size, 0);
});

test('scrubber: onNewSecret failure blocks the request instead of forwarding raw', () => {
  const r = scrubText(`use ${S.SYNTH_GITHUB}`, {
    stored: new Map(), autocloak: 'on',
    onNewSecret: () => { throw new Error('store down'); },
  });
  assert.equal(r.blocked, true);
  assert.equal(r.storeFailed, true);
  assert.ok(r.text.includes(S.SYNTH_GITHUB), 'value left unmodified because it was NOT forwarded');
});

test('scrubber: multiple distinct secrets handled in one body', () => {
  const stored = new Map();
  const r = scrubText(`${S.SYNTH_OPENAI} and ${S.SYNTH_GITHUB}`, {
    stored, autocloak: 'on', onNewSecret: (v) => generateReference('generic'),
  });
  assert.ok(!r.text.includes(S.SYNTH_OPENAI));
  assert.ok(!r.text.includes(S.SYNTH_GITHUB));
});

test('scrubber: longest-first replacement when one stored secret contains another', () => {
  const shortSecret = 'syntheticStoredValueSHORT';
  const longSecret = 'syntheticStoredValueSHORT-plus-a-longer-tail';
  const refShort = generateReference('openai');
  const refLong = generateReference('anthropic');
  const stored = new Map();
  stored.set(shortSecret, refShort); // inserted first - the unsorted iteration order
  stored.set(longSecret, refLong);
  const r = scrubText(`use ${longSecret} here`, { stored, autocloak: 'off' });
  assert.ok(r.text.includes(refLong), 'the longer secret is replaced by its own reference');
  assert.ok(!r.text.includes(longSecret), 'no part of the longer secret survives');
  assert.ok(!r.text.includes(refShort), 'the shorter secret must not corrupt the longer match');
});

test('proxy response scrubber replaces base64-encoded echoes, not just exact bytes', async () => {
  const secret = 'sk-response-variant-0123456789abcdef';
  const ref = generateReference('openai');
  const encoded = Buffer.from(secret).toString('base64');
  const scrubber = createProxyResponseScrubber(new Map([[secret, ref]]));
  const chunks = [];
  for await (const c of Readable.from([Buffer.from('echo:' + encoded + ':done')]).pipe(scrubber)) chunks.push(c);
  const out = Buffer.concat(chunks).toString();
  assert.ok(out.includes(ref), 'the encoded echo was replaced by the reference');
  assert.ok(!out.includes(encoded), 'the encoded key bytes do not survive');
});

test('redactor: a registered secret is replaced in a log line and unrelated text survives', () => {
  const redactor = new Redactor();
  redactor.register('sk-live-secret-0123456789', 'cred-12345678');
  const line = redactor.redactString('before sk-live-secret-0123456789 after');
  assert.ok(!line.includes('sk-live-secret-0123456789'), 'the secret never reaches the log line');
  assert.ok(line.includes('[REDACTED:credential:cred-123]'), 'the marker names the credential');
  assert.equal(line, 'before [REDACTED:credential:cred-123] after', 'surrounding text is untouched');
});

test('redactor: text with no registered secret is returned unchanged', () => {
  const redactor = new Redactor();
  redactor.register('sk-live-secret-0123456789', 'cred-12345678');
  assert.equal(redactor.redactString('model=gpt-x status=ok'), 'model=gpt-x status=ok');
});
}

// ---- redactorMaskShapes.test.js ----
{
/** F02-3 follow-up (audit 2026-11-28): the Shield's logger never holds secret VALUES, so it
 *  masks shapes. The first pass covered the anchors the detector knew; a real user's Stripe
 *  webhook secret (`whsec_`), PyPI token (`pypi-`), Slack token (`xoxb-`/`xoxp-`), AWS key,
 *  Stripe key, SendGrid key, HuggingFace token and Replicate token were only masked when the
 *  detector's own (length-exact) pattern happened to match — and `whsec_`, `pypi-` and `r8_`
 *  had no pattern at all, so they were printed in full. Every positive below is a shape the
 *  mask must catch; every negative is prose that merely starts with the same letters, which
 *  is what the length floor exists to protect. */

const test = require('node:test');
const assert = require('node:assert');
const { maskKeyShapes } = require('../../src/cloak-core/detector');
const { Redactor } = require('../../src/cloak-core/redactor');

const MASK = '[REDACTED:key-shape]';

const SHAPES = {
  'stripe webhook': 'whsec_' + 'A'.repeat(40),
  pypi: 'pypi-AgEIcHlwaS5vcmcCJDY5ZGIxN2Y0LTk3NGQtNDVhNi1hYmNkLTEyMzQ1Njc4OTBhYg',
  'slack bot': require('../fixtures/secrets').SYNTH_SLACK_BOT,
  'slack user': require('../fixtures/secrets').SYNTH_SLACK_USER,
  'aws AKIA': 'AKIAIOSFODNN7EXAMPLE',
  'aws ASIA': 'ASIA' + 'B'.repeat(16),
  'stripe live': require('../fixtures/secrets').SYNTH_STRIPE_LIVE,
  'stripe test': require('../fixtures/secrets').SYNTH_STRIPE_TEST,
  sendgrid: 'SG.abcdefghijklmnop.qrstuvwxyzABCDEFGHIJKLMNOPQRSTUV',
  huggingface: require('../fixtures/secrets').SYNTH_HUGGINGFACE,
  replicate: 'r8_abcdefghijklmnopqrstuvwxyzABCDEFGHIJ',
};

test('mask shapes: every vendor prefix a user actually carries is masked whole', () => {
  for (const [name, value] of Object.entries(SHAPES)) {
    assert.equal(maskKeyShapes(`token ${value} here`), `token ${MASK} here`, `${name} is masked`);
  }
});

test('mask shapes: prose that only starts with the letters is left alone', () => {
  // The floor and the anchor are the whole defence: a word, or a prefix with a short tail,
  // must survive verbatim or the log stops being readable.
  for (const text of ['whsec is a webhook secret', 'whsec_abc', 'pypi package index', 'pypi-tool',
    'r8 register', 'r8_short', 'the pypi-hosted build']) {
    assert.equal(maskKeyShapes(text), text, `"${text}" is prose, not a key`);
  }
});

test('mask shapes: the redactor (the Shield log path) masks the new shapes end to end', () => {
  const redactor = new Redactor();
  const line = redactor.redactString(`webhook ${SHAPES['stripe webhook']} pypi ${SHAPES.pypi} replicate ${SHAPES.replicate}`);
  for (const name of ['stripe webhook', 'pypi', 'replicate']) {
    assert.ok(!line.includes(SHAPES[name]), `${name} never survives redactString`);
  }
  assert.equal((line.match(/\[REDACTED:key-shape\]/g) || []).length, 3, 'each shape is masked exactly once');
});
}

// ---- sendGuard.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { evaluateOutgoing } = require('../../src/cloak-core/sendGuard');
const { generateReference } = require('../../src/cloak-core/reference');
const S = require('../fixtures/secrets');

const composerSrc = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
const pureStart = composerSrc.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
const pureEnd = composerSrc.indexOf('// ---- end pure-logic (unit-tested) ----');
assert.ok(pureStart !== -1 && pureEnd > pureStart, 'the pure-logic block exists in composer.js');
const { enterSubmitAction } = new Function(`${composerSrc.slice(pureStart, pureEnd)}\nreturn { enterSubmitAction };`)();

const stored = (value) => ({ id: 'cred_x', value, reference: generateReference('openai') });

test('send guard: blocks when a stored secret is still present (fail closed)', () => {
  const d = evaluateOutgoing({
    text: `configure with OPENAI_API_KEY=${S.SYNTH_OPENAI}`,
    storedSecrets: [stored(S.SYNTH_OPENAI)],
  });
  assert.equal(d.action, 'block');
  assert.equal(d.matchedStored, 1);
});

test('send guard: allows after cloaking (reference present, secret absent)', () => {
  const s = stored(S.SYNTH_OPENAI);
  const d = evaluateOutgoing({
    text: `configure with OPENAI_API_KEY=${s.reference}`,
    storedSecrets: [s],
  });
  assert.equal(d.action, 'allow');
  assert.equal(d.reason, 'clean');
});

test('send guard: confirms when an uncloaked likely secret remains', () => {
  const d = evaluateOutgoing({
    text: `use ${S.SYNTH_GITHUB} for deploy`,
    storedSecrets: [stored(S.SYNTH_OPENAI)],
  });
  assert.equal(d.action, 'confirm');
  assert.equal(d.detectedUncloaked, 1);
});

test('send guard: confirmed-unprotected send is allowed but labeled', () => {
  const d = evaluateOutgoing({
    text: `use ${S.SYNTH_GITHUB} for deploy`,
    storedSecrets: [],
    confirmedUnprotected: true,
  });
  assert.equal(d.action, 'allow');
  assert.equal(d.reason, 'confirmed_unprotected');
});

test('send guard: block takes precedence over confirm', () => {
  const d = evaluateOutgoing({
    text: `keys ${S.SYNTH_OPENAI} and ${S.SYNTH_GITHUB}`,
    storedSecrets: [stored(S.SYNTH_OPENAI)],
    confirmedUnprotected: true, // even with confirmation, a STORED secret blocks
  });
  assert.equal(d.action, 'block');
});

test('send guard: clean text is allowed', () => {
  const d = evaluateOutgoing({ text: 'please set up the integration', storedSecrets: [] });
  assert.equal(d.action, 'allow');
});

test('send guard: invalid input fails closed', () => {
  assert.equal(evaluateOutgoing({ text: null, storedSecrets: [] }).action, 'block');
  assert.equal(evaluateOutgoing({ text: undefined, storedSecrets: [] }).action, 'block');
});

test('send guard: blocks re-encoded copies of a stored secret (same class as the scrubber)', () => {
  const s = stored(S.SYNTH_OPENAI);
  const b64 = Buffer.from(S.SYNTH_OPENAI, 'utf8').toString('base64');
  const hex = Buffer.from(S.SYNTH_OPENAI, 'utf8').toString('hex');
  for (const encoded of [b64, hex]) {
    const d = evaluateOutgoing({ text: `token: ${encoded}`, storedSecrets: [s] });
    assert.equal(d.action, 'block', `encoded copy must block: ${encoded.slice(0, 12)}...`);
    assert.equal(d.reason, 'stored_secret_in_outgoing');
  }
});

test('composer: Enter resolves to a cloak-first action, never an unprotected send', () => {
  assert.equal(enterSubmitAction({ key: 'Enter' }), 'cloak-and-send');
  assert.equal(enterSubmitAction({ key: 'Enter', ctrlKey: true }), 'cloak-and-send');
  assert.equal(enterSubmitAction({ key: 'Enter', shiftKey: true }), 'none');
  assert.equal(enterSubmitAction({ key: 'Enter', isComposing: true }), 'none');
  assert.equal(enterSubmitAction({ key: 'a' }), 'none');
  assert.equal(enterSubmitAction(null), 'none');
  assert.notEqual(enterSubmitAction({ key: 'Enter' }), 'send-unprotected');
});

test('composer: no unprotected send route remains (Task card removed)', () => {
  assert.doesNotMatch(composerSrc, /doSend\(true\)/, 'no call site can send a raw secret');
  assert.doesNotMatch(composerSrc, /async function doSend/, 'the send pipeline is gone');
});
}

// ---- warnStripReasons.test.js ----
{
/** Audit fix F16: updateWarnStrip must show the skip reasons the run actually reported
 *  (it hardcoded a "no base url" sentence even when the reason was "not routable").
 *  warnStripText lives in composer.js's marked pure-logic block, loaded from the
 *  shipped file here. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const START = '// ---- pure-logic (unit-tested; keep DOM-free) ----';
const END = '// ---- end pure-logic (unit-tested) ----';

function loadComposerPure(names) {
  const src = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
  const start = src.indexOf(START);
  const end = src.indexOf(END);
  assert.ok(start !== -1 && end > start, 'the pure-logic block exists in composer.js');
  return new Function(`${src.slice(start, end)}\nreturn { ${names.join(', ')} };`)();
}

const { warnStripText } = loadComposerPure(['warnStripText']);

test('warn strip: names the actual reason instead of a fixed sentence', () => {
  const text = warnStripText({ skipped: 2, reasons: ['not routable'] });
  assert.ok(text.includes('not routable'), 'the reported reason is shown');
  assert.ok(!text.includes('their config has no base url, so cloak skipped them'), 'the old hardcoded claim is gone');
});

test('warn strip: the vendor-url advice rides only with the routable/URL reasons', () => {
  assert.ok(warnStripText({ reasons: ['not routable'] }).includes('add the vendor url'));
  assert.ok(warnStripText({ reasons: ['needs URL'] }).includes('add the vendor url'));
  assert.ok(!warnStripText({ reasons: ['vendor 500'] }).includes('add the vendor url'), 'an unrelated reason must not get URL advice');
  assert.ok(warnStripText({ reasons: ['vendor 500'] }).includes('vendor 500'));
});

test('warn strip: reasons are deduplicated and joined', () => {
  const text = warnStripText({ reasons: ['not routable', 'not routable', 'needs URL'] });
  assert.ok(text.includes('not routable, needs URL'), 'duplicates collapse into one list');
});

test('warn strip: a run without reasons falls back to the honest default', () => {
  assert.ok(warnStripText({ skipped: 1 }).includes('not routable'));
  assert.ok(warnStripText(undefined).includes('not routable'));
});
}

// ---- revealKeyTagReMask.test.js ----
{
/** Audit fix F4: the inline reveal re-masks from the element's real key tag. The tag
 *  computation lives in composer.js's marked pure-logic block and is loaded here from
 *  the shipped file, so the test fails if the block is moved, renamed or weakened. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const START = '// ---- pure-logic (unit-tested; keep DOM-free) ----';
const END = '// ---- end pure-logic (unit-tested) ----';

function loadComposerPure(names) {
  const src = fs.readFileSync(path.join(__dirname, '..', '..', 'src', 'composer', 'composer.js'), 'utf8');
  const start = src.indexOf(START);
  const end = src.indexOf(END);
  assert.ok(start !== -1 && end > start, 'the pure-logic block exists in composer.js');
  return new Function(`${src.slice(start, end)}\nreturn { ${names.join(', ')} };`)();
}

const { keyTagOf } = loadComposerPure(['keyTagOf']);

test('reveal re-mask: the tag strips the CLOAK_REF_ wrapper', () => {
  assert.equal(keyTagOf('CLOAK_REF_OPENAI_MAIN'), 'OPENAI_MAIN');
  assert.equal(keyTagOf('CREDLOOP-OPENAI_MAIN'), 'OPENAI_MAIN');
  assert.equal(keyTagOf('CLOAK_REF_A'), 'A');
});

test('reveal re-mask: a non-reference value passes through unchanged', () => {
  assert.equal(keyTagOf('sk-abc123'), 'sk-abc123');
  assert.equal(keyTagOf(''), '');
});

test('reveal re-mask: missing references mask to blank (the Vault slot stays empty)', () => {
  assert.equal(keyTagOf(null), '');
  assert.equal(keyTagOf(undefined), '');
});
}

// ---- variants.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const { secretVariants } = require('../../src/cloak-core/variants');
const { scrubText } = require('../../src/cloak-core/scrubber');
const S = require('../fixtures/secrets');

const KEY = S.SYNTH_OPENAI;
const hits = (variants, text) => variants.some(v => text.includes(v));

test('variants: finds the key at every base64 alignment, standard and url-safe', () => {
  const vs = secretVariants(KEY);
  for (const pre of ['', 'a', 'ab', 'abc', 'user:', 'Authorization: Basic x:']) {
    for (const post of ['', 'z', 'zz', '\n']) {
      const raw = Buffer.from(pre + KEY + post);
      assert.ok(hits(vs, `xx${raw.toString('base64')}yy`), `b64 miss pre=${JSON.stringify(pre)} post=${JSON.stringify(post)}`);
      assert.ok(hits(vs, `xx${raw.toString('base64url')}yy`), `b64url miss pre=${JSON.stringify(pre)} post=${JSON.stringify(post)}`);
    }
  }
});

test('variants: hex, percent-encoding and JSON escaping', () => {
  const key = 'abc/def+ghi=jkl"mno\\pqr stu';
  const vs = secretVariants(key);
  assert.ok(hits(vs, Buffer.from(key).toString('hex')), 'hex');
  assert.ok(hits(vs, Buffer.from(key).toString('hex').toUpperCase()), 'HEX');
  assert.ok(hits(vs, `?k=${encodeURIComponent(key)}`), 'percent');
  assert.ok(hits(vs, `?k=${encodeURIComponent(key).toLowerCase()}`), 'percent lower-case');
  assert.ok(hits(vs, JSON.stringify({ k: key })), 'json');
  assert.ok(hits(vs, JSON.stringify({ k: key }).replace(/\//g, '\\/')), 'json slash-escaped');
});

test('variants: HTTP Basic auth built from the key is covered', () => {
  const basic = Buffer.from(`user:${KEY}`).toString('base64');
  assert.ok(hits(secretVariants(KEY), `Authorization: Basic ${basic}`));
});

test('variants: never includes the plaintext, ignores short secrets, no false positives on prose', () => {
  assert.ok(!secretVariants(KEY).includes(KEY));
  assert.deepEqual(secretVariants('short'), []);
  assert.deepEqual(secretVariants(null), []);
  const prose = 'The quick brown fox jumps over the lazy dog. 1234567890 repeatedly, with commas, and Authorization headers.';
  assert.ok(!hits(secretVariants(KEY), prose));
});

test('scrubber: a stored key sent re-encoded is replaced by its reference', () => {
  const ref = 'CLOAK_REF_OPENAI_0123456789abcdef0123456789abcdef';
  const stored = new Map([[KEY, ref]]);
  const cases = {
    base64: `blob=${Buffer.from(KEY).toString('base64')}`,
    basic: `Authorization: Basic ${Buffer.from(`u:${KEY}`).toString('base64')}`,
    hex: `dump ${Buffer.from(KEY).toString('hex')}`,
    percent: `https://x.example/?k=${encodeURIComponent(KEY)}`,
  };
  for (const [name, text] of Object.entries(cases)) {
    const out = scrubText(text, { stored: new Map(stored), autocloak: 'off' });
    assert.ok(out.text.includes(ref), `${name}: reference missing`);
    assert.ok(!out.text.includes(Buffer.from(KEY).toString('base64')), `${name}: base64 survived`);
    assert.ok(!out.text.includes(Buffer.from(KEY).toString('hex')), `${name}: hex survived`);
    assert.equal(out.replacements > 0, true, name);
  }
});
}

// ---- stunCap.test.js ----
{
/**
 * Stun ladder caps (audit 2026-11-23).
 *
 * The ladder (5 s → 30 s → 5 min + image stun) exists to lock out MALWARE. A caller that
 * presented a real token is the owner's own browser or admin hand, and a browser cannot be
 * told apart from a script by the request it sends — so it pays the 5 s floor and nothing
 * more: no escalation, no image stun. A tokenless stranger keeps the full ladder.
 */

const test = require('node:test');
const assert = require('node:assert');
const { createIdentity } = require('../../src/service/identity');

function makeIdentity(t) {
  let clock = 1_000_000;
  const events = [];
  const id = createIdentity({
    mode: 'enforce',
    now: () => clock,
    onEvent: (e) => events.push(e),
    netstat: async () => '',
    readImage: async () => null,
    shieldPid: () => null,
  });
  return { id, events, advance: (ms) => { clock += ms; }, now: () => clock };
}

test('capped strike: a token-bearing caller never escalates past the floor', (t) => {
  const { id, events, now } = makeIdentity(t);
  const entry1 = id.strike(4242, 'C:\\browser.exe', 'reveal-probe', { maxStunMs: 5000 });
  const entry2 = id.strike(4242, 'C:\\browser.exe', 'reveal-probe', { maxStunMs: 5000 });
  const entry3 = id.strike(4242, 'C:\\browser.exe', 'reveal-probe', { maxStunMs: 5000 });
  for (const e of [entry1, entry2, entry3]) {
    assert.equal(e.until - now(), 5000, 'every strike is the 5 s floor, even the third');
  }
  assert.equal(entry3.count, 3, 'the strike is still counted (it is still a strike)');
  // No image stun: a five-minute image strike would follow the browser everywhere.
  assert.equal(id.isStunned(null, 'C:\\browser.exe').stunned, false);
  assert.ok(events.every((e) => e.capped === true), 'the event says it was capped');
});

test('uncapped strike keeps the full ladder and the image stun', (t) => {
  const { id, events, now } = makeIdentity(t);
  const e1 = id.strike(99, 'C:\\evil.exe', 'retired-route-probe');
  assert.equal(e1.until - now(), 5000);
  const e2 = id.strike(99, 'C:\\evil.exe', 'retired-route-probe');
  assert.equal(e2.until - now(), 30000);
  const e3 = id.strike(99, 'C:\\evil.exe', 'retired-route-probe');
  assert.equal(e3.until - now(), 300000);
  assert.equal(id.isStunned(null, 'C:\\evil.exe').stunned, true, 'third strike stuns the image');
  assert.ok(events.some((e) => e.capped === false));
});

test('an already capped pid still stops responding while stunned', (t) => {
  const { id, advance } = makeIdentity(t);
  id.strike(7, null, 'reveal-probe', { maxStunMs: 5000 });
  assert.equal(id.isStunned(7, null).stunned, true, 'stunned now');
  advance(5001);
  assert.equal(id.isStunned(7, null).stunned, false, 'and free again after five seconds');
});
}

// ---- streaming valve: a secret split across the 1 MB safety valve is still scrubbed ----
{
const test = require('node:test');
const assert = require('node:assert');
const { createProxyResponseScrubber } = require('../../src/cloak-core/scrubber');

function runScrubber(stored, chunks) {
  return new Promise((resolve, reject) => {
    const s = createProxyResponseScrubber(stored);
    const out = [];
    s.on('data', (c) => out.push(c));
    s.on('end', () => resolve(Buffer.concat(out)));
    s.on('error', reject);
    for (const c of chunks) s.write(c);
    s.end();
  });
}

test('scrubber valve: a secret split across the 1 MB boundary is still scrubbed', async () => {
  const secret = 'sk-test-' + 'A'.repeat(92); // 100 bytes
  const ref = 'CLOAK_REF_TEST_' + 'a'.repeat(32);
  const stored = new Map([[secret, ref]]);
  const prefix = secret.slice(0, 50);
  const MB = 1024 * 1024;
  const chunks = [
    Buffer.concat([Buffer.alloc(MB - prefix.length, 0x41), Buffer.from(prefix)]),
    Buffer.concat([Buffer.alloc(MB, 0x42), Buffer.from(prefix)]),
    Buffer.from(secret.slice(50)),
  ];
  const out = (await runScrubber(stored, chunks)).toString('utf8');
  assert.ok(!out.includes(secret), 'the split secret never reaches the output intact');
  assert.ok(out.includes(ref), 'the reference is emitted');
});
}

{
const test = require('node:test');
const assert = require('node:assert/strict');
const { scrubText, createProxyResponseScrubber } = require('../../src/cloak-core/scrubber');
const { evaluateOutgoing } = require('../../src/cloak-core/sendGuard');
const key = 'sk-proj-A9s4Bd2Lp7Xt3Nz5G1vCu6qR0f/+=';
const b64 = s => Buffer.from(s).toString('base64');
const stored = new Map([[key, 'REF']]);
const guard = text => evaluateOutgoing({ text, storedSecrets: [{ value: key }], confirmedUnprotected: true });
const clean = text => scrubText(text, { stored, autocloak: 'off', egress: true }).text;

for (const [name, value] of Object.entries({
  prefix: key.slice(0, 25), double: b64(b64(key)), percent: encodeURIComponent(b64(key)),
  reverse: b64(encodeURIComponent(key)), escaped: encodeURIComponent(encodeURIComponent(key)),
})) {
  test('egress stored ' + name, async () => {
    assert.equal(guard(value).action, 'block');
    const input = '好:' + value + '! ' + key + '!';
    const expected = '好:[REDACTED]! REF!';
    assert.equal(clean(input), expected);
    const stream = createProxyResponseScrubber(stored);
    for (const byte of Buffer.from(input)) stream.write(Buffer.from([byte]));
    stream.end();
    const chunks = [];
    for await (const chunk of stream) chunks.push(chunk);
    assert.equal(Buffer.concat(chunks).toString(), expected);
  });
}

test('egress preserves short, unrelated, sibling and clipboard values', () => {
  const text = key.slice(0, 12) + ' ordinary text';
  assert.equal(guard(text).action, 'allow');
  assert.equal(clean(text), text);
  assert.equal(scrubText(key.slice(0, 25), { stored, autocloak: 'off' }).text, key.slice(0, 25));
  const sibling = key.slice(0, 25) + 'otherKey99';
  assert.equal(scrubText(sibling, { stored: new Map([...stored, [sibling, 'OTHER']]), egress: true }).text, 'OTHER');
});
}

{
const test = require('node:test');
const assert = require('node:assert/strict');
const { scrubText, createProxyResponseScrubber } = require('../../src/cloak-core/scrubber');
const { storedPrefix, egressForms } = require('../../src/cloak-core/variants');

test('egress bounds and shared prefixes across chunks, with a partial match at EOF', async () => {
  const base = 'sk-proj-A9s4Bd2Lp7Xt3Nz5G1vCu6qR0f';
  const stored = new Map(Array.from({ length: 30 }, (_, i) => [base + i, 'R' + i]));
  const input = base.slice(0, 19) + ' ' + base + '12 ' + base.slice(0, 20);
  const expected = base.slice(0, 19) + ' R12 [REDACTED]';
  assert.equal(scrubText(input, { stored, autocloak: 'off', egress: true }).text, expected);
  const stream = createProxyResponseScrubber(stored);
  for (const byte of Buffer.from(input)) stream.write(Buffer.from([byte]));
  stream.end();
  const chunks = [];
  for await (const chunk of stream) chunks.push(chunk);
  assert.equal(Buffer.concat(chunks).toString(), expected);
  assert.equal(storedPrefix('sk-proj-' + 'a'.repeat(35)), '');
  assert.deepEqual(egressForms('a'.repeat(513)), []);
  stored.clear();
  assert.equal(scrubText(input, { stored, autocloak: 'off', egress: true }).text, input);
});

test('egress catches wrapped nested Base64 and long distinct tokens', () => {
  const b64 = text => Buffer.from(text).toString('base64');
  for (const n of [1, 20]) {
    const key = 'sk-proj-' + 'A9s4Bd2Lp7Xt3Nz5G1vCu6qR0f'.repeat(n);
    assert.equal(storedPrefix(key), key.slice(0, 20));
    for (const prefix of ['abc', 'a', 'ab']) {
      const input = b64(prefix + b64(key) + ':end');
      const result = scrubText(input, { stored: new Map([[key, 'ref']]), autocloak: 'off', egress: true });
      assert.ok(result.text.includes('[REDACTED]'));
    }
  }
});

test('response chunks never split a UTF-8 codepoint', async () => {
  const stream = createProxyResponseScrubber(new Map([['distinctive-key-fixture', 'ref']]));
  const parts = [];
  stream.on('data', bytes => parts.push(bytes.toString()));
  for (const byte of Buffer.from('aé中😀b')) stream.write(Buffer.from([byte]));
  stream.end();
  await require('node:events').once(stream, 'end');
  assert.equal(parts.join(''), 'aé中😀b');
});
}

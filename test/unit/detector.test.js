'use strict';
const TEST_SECRETS = require('../fixtures/secrets');

// one file per subject (fewer test files, same tests).
// merged, in order, from: classify.test.js, detector.test.js, detectorCorpus.test.js, detectorFuzz.test.js, detectorUrlQuery.test.js

// ---- classify.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const { classOf } = require('../../src/cloak-core/classify');
const { generateReference } = require('../../src/cloak-core/reference');

test('tier 1: Stripe publishable vs secret split (pk_ pub, sk_ svc)', () => {
  assert.equal(classOf('pk_live_51H8xYabcdefghijklmn').class, 'pub');
  assert.equal(classOf('pk_test_51H8xYabcdefghijklmn').class, 'pub');
  assert.equal(classOf('sk_live_51H8xYabcdefghijklmn').class, 'svc');
  assert.equal(classOf('sk_test_51H8xYabcdefghijklmn').class, 'svc');
});

test('tier 1: Supabase publishable vs secret split', () => {
  assert.equal(classOf('sb_publishable_abcdefghij12345').class, 'pub');
  assert.equal(classOf('sb_secret_abcdefghij1234567890').class, 'svc');
});

test('tier 1: GitHub / Slack / AWS / OpenAI / Anthropic shapes are svc or llm', () => {
  assert.equal(classOf('ghp_1234567890abcdefghij').class, 'svc');
  assert.equal(classOf('xoxb-1234567890-abcdef').class, 'svc');
  assert.equal(classOf('AKIAIOSFODNN7EXAMPLE').class, 'svc');
  assert.equal(classOf('sk-proj-abc123def456ghi789').class, 'llm');
  assert.equal(classOf(TEST_SECRETS.SYNTH_ANTHROPIC).class, 'llm');
});

test('tier 1.5: AIza keys - public-by-design ONLY in client context (uncertainty protects)', () => {
  const aiza = 'AIza' + 'aB3'.repeat(11) + 'xy'; // AIza + exactly 35 chars (real key shape)
  assert.equal(aiza.length, 39);
  // Without client context it could be a Gemini API key: protected, per the asymmetry rule.
  assert.equal(classOf(aiza).class, 'llm');
  // With client context (Firebase web app): public by design, honestly marked medium.
  const c = classOf(aiza, { name: 'NEXT_PUBLIC_FIREBASE_API_KEY' });
  assert.equal(c.class, 'pub');
  assert.equal(c.publicByDesign, true);
  assert.equal(c.confidence, 'medium');
});

test('tier 2: assignment-name context (public hint vs secret hint)', () => {
  assert.equal(classOf('plainvalue12345678', { name: 'NEXT_PUBLIC_API_URL' }).class, 'pub');
  // The asymmetry rule: a PUBLIC name does not save a secret-shaped value.
  const overridden = classOf('sk_live_51H8xYabcdefghijklmn', { name: 'NEXT_PUBLIC_STRIPE_KEY' });
  assert.notEqual(overridden.class, 'pub', 'secret-shaped value is protected even under a PUBLIC name');
  assert.equal(classOf('plainvalue12345678', { name: 'STRIPE_SECRET_KEY' }).class, 'svc');
});

test('tier 3: unknown 40+ char mixed token -> unknown (callers protect or ask)', () => {
  const c = classOf('Xk9f8e7d6c5b4a3210fedcba9876543210abcdef01ab');
  assert.equal(c.class, 'unknown');
  assert.equal(c.publicByDesign, false);
});

test('tier 3: vendor gateway prefixes from the P3 inventory -> svc (protect on sight)', () => {
  // P3 app inventory (2026-11-06) proved these prefixes are real AI-vendor credentials
  // in the wild (River AI, Meshy, Larprouter, ExperientialLabs, FreeModelIn, LLMSRelay).
  // Known credential shape is not uncertain: vaulted on sight.
  for (const v of ['rv_9f8e7d6c5b4a3210fedcba9876543210abcdef01ab',
    TEST_SECRETS.SYNTH_GENERIC_MSY, TEST_SECRETS.SYNTH_GENERIC_LRSK,
    'xpl_9f8e7d6c5b4a3210fedcba9876543210', 'fm_9f8e7d6c5b4a3210fedcba9876543210',
    TEST_SECRETS.SYNTH_GENERIC_CLAUDE]) {
    assert.equal(classOf(v).class, 'svc', v.slice(0, 6));
  }
});

test('Cloak references are their own class with routing guidance', () => {
  const ref = generateReference('openai');
  const c = classOf(ref);
  assert.equal(c.class, 'ref');
  assert.ok(c.note.includes('proxy'));
});

test('placeholders and empty strings classify without throwing', () => {
  assert.equal(classOf(''), null);
  assert.equal(classOf(null), null);
  const c = classOf('<your-key-here>');
  assert.ok(c && c.class);
});
}

// ---- detector.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const { detectSecrets } = require('../../src/cloak-core/detector');
const { generateReference, isReference } = require('../../src/cloak-core/reference');
const S = require('../fixtures/secrets');

const values = (text) => detectSecrets(text).map(f => f.value);

test('detector: known provider key formats', () => {
  assert.ok(values(`key: ${S.SYNTH_OPENAI}`).includes(S.SYNTH_OPENAI), 'openai sk-proj');
  assert.ok(values(`use ${S.SYNTH_ANTHROPIC} please`).includes(S.SYNTH_ANTHROPIC), 'anthropic');
  assert.ok(values(`token ${S.SYNTH_GITHUB}`).includes(S.SYNTH_GITHUB), 'github');
  assert.ok(values(`KEY=${S.SYNTH_STRIPE}`).includes(S.SYNTH_STRIPE), 'stripe test key');
  assert.ok(values(`aws ${S.SYNTH_AWS}`).includes(S.SYNTH_AWS), 'aws access key');
});

test('detector: assignment contexts (.env style, JSON, yaml)', () => {
  assert.ok(values('OPENAI_API_KEY=abc123XYZdefGHIjkl456').includes('abc123XYZdefGHIjkl456'), '.env style');
  assert.ok(values('{ "api_key": "Zx9Wv8Ut7Sr6Qp5On4Ml3Kj2" }').includes('Zx9Wv8Ut7Sr6Qp5On4Ml3Kj2'), 'json style');
  assert.ok(values('client_secret: Yb2Xc4Ve6Ni8Mo0Pq2Rs4Tu6Vw8Xy0Z').includes('Yb2Xc4Ve6Ni8Mo0Pq2Rs4Tu6Vw8Xy0Z'), 'yaml style');
});

test('detector H1: a finding span covers exactly the value — quoted or not', () => {
  // The span is what every rewrite uses (cloak scan --fix, the Shield's applySwaps, the
  // composer's highlight). Before 2026-11-12 a QUOTED value was off by one: the span started
  // on the second character and swallowed the closing quote, so a rewrite replaced the wrong
  // text. The span must be the value, in every quoting shape.
  const KEY = 'abc123XYZ0123456789';
  const cases = {
    bare: `OPENAI_API_KEY=${KEY}`,
    'double quoted': `OPENAI_API_KEY="${KEY}"`,
    'single quoted': `OPENAI_API_KEY='${KEY}'`,
    'json quoted': `{ "api_key": "${KEY}" }`,
    'spaced quoted': `API_KEY = "${KEY}"  `,
    'bearer bare': `Authorization: Bearer ${KEY}`,
    'bearer quoted': `API_KEY="Bearer ${KEY}"`,
  };
  for (const [label, text] of Object.entries(cases)) {
    const found = detectSecrets(text).find((f) => f.value === KEY);
    assert.ok(found, `${label}: the value is detected`);
    assert.equal(text.slice(found.start, found.end), KEY,
      `${label}: the span covers exactly the value (got ${JSON.stringify(text.slice(found.start, found.end))})`);
    assert.equal(found.start, text.indexOf(KEY), `${label}: the span starts at the value`);
    assert.equal(found.end, text.indexOf(KEY) + KEY.length, `${label}: the span ends after the value`);
  }
});

test('detector: Authorization Bearer headers', () => {
  assert.ok(values(`Authorization: Bearer ${S.SYNTH_BEARER}`).includes(S.SYNTH_BEARER));
  assert.ok(values(`"authorization": "Bearer ${S.SYNTH_BEARER}"`).includes(S.SYNTH_BEARER));
});

test('detector: JWT tokens', () => {
  assert.ok(values(`Bearer ${S.SYNTH_JWT}`).includes(S.SYNTH_JWT));
});

test('detector: high-entropy standalone token', () => {
  const text = `the artifact id is ${S.SYNTH_ENTROPY} per docs`;
  assert.ok(values(text).includes(S.SYNTH_ENTROPY), 'entropy heuristic fires on mixed-case token');
});

test('detector: schemeless URLs and emails are addresses, not keys (owner hit 2026-11-15)', () => {
  // A schemeless link is ONE token in the entropy scan (the token class admits . / : @),
  // and a 40+ char one used to trip the >=40 unknown-secret rule at HIGH confidence: the
  // owner's copied X link was vaulted as a "generic key" and the clipboard swapped to a
  // reference. The guard keys on HOST shapes (domain.tld/path, host:port/path, name@host)
  // — shapes an opaque key never has.
  assert.deepEqual(values('x.com/wanerfu/status/2121453825727070384'), [], 'bare x.com link');
  assert.deepEqual(values('x.com/i/broadcasters/2121453825727070384/monetization'), [], 'bare x.com link, longer');
  assert.deepEqual(values('localhost:8787/api/v1/users/2121453825727070384'), [], 'host:port path');
  assert.deepEqual(values('alice.morgan+list2024@longcompanyname.example'), [], 'email address');
  assert.deepEqual(values('//x.com/wanerfu/status/2121453825727070384'), [], 'protocol-relative link');
  // ...and the guards must not eat real secrets:
  assert.ok(values('x.com/auth?token=abcdefghij1234567890ABCDEFGH').includes('abcdefghij1234567890ABCDEFGH'),
    'a key in a URL query is still caught (assignment scan)');
  assert.ok(values('AbcdefGHIjklMNOpqrSTUvwxYZ0123456789abcd').includes('AbcdefGHIjklMNOpqrSTUvwxYZ0123456789abcd'),
    'a 40-char opaque token still matches at high confidence');
});

test('detector A: filesystem paths are locations, not keys (owner hit 2026-11-18)', () => {
  // VS Code "Copy absolute path" produces FORWARD slashes, so the whole path is ONE token
  // in the entropy scan (the class admits / and .), and the host-shape guard above misses
  // it because a local path's extension sits at the END, never followed by "/". The owner's
  // copied C:/Users/.../run-1/REPORT.md was vaulted as a "generic key" and swapped to
  // CLOAK_REF_GENERIC_…. The guards key on path shapes: a drive letter, a UNC head, or a
  // separator + dotted-extension tail — shapes an opaque key never has.
  assert.deepEqual(values('C:/Users/Demo/security-audit-skill/cloak-api/run-1/REPORT.md'), [], 'VS Code "Copy absolute path" (forward slashes)');
  assert.deepEqual(values('C:/Users/Demo/projects/my-app/run-1/artifacts'), [], 'drive-letter path, no extension');
  assert.deepEqual(values('/var/log/deploy/run-1/build-output-2024.log'), [], 'POSIX path with extension');
  assert.deepEqual(values('\\\\fileserver.corp\\share\\run-1\\REPORT.md'), [], 'UNC path');
  assert.deepEqual(values('C:\\Users\\Demo\\proj\\run-1\\REPORT.md'), [], 'backslash path (splits into short tokens anyway)');
  // ...and the guards must not eat real secrets:
  assert.ok(values('AbcdefGHIjklMNOpqrSTUvwxYZ0123456789abcd').includes('AbcdefGHIjklMNOpqrSTUvwxYZ0123456789abcd'),
    'a 40-char opaque token still matches');
  assert.ok(values(`report at C:/docs/notes.txt then ${S.SYNTH_ENTROPY}`).includes(S.SYNTH_ENTROPY),
    'a key NEXT TO a path is still caught (the path is skipped, the key is its own token)');
});

test('detector A2: repo-relative paths with line citations are locations, not keys (owner hit 2026-12-09)', () => {
  // The owner copied an agent message citing test/integration/proxy-core.test.js:330-352 and
  // the Shield vaulted the path as a "generic key" and swapped it to CLOAK_REF_GENERIC_....
  // The 2026-11-18 path ruling (A) ends its guard at a dotted-extension TAIL, so a citation
  // suffix (":330-352") after the extension defeats it: the token ends in digits, not ".ext".
  // A repo path carrying separators and a dotted extension anywhere in the token is a
  // location; a line-number tail changes nothing. An opaque key never has a /segment.ext run.
  assert.deepEqual(values('pinned by test/integration/proxy-core.test.js:330-352'), [], 'repo path with :line-line citation');
  assert.deepEqual(values('see src/composer/composer.js:4934-4949 for the fold'), [], 'src/ path with :line-line citation');
  assert.deepEqual(values('the test at test/unit/detector.test.js:167'), [], 'repo path with a single :line');
  assert.deepEqual(values('server.js:4396-4407, pinned by test/integration/proxy-core.test.js:330-352'), [], 'two citations on one line');
  // ...and the guards must not eat real secrets:
  assert.ok(values(`see docs/x.md then ${S.SYNTH_ENTROPY}`).includes(S.SYNTH_ENTROPY),
    'a key NEXT TO a cited path is still caught');
  assert.ok(values('AbcdefGHIjklMNOpqrSTUvwxYZ0123456789abcd').includes('AbcdefGHIjklMNOpqrSTUvwxYZ0123456789abcd'),
    'a 40-char opaque token still matches');
});

test('detector T1: provable public material never cloaks (owner plan 2026-11-15)', () => {
  // Public BY CONSTRUCTION — a misfire here damages the service: an SSH pubkey swapped
  // into authorized_keys/deploy keys, a certificate pasted into a config, a resource
  // path into terraform. The guards key on wire-format magic, PEM label words,
  // resource-ID prefixes and publishable-by-design prefixes — shapes an opaque secret
  // never has.
  assert.deepEqual(values('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJlxJ9Xr8Yp2Qv7hK4mTs0WnBz6Ld3Fg5Rc8Ue2Vt9Xq0 owner@machine'), [], 'SSH ed25519 public key');
  assert.deepEqual(values('ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDZx9Wr8Yp2Qv7hK4mTs0WnBz6Ld3Fg5Rc8Ue2Vt9Xq0Jl user@host'), [], 'SSH rsa public key');
  assert.deepEqual(values('-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7TxJ8Kp2Qv7hK4mTs0WnBz6Ld3Fg5Rc8Ue2Vt9Xq0\nJlxJ9Wr8Yp2Qv7hK4mTs0WnBz6Ld3Fg5Rc8Ue2Vt9Xq0Jl\nQwIDAQAB\n-----END PUBLIC KEY-----'), [], 'PEM PUBLIC KEY block (multi-line body)');
  assert.deepEqual(values('-----BEGIN CERTIFICATE-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA7TxJ8Kp2Qv7hK4mTs0WnBz6Ld3Fg5Rc8Ue2Vt9Xq0\nJlxJ9Wr8Yp2Qv7hK4mTs0WnBz6Ld3Fg5Rc8Ue2Vt9Xq0Jl\n-----END CERTIFICATE-----'), [], 'PEM CERTIFICATE block');
  assert.deepEqual(values('arn:aws:iam::2121453825727070384:role/CloakAdminRole'), [], 'AWS ARN');
  assert.deepEqual(values('projects/my-project-123/topics/my-topic-456'), [], 'GCP resource path');
  assert.deepEqual(values('image@sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'), [], 'docker content digest');
  assert.deepEqual(values(`sb_publishable_${'Zq8Lm2Xv9Rt4Wk7Bn3Hp6Jd5Fs1Gc0Zq'.slice(0, 32)}`), [], 'Supabase publishable (public by design)');
  assert.deepEqual(values(`pk_live_${'Zq8Lm2Xv9Rt4Wk7Bn3Hp6Jd5Fs1Gc0Zq'.repeat(2)}`), [], 'Stripe publishable (public by design)');
  // ...and the guards must not eat the private twins:
  assert.ok(values('-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\nMzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu\n-----END PRIVATE KEY-----').length > 0, 'PEM PRIVATE KEY still fires');
  assert.ok(values('sb_secret_abcdefghij1234567890').includes('sb_secret_abcdefghij1234567890'), 'sb_secret_ still fires');
  assert.ok(values(`sk-ant-api03-${'Zq8Lm2Xv9Rt4Wk7Bn3Hp6Jd5Fs1Gc0Zq'.repeat(2)}`).length > 0, 'prefixed secret keys still fire');
});

test('detector: multiple secrets in one message, multiline', () => {
  const text = [
    'Set up these integrations:',
    `OPENAI_API_KEY=${S.SYNTH_OPENAI}`,
    `GITHUB_TOKEN=${S.SYNTH_GITHUB}`,
    'Then run the app.',
  ].join('\n');
  const found = values(text);
  assert.ok(found.includes(S.SYNTH_OPENAI));
  assert.ok(found.includes(S.SYNTH_GITHUB));
  assert.equal(found.length, 2, `expected exactly the two secrets, got: ${JSON.stringify(found)}`);
});

test('detector: false-positive suppression (placeholders, ids, hashes, refs)', () => {
  for (const text of S.PLACEHOLDER_TEXTS) {
    assert.equal(detectSecrets(text).length, 0, `should not flag: ${text}`);
  }
  assert.equal(detectSecrets('nothing sensitive here at all').length, 0);
  const ref = generateReference('openai');
  assert.equal(detectSecrets(`OPENAI_API_KEY=${ref}`).length, 0, 'cloaked references are never re-flagged');
  const glued = 'wCLOAK_REF_aB3dE7gJkM2pQ5tVxZ9cF4hL8nR1sW6y';
  assert.ok(detectSecrets(glued).length > 0, 'a secret merely CONTAINING CLOAK_REF_ is still a secret');
  assert.equal(detectSecrets('').length, 0);
});

test('detector: documented false positive class (high-entropy random slug)', () => {
  // Known FP class: random opaque slugs that are not credentials.
  const fp = 'vN7qX2mZ9kR4tW6yB1cJ3hG5fD0sA8pL';
  assert.ok(detectSecrets(`artifact slug: ${fp}`).length >= 1, 'entropy FP documented (conservative recall over precision)');
});

test('detector: documented false negative class (short low-entropy secret)', () => {
  assert.equal(detectSecrets('PASSWORD=hunter2').length, 0, 'short weak passwords below thresholds are a documented FN');
});

test('detector: overlapping matches keep the longest/high-confidence finding', () => {
  const text = `token: ${S.SYNTH_OPENAI}`;
  const findings = detectSecrets(text);
  const openai = findings.filter(f => f.value === S.SYNTH_OPENAI);
  assert.equal(openai.length, 1);
  // The sk-proj pattern should win over any sub-token entropy match.
  assert.equal(findings.filter(f => f.provider === 'openai').length, 1);
});

test('detector: findings carry offsets and kinds', () => {
  const text = `OPENAI_API_KEY=${S.SYNTH_OPENAI}`;
  const [f] = detectSecrets(text);
  assert.equal(f.start, text.indexOf(S.SYNTH_OPENAI));
  assert.equal(f.end, f.start + S.SYNTH_OPENAI.length);
  assert.equal(f.provider, 'openai');
  assert.equal(f.kind, 'api-key');
});

test('detector: isReference exclusion holds for freshly generated refs', () => {
  for (let i = 0; i < 20; i++) {
    assert.equal(detectSecrets(generateReference('generic')).length, 0);
  }
});
}

// ---- detectorCorpus.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const { detectSecrets } = require('../../src/cloak-core/detector');
const { scrubText } = require('../../src/cloak-core/scrubber');
const { positives, negatives } = require('../corpus/corpus');

const actionable = (text) => detectSecrets(text).filter(f => f.confidence === 'high' || f.confidence === 'medium');

// Floors, not targets: any miss or false positive in this corpus is a regression the Clipboard
// Shield would feel on every copy. Raise the corpus as the detector improves; never lower these.
const MIN_RECALL = 1.0;
const MIN_PRECISION = 1.0;

test('corpus: every positive is found whole, with the right provider', () => {
  const misses = [];
  for (const p of positives) {
    const found = actionable(p.text);
    const hit = found.find(f => f.value === p.value);
    if (!hit) misses.push(`${p.id}: not found as one span (found: ${found.map(f => `${f.provider}:${f.value.length}`).join(',') || 'none'})`);
    else if (p.provider !== 'generic' && hit.provider !== p.provider) misses.push(`${p.id}: provider ${hit.provider} != ${p.provider}`);
  }
  const recall = (positives.length - misses.length) / positives.length;
  assert.ok(recall >= MIN_RECALL, `recall ${recall.toFixed(3)} < ${MIN_RECALL}\n${misses.join('\n')}`);
});

test('corpus: no negative produces a high/medium finding', () => {
  const falsePositives = [];
  for (const n of negatives) {
    const found = actionable(n.text);
    if (found.length > 0) falsePositives.push(`${n.id}: ${found.map(f => `${f.kind}/${f.provider}`).join(',')}`);
  }
  const precision = (negatives.length - falsePositives.length) / negatives.length;
  assert.ok(precision >= MIN_PRECISION, `precision ${precision.toFixed(3)} < ${MIN_PRECISION}\n${falsePositives.join('\n')}`);
});

test('corpus: single-line positives survive CRLF and trailing noise', () => {
  for (const p of positives.filter(x => !x.value.includes('\n'))) {
    for (const wrap of [(t) => `\r\nbefore\r\n${t}\r\nafter`, (t) => `${t}\n${t}\n`]) {
      const found = actionable(wrap(p.text)).some(f => f.value === p.value);
      assert.ok(found, `${p.id} lost when wrapped`);
    }
  }
});

test('corpus: structured secrets are replaced whole, leaving no key material behind', () => {
  for (const id of ['pem-pkcs8', 'pem-rsa', 'pem-openssh', 'gcp-sa-json']) {
    const p = positives.find(x => x.id === id);
    const out = scrubText(p.text, { stored: new Map(), autocloak: 'on', onNewSecret: () => `CLOAK_REF_X_${'0'.repeat(32)}` });
    assert.ok(!out.text.includes('MIIEvQIBADANBg'), `${id}: key body survived scrubbing`);
    assert.ok(!out.text.includes('PRIVATE KEY'), `${id}: PEM markers survived`);
  }
});
}

// ---- detectorFuzz.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const { detectSecrets } = require('../../src/cloak-core/detector');

// The Shield scans every clipboard copy, so the detector must be linear-ish on hostile input.
// Budget is generous for slow CI; the quadratic behaviour this guards against took 5-13 s at 100 KB.
const SIZE = 200000;
const BUDGET_MS = 5000;

const HOSTILE = {
  'one repeated char': 'a'.repeat(SIZE),
  'dotted name run': 'a.b-c_'.repeat(SIZE / 6),
  'open quote then run': '"' + 'a'.repeat(SIZE),
  'many quotes': '"'.repeat(SIZE),
  'jwt prefix repeated': 'eyJ-'.repeat(SIZE / 4),
  'jwt header then long run': 'eyJ' + 'A'.repeat(SIZE) + '.',
  'assignment repeated': 'KEY='.repeat(SIZE / 4),
  'name-colon repeated': 'token:'.repeat(SIZE / 6),
  'quote-equals repeated': '="'.repeat(SIZE / 2),
  'telegram-like repeated': '1234567890:AA'.repeat(SIZE / 13),
  'near-miss openai': 'sk-aaaaaaaaaaaaaaaaaaa!'.repeat(SIZE / 24),
  'pem begin without end': '-----BEGIN PRIVATE KEY-----' + 'A'.repeat(SIZE),
  'pem begin repeated': '-----BEGIN PRIVATE KEY-----\n'.repeat(SIZE / 28),
  'conn scheme repeated': 'postgres://u:p'.repeat(SIZE / 14),
  'conn scheme no at': 'postgres://user:' + 'p'.repeat(SIZE),
  'gcp brace without end': '{"type": "service_account", "private_key": ' + 'x'.repeat(SIZE),
  'gcp braces repeated': '{"type":"service_account","private_key":"x"'.repeat(SIZE / 44),
  'bearer repeated': 'Authorization: Bearer '.repeat(SIZE / 22),
  'newlines': '\n'.repeat(SIZE),
  'whitespace then equals': ' '.repeat(SIZE) + '=',
  'tabs and colons': ':\t'.repeat(SIZE / 2),
};

for (const [name, input] of Object.entries(HOSTILE)) {
  test(`fuzz: ${name} (${input.length} chars) finishes within budget`, () => {
    const t = process.hrtime.bigint();
    detectSecrets(input);
    const ms = Number(process.hrtime.bigint() - t) / 1e6;
    assert.ok(ms < BUDGET_MS, `took ${ms.toFixed(0)} ms, budget ${BUDGET_MS} ms`);
  });
}

test('fuzz: randomized inputs from the detector alphabet stay within budget and never throw', () => {
  const alphabet = ['sk-', 'eyJ', '.', '=', ':', '"', "'", ' ', '\n', 'KEY', 'token', 'Bearer ', 'AIza', '-----BEGIN PRIVATE KEY-----',
    'postgres://', '@', 'a', 'Z', '9', '_', '-', '{', '}', '"type":"service_account"', '"private_key":'];
  let seed = 123456789;
  const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 2 ** 32; };
  for (let i = 0; i < 40; i++) {
    let s = '';
    while (s.length < 50000) s += alphabet[Math.floor(rnd() * alphabet.length)].repeat(1 + Math.floor(rnd() * 20));
    const t = process.hrtime.bigint();
    assert.doesNotThrow(() => detectSecrets(s));
    const ms = Number(process.hrtime.bigint() - t) / 1e6;
    assert.ok(ms < BUDGET_MS, `random case ${i} took ${ms.toFixed(0)} ms`);
  }
});
}

// ---- detectorUrlQuery.test.js ----
{
/** P1 (audit 2026-11-20): credentials riding a scheme URL's QUERY (?key= / ?api_key= /
 *  ?token=SECRET) were never detected — the first ASSIGNMENT_RE match consumed the whole
 *  URL as the value of "scheme:" and the global scan resumed past it. The URL-query rescan
 *  must find them, and plain URLs must stay clean. */

const test = require('node:test');
const assert = require('node:assert');
const { detectSecrets } = require('../../src/cloak-core/detector');

const SECRET = 'SuperSecretValue99';

test('url query: ?key=, ?api_key= and ?token= are all detected as one exact span', () => {
  for (const param of ['key', 'api_key', 'token']) {
    const text = `https://api.example.com/v1/models?${param}=${SECRET}`;
    const found = detectSecrets(text).filter(f => f.confidence === 'high');
    assert.equal(found.length, 1, `${param}: exactly one high finding (got ${JSON.stringify(found)})`);
    assert.equal(found[0].value, SECRET, `${param}: the whole credential is the value`);
    assert.equal(text.slice(found[0].start, found[0].end), SECRET, `${param}: span aligns with the text`);
  }
});

test('url query: a credential in a later &-joined param is detected too', () => {
  const text = `https://api.example.com/v1/models?alt=sse&token=${SECRET}&x=1`;
  const found = detectSecrets(text).find(f => f.value === SECRET);
  assert.ok(found, 'the second query param is found');
  assert.equal(text.slice(found.start, found.end), SECRET);
});

test('url query: non-credential query params produce no finding', () => {
  assert.deepEqual(detectSecrets('See https://docs.example.com/guide/getting-started?ref=nav#install for details'), []);
  assert.deepEqual(detectSecrets('https://api.example.com/v1/models?alt=sse&api-version=2024'), []);
});

test('url query: non-credential exact param names are not tripped by a key name elsewhere', () => {
  // 'sortkey'/'monkey' contain "key" but the query name set is anchored: exact names only.
  assert.deepEqual(detectSecrets('https://api.example.com/v1/things?sortkey=SuperSecretValue99'), []);
});
}

// ---- identifiers are not credentials (Freebuff listed 31 id rows) ----
{
const test = require('node:test');
const assert = require('node:assert');
const { detectSecrets } = require('../../src/cloak-core/detector');

const ID72 = 's-51LroHKcndoxbv8mUMqffNOhbAvfSPb7zHnWWiZGtdNyOYuZl9PHDfFCsdjvCDN3FEM3I'; // 72 chars, high entropy

test('an id-named field holding an opaque id is not a credential', () => {
  assert.deepEqual(detectSecrets(`{"projectId":"${ID72}"}`), [], 'projectId is an identifier');
  assert.deepEqual(detectSecrets('{"activeId":"terminal-797feefc-2499-4443-98ee-62c32fb75cda"}'), [], 'a prefixed uuid is an id');
  assert.deepEqual(detectSecrets('{"terminal-797feefc-2499-4443-98ee-62c32fb75cda":{"x":1}}'), [], 'a uuid map key is an id');
});

test('the id rule is the field name, never the shape alone', () => {
  assert.ok(detectSecrets(`{"foo":"${ID72}"}`).length >= 1, 'the same value under a non-id name is still a secret');
  assert.ok(detectSecrets('{"userId":"sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"}').some(f => f.kind === 'api-key'),
    'a real vendor key under an id name is still found by its provider pattern');
});
}

// ---- a session id is a bearer credential, the id rule must not eat it ----
{
const test = require('node:test');
const assert = require('node:assert');
const { detectSecrets } = require('../../src/cloak-core/detector');

const OPAQUE = 's-51LroHKcndoxbv8mUMqffNOhbAvfSPb7zHnWWiZGtdNyOYuZl9PHDfFCsdjvCDN3FEM3I';

test('sessionId and sid stay credentials under the id rule', () => {
  assert.ok(detectSecrets(`{"sessionId":"${OPAQUE}"}`).length >= 1, 'a session token is a credential');
  assert.ok(detectSecrets(`{"sid":"${OPAQUE}"}`).length >= 1, 'sid is a session, not a plain id');
});
}

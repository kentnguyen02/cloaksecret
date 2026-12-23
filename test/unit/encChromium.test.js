'use strict';

// enc-chromium (AutoClaw-family) — owner plan 2026-12-01. Fixtures are generated at test
// time with a SYNTHETIC key: the owner's real DPAPI key and real store are never read.
// Pins: tier flip to custom in a session that holds the key, honest tier-3 refusal when
// the key cannot open the store, the write leg's re-encrypt + backup + version refusal,
// and public output staying masked.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { makeTempDir } = require('../helpers/servers');
const {
  scanApps, setBackupKeyProvider, wrapBackup,
  encChromiumDecrypt, encChromiumEncrypt, encExtract, encWriteProviders, encRollbackFile,
  resolveEncKey, encHomeOf, encCloakWrite, unwrapBackup, encKeyCachePath,
} = require('../../src/cloak-core/appInventory');

const SYNTH_KEY = crypto.randomBytes(32);
const PROXY = 'http://127.0.0.1:8787';

setBackupKeyProvider(() => 'b'.repeat(32));
test.after(() => setBackupKeyProvider(null));

function makeFixture(providers) {
  const root = makeTempDir('cloak-enc-');
  const home = path.join(root, 'AppData', 'Roaming', 'AutoClaw-oversea-official');
  const acct = path.join(home, 'accounts', 'a1b2c3d4');
  fs.mkdirSync(acct, { recursive: true });
  const payload = { version: 1, providers };
  fs.writeFileSync(path.join(acct, 'third-party-providers.enc'), encChromiumEncrypt(payload, SYNTH_KEY));
  return { root, home, acct, file: path.join(acct, 'third-party-providers.enc'), payload };
}

function scan(root, encKeyProvider) {
  return scanApps(
    { referenceToRecord: new Map(), valuesToReference: new Map(), upstreamByReference: new Map() },
    { roots: [root], encKeyProvider, proxyUrl: PROXY, keyIdSecret: Buffer.alloc(32, 1) },
  ).apps;
}

const PROVIDERS = [
  {
    id: 'p-1', providerId: 'opencode-zen-responses', name: 'OpenCode Zen',
    baseUrl: 'https://opencode.ai/zen/v1', protocol: 'openai-responses',
    endpoints: [{ baseUrl: 'https://opencode.ai/zen/v1', protocol: 'openai-responses' }],
    credential: 'sk-synthetic-key-0123456789abcdef', models: [],
  },
];

test('nested endpoint supplies an unambiguous AutoClaw destination', () => {
  const payload = { providers: [{ providerId: 'p', credential: 'sk-synthetic-key-0123456789abcdef', endpoints: [{ baseUrl: 'https://example.org/v1' }] }] };
  const result = encExtract(payload);
  assert.equal(result.rows[0].baseUrl, 'https://example.org/v1');
  assert.equal(result.slot.url, true);
});

test('AutoClaw refuses rewriting ambiguous endpoint destinations', () => {
  const providers = [{ providerId: 'p', credential: 'sk-synthetic-key-0123456789abcdef', endpoints: [{ baseUrl: 'https://one.example/v1' }, { baseUrl: 'https://two.example/v1' }] }];
  const fx = makeFixture(providers);
  const before = fs.readFileSync(fx.file);
  const result = encCloakWrite({ file: fx.file, key: SYNTH_KEY, reference: 'CLOAK_REF_TEST_1', refUrl: `${PROXY}/v1`, matchValue: providers[0].credential, isAppRunning: () => false });
  assert.equal(result.ok, false);
  assert.deepEqual(fs.readFileSync(fx.file), before);
});

test('AutoClaw nested-only endpoint can be rewritten and restored', () => {
  const credential = 'sk-synthetic-key-0123456789abcdef';
  const vendor = 'https://example.org/v1';
  const fx = makeFixture([{ providerId: 'p', credential, endpoints: [{ baseUrl: vendor }] }]);
  const write = (matchValue, reference, refUrl) => encCloakWrite({ file: fx.file, key: SYNTH_KEY, matchValue, reference, refUrl, isAppRunning: () => false });
  assert.equal(write(credential, 'CLOAK_REF_TEST_1', `${PROXY}/v1`).ok, true);
  let provider = encChromiumDecrypt(fs.readFileSync(fx.file), SYNTH_KEY).providers[0];
  assert.equal(provider.endpoints[0].baseUrl, `${PROXY}/v1`);
  assert.equal(Object.hasOwn(provider, 'baseUrl'), false);
  assert.equal(write('CLOAK_REF_TEST_1', credential, vendor).ok, true);
  provider = encChromiumDecrypt(fs.readFileSync(fx.file), SYNTH_KEY).providers[0];
  assert.deepEqual(provider, fx.payload.providers[0]);
});

test('AutoClaw refuses a changed endpoint or provider identity without writing', () => {
  const credential = 'sk-synthetic-key-0123456789abcdef';
  const vendor = 'https://example.org/v1';
  const fx = makeFixture([{ providerId: 'p', credential, endpoints: [{ baseUrl: vendor }] }]);
  const original = fs.readFileSync(fx.file);
  for (const expected of [{ expectedUrl: 'https://changed.example/v1', expectedId: 'p' }, { expectedUrl: vendor, expectedId: 'other' }]) {
    const result = encCloakWrite({ file: fx.file, key: SYNTH_KEY, matchValue: credential, reference: 'CLOAK_REF_TEST_1', refUrl: `${PROXY}/v1`, isAppRunning: () => false, ...expected });
    assert.equal(result.ok, false);
    assert.deepEqual(fs.readFileSync(fx.file), original);
  }
});

test('tier flips to custom when the session key opens the store; slots + rows + vendorUrl from the decrypted payload', () => {
  const fx = makeFixture(PROVIDERS);
  const apps = scan(fx.root, () => SYNTH_KEY);
  const app = apps.find(a => a.id === 'autoclaw');
  assert.ok(app, 'autoclaw row present');
  assert.equal(app.tier, 'custom');
  assert.equal(app.configEditable, true);
  assert.equal(app.state, 'actionable');
  const keys = app.configs.flatMap(c => c.keys);
  assert.equal(keys.length, 1);
  assert.equal(keys[0].urlPresent, true);
  assert.equal(keys[0].provider, 'opencode'); // providerFromUrl chip convention (host stem)
});

test('an empty credential is a key SLOT, not a key row', () => {
  const fx = makeFixture([{ providerId: 'p2', name: 'Custom', baseUrl: 'https://api.example.com/v1', credential: '' }]);
  const apps = scan(fx.root, () => SYNTH_KEY);
  const app = apps.find(a => a.id === 'autoclaw');
  assert.equal(app.tier, 'custom'); // url slot + key slot exist
  assert.equal(app.configs.flatMap(c => c.keys).length, 0); // but nothing to report as a key
});

test('key that cannot open the store -> honest tier 3 with the owner-session reason', () => {
  const fx = makeFixture(PROVIDERS);
  const apps = scan(fx.root, () => null); // no DPAPI key in this context
  const app = apps.find(a => a.id === 'autoclaw');
  assert.equal(app.tier, 'uncloak');
  assert.equal(app.configEditable, false);
  assert.match(app.tierReason, /owner session required/);
  assert.equal(app.state, 'blocked');
});

test('write leg: mutate -> re-encrypt under the same key, backup restores the exact bytes, verify passes', () => {
  const fx = makeFixture(PROVIDERS);
  const original = fs.readFileSync(fx.file);
  const res = encWriteProviders(fx.file, SYNTH_KEY, (p) => {
    p.providers[0].credential = 'CLOAK_REF_TEST_abc';
    p.providers[0].baseUrl = `${PROXY}/v1`;
    return p;
  });
  assert.equal(res.ok, true);
  const after = encChromiumDecrypt(fs.readFileSync(fx.file), SYNTH_KEY);
  assert.equal(after.providers[0].credential, 'CLOAK_REF_TEST_abc');
  assert.equal(after.providers[0].baseUrl, `${PROXY}/v1`);
  // backup is the CLOAKBAK2-wrapped base64 of the original ciphertext
  const restored = unwrapBackup(fs.readFileSync(res.backupPath, 'utf8'), fx.file);
  assert.equal(Buffer.from(restored, 'base64').equals(original), true);
});

test('write leg refuses a payload version it does not understand', () => {
  const fx = makeFixture(PROVIDERS);
  const buf = encChromiumEncrypt({ version: 2, providers: PROVIDERS }, SYNTH_KEY);
  fs.writeFileSync(fx.file, buf);
  const res = encWriteProviders(fx.file, SYNTH_KEY, (p) => p);
  assert.equal(res.ok, false);
  assert.equal(res.error, 'version-unsupported');
});

test('public scan output stays masked — no raw credential value anywhere in the rows', () => {
  const fx = makeFixture(PROVIDERS);
  const apps = scan(fx.root, () => SYNTH_KEY);
  const app = apps.find(a => a.id === 'autoclaw');
  const keys = app.configs.flatMap(c => c.keys);
  assert.equal(keys.length, 1);
  assert.equal('value' in keys[0], false);
  assert.ok(keys[0].mask && keys[0].mask.length > 0);
  assert.ok(JSON.stringify(apps).includes('sk-synthetic-key') === false);
});

test('envelope + extractor round-trip on the proven shape', () => {
  const bytes = encChromiumEncrypt({ version: 1, providers: PROVIDERS }, SYNTH_KEY);
  assert.equal(bytes.slice(0, 3).toString('latin1'), 'v10');
  const payload = encChromiumDecrypt(bytes, SYNTH_KEY);
  const { rows, slot } = encExtract(payload);
  assert.equal(rows.length, 1);
  assert.equal(slot.key, true);
  assert.equal(slot.url, true);
  assert.equal(encChromiumDecrypt(bytes, crypto.randomBytes(32)), null); // wrong key: refuse, never throw
});

test('wrapped-key cache: owner session wraps once, any vault-key context resolves it, copies refuse (AAD)', () => {
  const fx = makeFixture(PROVIDERS);
  // owner session: dpapiKey succeeds and the cache is written (vault-wrapped, never raw)
  const k1 = resolveEncKey(fx.home, { dpapiKey: () => SYNTH_KEY });
  assert.ok(k1 && k1.equals(SYNTH_KEY));
  const cache = fs.readFileSync(path.join(fx.home, '.cloak-enc-key'), 'utf8');
  assert.ok(cache.startsWith('CLOAKBAK2:'));
  assert.ok(!cache.includes(SYNTH_KEY.toString('base64'))); // raw key never on disk
  // SYSTEM-style context: no DPAPI, resolves from the cache
  const k2 = resolveEncKey(fx.home, { dpapiKey: () => null });
  assert.ok(k2 && k2.equals(SYNTH_KEY));
  // the cache is bound to its home: a copy into another home refuses to unwrap
  const other = makeTempDir('cloak-enc-x-');
  fs.writeFileSync(path.join(other, '.cloak-enc-key'), cache);
  assert.equal(resolveEncKey(other, { dpapiKey: () => null }), null);
});

test('wrapped-key cache: a refresh REPLACES the file, a torn write can never be read back (WP8i)', () => {
  const fx = makeFixture(PROVIDERS);
  const p = path.join(fx.home, '.cloak-enc-key');
  const stale = crypto.randomBytes(32);
  fs.writeFileSync(p, wrapBackup(stale.toString('base64'), p));
  const before = fs.statSync(p);
  const fresh = crypto.randomBytes(32);
  assert.ok(resolveEncKey(fx.home, { dpapiKey: () => fresh }).equals(fresh), 'the owner session wins');
  const onDisk = fs.readFileSync(p, 'utf8');
  assert.ok(onDisk.startsWith('CLOAKBAK2:'), 'the cache stays vault-wrapped');
  assert.ok(Buffer.from(unwrapBackup(onDisk, p), 'base64').equals(fresh), 'round trip holds');
  const after = fs.statSync(p);
  assert.notEqual(after.ino, before.ino, 'the cache is replaced by rename, not rewritten in place');
  assert.deepEqual(fs.readdirSync(fx.home).filter(f => f.startsWith('.cloak-enc-key.')), [], 'no temp file left');
});

test('cloak write appends a provider entry when no credential matches, and patches the matching one', () => {
  const fx = makeFixture(PROVIDERS);
  const guard = () => false;
  // append: the pasted value matches nothing (the real AutoClaw shape: empty slots)
  const app = encCloakWrite({
    file: fx.file, key: SYNTH_KEY, reference: 'CLOAK_REF_NEW_1',
    refUrl: `${PROXY}/v1`, providerId: 'MyVendor', providerName: 'My Vendor',
    isAppRunning: guard,
  });
  assert.equal(app.ok, true);
  assert.equal(app.appended, true);
  let after = encChromiumDecrypt(fs.readFileSync(fx.file), SYNTH_KEY);
  assert.equal(after.providers.length, 2);
  assert.equal(after.providers[1].credential, 'CLOAK_REF_NEW_1');
  assert.equal(after.providers[1].baseUrl, `${PROXY}/v1`);
  // patch: the pasted value matches an existing entry's credential
  const pat = encCloakWrite({
    file: fx.file, key: SYNTH_KEY, reference: 'CLOAK_REF_PATCH_1',
    refUrl: `${PROXY}/zen/v1`, matchValue: 'CLOAK_REF_NEW_1', isAppRunning: guard,
  });
  assert.equal(pat.ok, true);
  assert.equal(pat.appended, false);
  after = encChromiumDecrypt(fs.readFileSync(fx.file), SYNTH_KEY);
  assert.equal(after.providers[1].credential, 'CLOAK_REF_PATCH_1');
  assert.equal(after.providers[1].baseUrl, `${PROXY}/zen/v1`);
});

test('running-app guard refuses before any write — store bytes untouched, probe failure fails CLOSED', () => {
  const fx = makeFixture(PROVIDERS);
  const before = fs.readFileSync(fx.file);
  const res = encCloakWrite({
    file: fx.file, key: SYNTH_KEY, reference: 'CLOAK_REF_X', refUrl: `${PROXY}/v1`,
    isAppRunning: () => true, appProcessName: 'AutoClaw',
  });
  assert.equal(res.ok, false);
  assert.equal(res.error, 'app-running');
  assert.ok(fs.readFileSync(fx.file).equals(before));
  assert.deepEqual(fs.readdirSync(fx.acct).sort(), ['third-party-providers.enc']); // no backup/tmp artifacts
  // verify r4: a THROWING probe must refuse (fail closed), never clear the way
  const res2 = encCloakWrite({
    file: fx.file, key: SYNTH_KEY, reference: 'CLOAK_REF_X', refUrl: `${PROXY}/v1`,
    isAppRunning: () => { throw new Error('probe failed'); },
  });
  assert.equal(res2.ok, false);
  assert.equal(res2.error, 'app-running-check-failed');
  assert.ok(fs.readFileSync(fx.file).equals(before));
});

test('a rewrite that matches nothing FAILS — it never silently becomes an append', () => {
  const fx = makeFixture(PROVIDERS);
  const before = fs.readFileSync(fx.file);
  const res = encCloakWrite({
    file: fx.file, key: SYNTH_KEY, reference: 'CLOAK_REF_STALE', refUrl: `${PROXY}/v1`,
    matchValue: 'CLOAK_REF_NO_LONGER_THERE', isAppRunning: () => false,
  });
  assert.equal(res.ok, false);
  assert.equal(res.error, 'rewrite-target-missing');
  assert.ok(fs.readFileSync(fx.file).equals(before));
});

test('the seed cache helper is exported (regression: verify r4 B1 — the seed chain died on a missing export)', () => {
  assert.equal(typeof encKeyCachePath, 'function');
  assert.equal(encKeyCachePath('X:/home'), path.join('X:/home', '.cloak-enc-key'));
});

test('a string payload version is refused, not coerced (verify r5 S3 pin)', () => {
  const fx = makeFixture(PROVIDERS);
  fs.writeFileSync(fx.file, encChromiumEncrypt({ version: '2', providers: [] }, SYNTH_KEY));
  const res = encWriteProviders(fx.file, SYNTH_KEY, (p) => p);
  assert.equal(res.ok, false);
  assert.equal(res.error, 'version-unsupported');
});

test('enc rollback restores the exact ciphertext from the wrapped backup', () => {
  const fx = makeFixture(PROVIDERS);
  const before = fs.readFileSync(fx.file);
  const res = encWriteProviders(fx.file, SYNTH_KEY, (p) => {
    p.providers[0].credential = 'CLOAK_REF_R';
    return p;
  });
  assert.equal(res.ok, true);
  assert.ok(!fs.readFileSync(fx.file).equals(before));
  assert.equal(encRollbackFile(res.backupPath, fx.file), true);
  assert.ok(fs.readFileSync(fx.file).equals(before));
});

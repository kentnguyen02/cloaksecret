'use strict';
const TEST_SECRETS = require('../fixtures/secrets');

// one file per subject (fewer test files, same tests).
// merged, in order, from: store.test.js, vaultClientTransport.test.js, vaultCustomProvider.test.js, vaultModePrecedence.test.js, vaultRevealNeedsPipe.test.js, vaultSystemConfirm.test.js, encDurableWrite.test.js, filelock.test.js, cloakPaths.test.js, identity.test.js, identityKernel.test.js

// ---- store.test.js ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { SecretStore, MAX_SECRET_CHARS, encryptValue } = require('../../src/cloak-core/store');
const { checkVault } = require('../../src/service/doctor');
const { makeTempDir } = require('../helpers/servers');
const S = require('../fixtures/secrets');

test('store: encrypts at rest — plaintext never touches disk', () => {
  const dir = makeTempDir();
  const store = new SecretStore(dir);
  assert.equal(store.storageModeName, 'dpapi', 'DPAPI available on this platform');
  store.put('cred_a', S.SYNTH_OPENAI);

  const enc = fs.readFileSync(path.join(dir, 'secrets.enc'), 'utf8');
  assert.ok(!enc.includes(S.SYNTH_OPENAI), 'plaintext absent from ciphertext store');
  for (const file of fs.readdirSync(dir)) {
    const content = fs.readFileSync(path.join(dir, file), 'utf8');
    assert.ok(!content.includes(S.SYNTH_OPENAI), `plaintext absent from ${file}`);
  }
});

test('store: decrypt roundtrip', () => {
  const dir = makeTempDir();
  const store = new SecretStore(dir);
  store.put('cred_a', S.SYNTH_OPENAI);
  store.put('cred_b', S.SYNTH_GITHUB);
  assert.equal(store.get('cred_a'), S.SYNTH_OPENAI);
  assert.equal(store.get('cred_b'), S.SYNTH_GITHUB);
  // M26 (audit 2026-11-12): a missing id is not "null" — it throws, so no caller can
  // mistake an absent record for an empty value.
  assert.throws(() => store.get('cred_missing'), /secret-not-found/, 'a missing id throws');
});

test('store: tamper detection (GCM auth)', () => {
  const dir = makeTempDir();
  const store = new SecretStore(dir);
  store.put('cred_a', S.SYNTH_OPENAI);
  const encPath = path.join(dir, 'secrets.enc');
  const parsed = JSON.parse(fs.readFileSync(encPath, 'utf8'));
  parsed.credentials.cred_a.ct = Buffer.from('tampered-data-!!!').toString('base64');
  fs.writeFileSync(encPath, JSON.stringify(parsed));
  const reopened = new SecretStore(dir);
  assert.throws(() => reopened.get('cred_a'), /auth|decipher|state/i, 'GCM must reject tampered ciphertext');
});

test('store: persistence across restart (DPAPI unwrap path)', () => {
  const dir = makeTempDir();
  const a = new SecretStore(dir);
  a.put('cred_x', S.SYNTH_ANTHROPIC);
  const b = new SecretStore(dir); // simulates service restart
  assert.equal(b.storageModeName, 'dpapi');
  assert.equal(b.get('cred_x'), S.SYNTH_ANTHROPIC);
});

test('store: documented weak fallback mode (no OS key protection)', () => {
  const dir = makeTempDir();
  const store = new SecretStore(dir, { preferWeak: true });
  assert.equal(store.storageModeName, 'weak-fallback');
  store.put('cred_a', S.SYNTH_OPENAI);
  const enc = fs.readFileSync(path.join(dir, 'secrets.enc'), 'utf8');
  assert.ok(!enc.includes(S.SYNTH_OPENAI));
  assert.equal(new SecretStore(dir, { preferWeak: true }).get('cred_a'), S.SYNTH_OPENAI);
});

test('store: delete removes ciphertext', () => {
  const dir = makeTempDir();
  const store = new SecretStore(dir);
  store.put('cred_a', S.SYNTH_OPENAI);
  store.remove('cred_a');
  assert.throws(() => store.get('cred_a'), /secret-not-found/, 'the deleted id is gone (M26: it throws)');
  assert.ok(!fs.readFileSync(path.join(dir, 'secrets.enc'), 'utf8').includes(S.SYNTH_OPENAI));
});

test('store M24: a failed DPAPI wrap REFUSES the vault — no plaintext master key is written', () => {
  const dir = makeTempDir();
  // The DPAPI wrap fails (no OS-backed storage, a locked profile, ...). The vault must
  // refuse to start instead of quietly writing the master key as plain hex.
  assert.throws(() => new SecretStore(dir, { dpapiWrapFn: () => { throw new Error('dpapi unavailable'); } }),
    /master-key-wrap-failed/, 'the vault refuses to start');
  assert.ok(!fs.existsSync(path.join(dir, 'master.key.weak-fallback')),
    'NO plaintext master key file was written');
  assert.ok(!fs.existsSync(path.join(dir, 'secrets.enc')), 'no store was created either');
});

test('store: preferWeak still gives the documented fallback key (explicitly asked for)', () => {
  const dir = makeTempDir();
  const store = new SecretStore(dir, { preferWeak: true, dpapiWrapFn: () => { throw new Error('dpapi unavailable'); } });
  assert.equal(store.storageMode, 'weak-fallback');
  assert.ok(fs.existsSync(path.join(dir, 'master.key.weak-fallback')), 'the fallback key file exists');
});

test('store M23: a record is bound to its credential id — a copied ciphertext does not decrypt', () => {
  const dir = makeTempDir();
  const store = new SecretStore(dir, { preferWeak: true });
  store.put('cred_a', S.SYNTH_OPENAI);
  store.put('cred_b', S.SYNTH_GITHUB);

  // Copy A's ciphertext into B's slot (what an attacker with file access would try).
  const p = path.join(dir, 'secrets.enc');
  const parsed = JSON.parse(fs.readFileSync(p, 'utf8'));
  parsed.credentials.cred_b = { ...parsed.credentials.cred_a };
  fs.writeFileSync(p, JSON.stringify(parsed, null, 2));

  const reopened = new SecretStore(dir, { preferWeak: true });
  assert.throws(() => reopened.get('cred_b'), /auth|state|unsupported/i,
    'the copied ciphertext does not decrypt under the wrong id');
  assert.equal(reopened.get('cred_a'), S.SYNTH_OPENAI, 'the original record is unaffected');
});

test('store M23: a record written before the AAD change still reads, and is re-sealed with it', () => {
  const dir = makeTempDir();
  const store = new SecretStore(dir, { preferWeak: true });
  store.put('cred_a', S.SYNTH_OPENAI);

  // Rewrite the record in the LEGACY shape (no AAD marker, no AAD).
  const p = path.join(dir, 'secrets.enc');
  const parsed = JSON.parse(fs.readFileSync(p, 'utf8'));
  const legacy = encryptValue(store.masterKey, S.SYNTH_OPENAI); // no AAD
  parsed.credentials.cred_a = legacy;
  fs.writeFileSync(p, JSON.stringify(parsed, null, 2));

  const reopened = new SecretStore(dir, { preferWeak: true });
  assert.equal(reopened.get('cred_a'), S.SYNTH_OPENAI, 'the legacy record still decrypts');
  const migrated = JSON.parse(fs.readFileSync(p, 'utf8')).credentials.cred_a;
  assert.equal(migrated.aad, 1, 'it was re-sealed with the AAD marker');
  // Now it is bound: a copy into another id no longer decrypts.
  const parsed2 = JSON.parse(fs.readFileSync(p, 'utf8'));
  parsed2.credentials.cred_b = { ...migrated };
  fs.writeFileSync(p, JSON.stringify(parsed2, null, 2));
  const reopened2 = new SecretStore(dir, { preferWeak: true });
  assert.throws(() => reopened2.get('cred_b'), /auth|state|unsupported/i,
    'after the migration the record is bound to its id');
});

test('doctor: checkVault reads a legacy record without rewriting secrets.enc', () => {
  const dir = makeTempDir('cloak-doctor-readonly-');
  const key = crypto.randomBytes(32);
  const legacyValue = 'sk-doctor-readonly-legacy';
  fs.writeFileSync(path.join(dir, 'master.key.weak-fallback'), key.toString('hex'), { mode: 0o600 });
  const secretsPath = path.join(dir, 'secrets.enc');
  fs.writeFileSync(secretsPath, JSON.stringify({
    version: 1,
    credentials: { cred_legacy: encryptValue(key, legacyValue) }, // no AAD — legacy shape
  }, null, 2), { mode: 0o600 });
  const record = { id: 'cred_legacy', reference: 'CLOAK_REF_DOCTOR_' + 'a'.repeat(32), provider: 'generic' };
  const registry = { format: 'enc-v1', payload: encryptValue(key, Buffer.from(
    JSON.stringify({ version: 1, records: [record] }), 'utf8')) };
  fs.writeFileSync(path.join(dir, 'registry.enc'), JSON.stringify(registry), { mode: 0o600 });

  const before = fs.readFileSync(secretsPath);
  const checks = checkVault(dir);
  assert.equal(checks.some(c => c.id === 'vault' && c.status === 'ok'), true, 'the legacy vault opens in doctor');
  assert.deepEqual(fs.readFileSync(secretsPath), before, 'doctor did not rewrite secrets.enc');

  // The same read WITHOUT readOnly still migrates — the store contract is unchanged.
  const store = new SecretStore(dir, { preferWeak: true });
  assert.equal(store.get('cred_legacy'), legacyValue);
  assert.equal(JSON.parse(fs.readFileSync(secretsPath, 'utf8')).credentials.cred_legacy.aad, 1,
    'a normal read still re-seals with the id AAD');
});

test('store: rejects empty and oversized values', () => {
  const dir = makeTempDir();
  const store = new SecretStore(dir);
  assert.throws(() => store.put('cred_a', ''));
  // M10 (audit 2026-11-12): the limit covers what the detector can find (a PEM private
  // key block of up to 16000 characters) — only beyond that is it refused.
  assert.throws(() => store.put('cred_a', 'x'.repeat(MAX_SECRET_CHARS + 1)), /secret-too-long/);
  store.put('cred_b', 'y'.repeat(5000)); // a long secret is accepted now
  assert.equal(store.get('cred_b').length, 5000);
});

test('4.3 store: the vault dir gets the restrictive ACL even when it already exists', () => {
  // 4.3 (OWASP re-grade): cloakPaths.ensureLayout() creates the layout roots BEFORE the
  // store opens, so the store's own "we created this directory" branch never ran and
  // secrets.enc kept the parent's inherited ACEs. The ACL is applied on every open now:
  // idempotent, and a read-only / already-restricted dir only logs.
  if (process.platform !== 'win32') return; // the ACL is a Windows concept; mode bits apply elsewhere
  const { spawnSync } = require('node:child_process');
  const dir = makeTempDir(); // EXISTS before the store opens — the broken case, exactly
  const acl = () => spawnSync('icacls.exe', [dir], { encoding: 'utf8' }).stdout;
  new SecretStore(dir, { preferWeak: true });
  const first = acl();
  assert.doesNotMatch(first, /\(I\)/, 'no inherited ACEs remain on the vault directory');
  assert.match(first, /SYSTEM:\(OI\)\(CI\)\(F\)/i, 'SYSTEM keeps full control');
  // Exactly two grants — the owner's and SYSTEM's, both inheritable. The absent (I) markers
  // above are what prove inheritance was replaced rather than merged with.
  const grants = (first.match(/\(OI\)\(CI\)\(F\)/gi) || []).length;
  assert.ok(grants >= 2, `the owner's and SYSTEM's full-control grants are both present (got ${grants})`);
  // A second open on the now-restricted directory must not fail and must not change it.
  assert.doesNotThrow(() => new SecretStore(dir, { preferWeak: true }), 'an already-restricted dir still opens');
  assert.equal(acl(), first, 'the ACL is applied idempotently');
});
}

// ---- vaultClientTransport.test.js ----
{
/** P2 (audit 2026-11-20) VaultClient transport and secret-handling fixes:
 *  - two concurrent _pipeRequest calls must share ONE dial (the old code dialled twice and
 *    orphaned the first socket);
 *  - after a failed dial the next call re-dials (no stale in-flight connect promise);
 *  - component tokens come from the DPAPI-wrapped file only — env overrides are GONE
 *    (token doctrine: tokens never ride the environment);
 *  - the service URL is validated to http(s) loopback before anything dials it.
 *
 * F06-1 follow-up (service.log 2026-11-29): the pipe hello's process proof must be FRESH for
 * every hello. A cached {pid, port} kept announcing a port the service had already dropped
 * (the socket still read 'open' locally), so the kernel answered "no owner" and every copy
 * was refused as kernel-pid-mismatch until the Shield restarted. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { VaultClient, loadComponentToken } = require('../../src/cloak-core/vaultClient');

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

const delay = (ms) => new Promise((r) => setTimeout(r, ms));

/**
 * A loopback TCP listener that swallows whatever it is given. The process proof is "a port this
 * process holds a LIVE connection on", so the probe has to reach something: without a listener
 * there is no local port to name and the hello goes out unproven.
 */
function startProbeTarget() {
  const sockets = new Set();
  const server = net.createServer((sock) => {
    sockets.add(sock);
    sock.on('close', () => sockets.delete(sock));
    sock.on('error', () => {});
  });
  const dropAll = () => { for (const s of sockets) { try { s.destroy(); } catch {} } };
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve({
      url: `http://127.0.0.1:${server.address().port}`,
      dropAll,
      close: () => new Promise((r) => { dropAll(); server.close(r); }),
    }));
  });
}

/** A named-pipe server speaking the pipe protocol, with an injectable behavior. */
function startFakePipeServer(name) {
  const full = `\\\\.\\pipe\\${name}`;
  let connections = 0;
  const state = { behavior: 'ok', reason: null, hellos: [] };
  const server = net.createServer((sock) => {
    connections++;
    let buf = '';
    sock.on('data', (d) => {
      buf += String(d);
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, idx);
        buf = buf.slice(idx + 1);
        if (!line.trim()) continue;
        const msg = JSON.parse(line);
        if (state.behavior === 'kill') { sock.destroy(); return; }
        if (msg.hello !== undefined) {
          state.hellos.push(msg.hello);
          if (state.behavior === 'refuse') {
            sock.write(JSON.stringify({ error: 'unauthorized', reason: state.reason }) + '\n');
            sock.end();
            continue;
          }
          sock.write(JSON.stringify({ ready: true }) + '\n');
          continue;
        }
        sock.write(JSON.stringify({ id: msg.id, result: { status: 200, body: { ok: true, url: msg.url } } }) + '\n');
      }
    });
    sock.on('error', () => {});
  });
  return new Promise((resolve) => {
    server.listen(full, () => resolve({
      full,
      count: () => connections,
      hellos: () => state.hellos,
      setBehavior: (b) => { state.behavior = b; },
      setReason: (r) => { state.reason = r; },
      close: () => new Promise((r) => server.close(r)),
    }));
  });
}

test('pipe transport: two concurrent calls share one dial', async (t) => {
  const fake = await startFakePipeServer(`cloak-test-vc-race-${process.pid}`);
  const client = new VaultClient({ serviceUrl: 'http://127.0.0.1:1', token: 'tok', kind: 'shield' });
  // The client keeps its pipe socket open between calls — end it before the server closes
  // or the test process never drains (same hygiene as the integration transport test).
  t.after(() => { try { client._closePipe(); } catch {} return fake.close(); });
  client.setPipe(fake.full);
  const [a, b] = await Promise.all([
    client.request('GET', '/a'),
    client.request('GET', '/b'),
  ]);
  assert.deepEqual(a, { ok: true, url: '/a' });
  assert.deepEqual(b, { ok: true, url: '/b' });
  assert.equal(fake.count(), 1, `exactly one connection served both calls (got ${fake.count()})`);
  const third = await client.request('GET', '/c');
  assert.deepEqual(third, { ok: true, url: '/c' }, 'the shared socket keeps serving');
});

test('pipe transport: a failed dial is retried on the next call (no stale connect promise)', async (t) => {
  const fake = await startFakePipeServer(`cloak-test-vc-retry-${process.pid}`);
  const client = new VaultClient({ serviceUrl: 'http://127.0.0.1:1', token: 'tok', kind: 'shield' });
  t.after(() => { try { client._closePipe(); } catch {} return fake.close(); });

  client.setPipe(`\\\\.\\pipe\\cloak-test-missing-${process.pid}`);
  const err1 = await client.request('GET', '/a').then(() => null, (e) => e);
  assert.ok(err1 instanceof Error, 'dialing a missing pipe rejects');

  client.setPipe(fake.full);
  fake.setBehavior('kill');
  const err2 = await client.request('GET', '/b').then(() => null, (e) => e);
  assert.ok(err2 instanceof Error, 'a hostile server that kills connections rejects');

  fake.setBehavior('ok');
  const ok = await client.request('GET', '/c');
  assert.deepEqual(ok, { ok: true, url: '/c' }, 'the next call re-dials and succeeds');
});

test('pipe proof: every hello carries a FRESH port, never a cached one',
  { skip: process.platform === 'win32' ? false : 'the kernel process proof is Windows-only' },
  async (t) => {
    const probeTarget = await startProbeTarget();
    const fake = await startFakePipeServer(`cloak-test-vc-proof-${process.pid}`);
    const client = new VaultClient({ serviceUrl: probeTarget.url, token: 'tok', kind: 'shield' });
    t.after(async () => {
      try { client._closePipe(); } catch {}
      await fake.close();
      await probeTarget.close();
    });

    client.setPipe(fake.full);
    const first = await client.request('GET', '/first');
    assert.deepEqual(first, { ok: true, url: '/first' });

    // The service drops the idle probe connection (its own idle timeout) — and, with the
    // lane's hello, the pipe. Minutes later the next call must still authenticate.
    probeTarget.dropAll();
    client._closePipe();
    await delay(50);

    const second = await client.request('GET', '/second');
    assert.deepEqual(second, { ok: true, url: '/second' }, 'the second call still authenticates');

    // ...and the proof is never carried over even while the previous probe still looks open:
    // the hello must name a port the kernel owns NOW, not one it owned a minute ago.
    client._closePipe();
    const third = await client.request('GET', '/third');
    assert.deepEqual(third, { ok: true, url: '/third' }, 'the third call authenticates too');

    const hellos = fake.hellos();
    assert.deepEqual(hellos.map((h) => h.pid), [process.pid, process.pid, process.pid],
      'every hello names this process');
    const [p1, p2, p3] = hellos.map((h) => h.port);
    assert.equal(hellos.length, 3, `one hello per dial (got ${hellos.length})`);
    assert.ok([p1, p2, p3].every(Number.isInteger), `every hello names a port (${p1}, ${p2}, ${p3})`);
    assert.notEqual(p2, p1, `the hello after the drop proves a NEW port (${p2} !== ${p1})`);
    assert.notEqual(p3, p2, `the next hello proves a fresh port again (${p3} !== ${p2})`);
  });

test('pipe proof: a hello refusal surfaces the reason, not just the protocol word', async (t) => {
  const fake = await startFakePipeServer(`cloak-test-vc-reason-${process.pid}`);
  // The probe target is unreachable, so the hello travels unproven and the service refuses it.
  const client = new VaultClient({ serviceUrl: 'http://127.0.0.1:1', token: 'tok', kind: 'shield' });
  t.after(() => { try { client._closePipe(); } catch {} return fake.close(); });
  client.setPipe(fake.full);
  fake.setBehavior('refuse');
  fake.setReason('kernel-pid-mismatch');

  const err = await client.request('GET', '/a').then(() => null, (e) => e);
  assert.ok(err instanceof Error, 'a refused hello rejects the call');
  assert.match(err.message, /unauthorized/, 'the protocol word is still in the message');
  assert.match(err.message, /kernel-pid-mismatch/, `the refusal reason survives (got "${err.message}")`);
});

test('token doctrine: env token overrides are gone', (t) => {
  const empty = tmpDir('cloak-test-vctok-');
  t.after(() => { try { fs.rmSync(empty, { recursive: true, force: true }); } catch {} });
  const hadShield = Object.prototype.hasOwnProperty.call(process.env, 'CLOAK_SHIELD_TOKEN');
  const prevShield = process.env.CLOAK_SHIELD_TOKEN;
  process.env.CLOAK_SHIELD_TOKEN = 'stolen-from-env';
  try {
    assert.throws(
      () => new VaultClient({ kind: 'shield', dataDir: empty }),
      /shield-token-unavailable/,
      'the env token must NOT satisfy the constructor — only the DPAPI file or injection',
    );
    assert.equal(loadComponentToken(empty, 'shield'), null, 'loadComponentToken ignores the env too');
  } finally {
    if (hadShield) process.env.CLOAK_SHIELD_TOKEN = prevShield;
    else delete process.env.CLOAK_SHIELD_TOKEN;
  }
});

test('token doctrine: the DPAPI/plain token file still works', (t) => {
  const dir = tmpDir('cloak-test-vctok2-');
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch {} });
  fs.writeFileSync(path.join(dir, 'shield-token.json'), JSON.stringify({ format: 'plain-fallback', token: 'file-token' }));
  assert.equal(loadComponentToken(dir, 'shield'), 'file-token');
  const client = new VaultClient({ kind: 'shield', dataDir: dir });
  assert.equal(client.token, 'file-token');
});

test('service URL: only http(s) to 127.0.0.1 or localhost is accepted', () => {
  const good = ['http://127.0.0.1:8787', 'https://localhost:9443', 'http://127.0.0.1'];
  const bad = [
    'https://evil.example.com',
    'http://10.0.0.9:8787',
    'ftp://127.0.0.1',
    'http://localhost.evil.com',
    'http://[::1]:8787',
    'not a url',
  ];
  for (const u of good) {
    const client = new VaultClient({ serviceUrl: u, token: 'tok', kind: 'shield' });
    assert.equal(client.serviceUrl, u.replace(/\/+$/, ''), `${u} accepted`);
  }
  for (const u of bad) {
    assert.throws(
      () => new VaultClient({ serviceUrl: u, token: 'tok', kind: 'shield' }),
      /invalid-service-url/,
      `${u} must be rejected`,
    );
  }
});

test('service URL: an evil mode.json serviceUrl is rejected too', (t) => {
  const dir = tmpDir('cloak-test-vcurl-');
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch {} });
  fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ serviceUrl: 'https://evil.example.com' }));
  assert.throws(
    () => new VaultClient({ kind: 'shield', dataDir: dir, token: 'tok' }),
    /invalid-service-url/,
    'the mode marker is held to the same loopback rule',
  );
});
}

// ---- vaultCustomProvider.test.js ----
{
/** P2 (audit 2026-11-20): storeDetectedSecret looked the provider up WITHOUT the custom
 *  provider table, so a custom-provider key (checked as real by the admin swap path at
 *  server.js:1809) was stored generic + unbound — and the proxy refused it with
 *  unknown_provider forever. The customByName map must flow through. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { Registry } = require('../../src/cloak-core/registry');
const { SecretStore } = require('../../src/cloak-core/store');
const { storeDetectedSecret } = require('../../src/cloak-core/vault');

function makeVault(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-test-vaultcp-'));
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 2 }); } catch {} });
  const store = new SecretStore(dir);
  const registry = new Registry(dir, { masterKeyProvider: () => store.masterKey });
  return { registry, store };
}

const MYGW = {
  displayName: 'MyGW',
  scheme: 'https',
  host: 'gw.example.com',
  port: null,
  baseUrl: 'https://gw.example.com/v1',
  authStyle: 'authorization-bearer',
  allowedPathPrefixes: ['/v1/'],
  allowedMethods: ['GET', 'POST'],
  addedAt: new Date().toISOString(),
};

test('storeDetectedSecret: a custom provider name stores under its real provider + prefixes', (t) => {
  const { registry, store } = makeVault(t);
  const customByName = new Map([['mygw', MYGW]]);
  const created = storeDetectedSecret({
    registry, store, value: 'sk-gw-value-0123456789abcdef', provider: 'mygw', label: 'swap',
    customByName,
  });
  const rec = registry.get(created.id);
  assert.equal(rec.provider, 'mygw', 'stored under the CUSTOM provider, not generic');
  assert.deepEqual(rec.policy.allowedPathPrefixes, ['/v1/'], 'the custom entry owns the prefixes');
  assert.equal(rec.upstream, null, 'routing goes through the provider table entry');
  assert.equal(store.get(created.id), 'sk-gw-value-0123456789abcdef', 'the value is vaulted');
});

test('storeDetectedSecret: without the custom map the old generic contract holds (back-compat)', (t) => {
  const { registry, store } = makeVault(t);
  const created = storeDetectedSecret({
    registry, store, value: TEST_SECRETS.SYNTH_OPENAI, provider: 'mygw', label: 'swap',
  });
  const rec = registry.get(created.id);
  assert.equal(rec.provider, 'generic');
  assert.deepEqual(rec.policy.allowedPathPrefixes, []);
});

test('storeDetectedSecret: table providers and mock-provider keep their exact behavior', (t) => {
  const { registry, store } = makeVault(t);
  const openai = storeDetectedSecret({ registry, store, value: 'sk-x-111111111111111111', provider: 'openai' });
  assert.equal(registry.get(openai.id).provider, 'openai', 'table provider unchanged');
  assert.equal(registry.get(openai.id).upstream, null, 'table providers own their destination');

  const mock = storeDetectedSecret({ registry, store, value: 'sk-x-222222222222222222', provider: 'mock-provider', customByName: new Map() });
  assert.equal(registry.get(mock.id).provider, 'generic', 'mock-provider still stores generic');
});

test('storeDetectedSecret: a ref-shaped value is refused, never vaulted (owner #3, 2026-12-09)', (t) => {
  // The Shield once vaulted a copied file PATH as a "generic key"; when that junk entry sat
  // in the vault, every later copy containing its CLOAK_REF would re-match it and re-swap
  // forever, and cleanup meant digging into the vault by hand. A reference is never a
  // secret: refusing at the store choke point keeps the vault from EVER holding one, no
  // matter which caller (swap, /admin/credentials, scan, auto-cloak) passed it in.
  const { registry, store } = makeVault(t);
  const REF = 'CLOAK_REF_GENERIC_fc775c19601fcf3dc18804cc516b7e3a';
  const before = registry.list().length;
  assert.throws(
    () => storeDetectedSecret({ registry, store, value: REF, provider: 'generic', label: 'swap' }),
    /ref-shaped/,
    'a CLOAK_REF value is refused, not stored',
  );
  assert.equal(registry.list().length, before, 'no registry row was left behind');
  // and every provider tag shape is covered, not just GENERIC
  assert.throws(
    () => storeDetectedSecret({ registry, store, value: 'CLOAK_REF_OPENAI_0123456789abcdef0123456789abcdef', provider: 'openai' }),
    /ref-shaped/,
  );
});
}

// ---- vaultModePrecedence.test.js ----
{
/**
 * P2 audit (vault mode env beats mode.json): detectVaultMode's own comment always said
 * mode.json wins over the env, but the code checked CLOAK_VAULT_MODE FIRST — a stale
 * `=inline` in the environment re-opened the stray-second-inline-vault incident
 * (2026-11-05), and an env `=isolated` beat an explicit inline marker. The marker now
 * decides whenever it exists and is readable; the env decides only without one.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { detectVaultMode } = require('../../src/shield/vault');
const { makeTempDir } = require('../helpers/servers');

const ENV = 'CLOAK_VAULT_MODE';

function withEnv(value, fn) {
  const saved = process.env[ENV];
  try {
    if (value === undefined) delete process.env[ENV];
    else process.env[ENV] = value;
    return fn();
  } finally {
    if (saved === undefined) delete process.env[ENV];
    else process.env[ENV] = saved;
  }
}

function dirWithMarker(mode) {
  const dir = makeTempDir('vault-mode-');
  if (mode) fs.writeFileSync(path.join(dir, 'mode.json'), JSON.stringify({ mode }));
  return dir;
}

test('mode.json isolated beats env inline (the stray-second-vault incident stays closed)', () => {
  withEnv('inline', () => {
    assert.equal(detectVaultMode(dirWithMarker('isolated')), 'isolated');
  });
});

test('mode.json inline beats env isolated (an env override cannot force isolation past the marker)', () => {
  withEnv('isolated', () => {
    assert.equal(detectVaultMode(dirWithMarker('inline')), 'inline');
  });
});

test('without a marker the env decides (isolated)', () => {
  withEnv('isolated', () => {
    assert.equal(detectVaultMode(dirWithMarker(null)), 'isolated');
  });
});

test('without a marker and without the env: inline', () => {
  withEnv(undefined, () => {
    assert.equal(detectVaultMode(dirWithMarker(null)), 'inline');
  });
});

test('an UNREADABLE marker defers to the env (fail-safe fallback, not fail-open)', () => {
  withEnv('isolated', () => {
    const dir = makeTempDir('vault-mode-corrupt-');
    fs.writeFileSync(path.join(dir, 'mode.json'), '{corrupt!! not json');
    assert.equal(detectVaultMode(dir), 'isolated');
  });
});
}

// ---- vaultRevealNeedsPipe.test.js ----
{
/**
 * P2 audit (dead no-pipe reveal fallback): ShieldVault.reveal used to send the grantless
 * /reveal POST over plain TCP when the secret pipe was not connected — the service
 * ALWAYS rejected that (reveal_needs_broker), so the path could never succeed and only
 * masked the real state. Reveal without a pipe/grant now fails loudly BEFORE minting
 * anything, and the piped path still mints the grant and carries it.
 */

const test = require('node:test');
const assert = require('node:assert');
const { ShieldVault } = require('../../src/shield/vault');
const { makeTempDir } = require('../helpers/servers');

const CRED = 'cred_' + 'a'.repeat(24);

function inlineVault() {
  const dir = makeTempDir('reveal-pipe-');
  return new ShieldVault(dir, { storeOptions: { preferWeak: true } }); // inline: no client at all
}

test('reveal without a pipe fails loudly and mints NOTHING', async () => {
  const vault = inlineVault();
  await assert.rejects(() => vault.reveal(CRED), /reveal-needs-pipe/,
    'the honest error replaces the dead grantless TCP fallback');
});

test('reveal without a pipe does not even reach the service (no grant minted)', async () => {
  const vault = inlineVault();
  const calls = [];
  vault.client = { pipeName: null, request: async (...a) => { calls.push(a); return {}; } };
  await assert.rejects(() => vault.reveal(CRED), /reveal-needs-pipe/);
  assert.equal(calls.length, 0, 'no /admin/reveal/grant mint, no grantless reveal POST');
});

test('reveal over the pipe mints the grant first, then carries it on the reveal', async () => {
  const vault = inlineVault();
  const calls = [];
  vault.client = { pipeName: '\\\\.\\pipe\\cloak-test', request: async (method, p, body) => { calls.push({ method, p, body }); return {}; } };
  await vault.reveal(CRED);
  assert.deepEqual(calls.map((c) => c.p), ['/admin/reveal/grant', `/admin/credentials/${CRED}/reveal`]);
  const grant = calls[0].body.grant;
  assert.ok(typeof grant === 'string' && grant.length > 0, 'a grant was minted');
  assert.equal(calls[1].body.grant, grant, 'the reveal is bound to that grant');
  assert.equal(calls[0].p, '/admin/reveal/grant', 'the mint rides the TCP grant route');
});
}

// ---- vaultSystemConfirm.test.js ----
{
/** Regression: the secret pipe wraps route replies as { status, body }. startSystemConfirm
 *  must resolve with the route BODY so the broker's `r.approved` reads the verdict. Resolving
 *  with the wrapper left r.approved undefined and DENIED every card the owner approved - the
 *  owner could never reveal even though the SYSTEM card approved. This pins the unwrap. */

const test = require('node:test');
const assert = require('node:assert');
const net = require('node:net');
const crypto = require('node:crypto');
const { ShieldVault } = require('../../src/shield/vault');
const { makeTempDir } = require('../helpers/servers');

const CRED = 'cred_' + 'b'.repeat(24);
const GRANT = 'c'.repeat(32);

function fakeService(t, reply) {
  const pipe = '\\\\.\\pipe\\cloak-confirm-test-' + crypto.randomBytes(6).toString('hex');
  const server = net.createServer((sock) => {
    let buf = '';
    sock.on('data', (d) => {
      buf += String(d);
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, i); buf = buf.slice(i + 1);
        let msg; try { msg = JSON.parse(line); } catch { continue; }
        if (msg.hello) { sock.write(JSON.stringify({ ready: true }) + '\n'); }
        else if (msg.id === 1) { sock.write(JSON.stringify({ id: 1, result: reply }) + '\n'); }
      }
    });
    sock.on('error', () => {});
  });
  t.after(() => { try { server.close(); } catch {} });
  return new Promise((resolve) => server.listen(pipe, () => resolve(pipe)));
}

function vaultOn(pipe) {
  const vault = new ShieldVault(makeTempDir('confirm-unwrap-'), { storeOptions: { preferWeak: true } });
  vault.client = { pipeName: pipe, token: 'shield-token' };
  return vault;
}

test('startSystemConfirm resolves the route body so the broker reads approved=true', async (t) => {
  const pipe = await fakeService(t, { status: 200, body: { ok: true, approved: true } });
  const r = await vaultOn(pipe).startSystemConfirm(CRED, GRANT, 'dark');
  assert.equal(r.approved, true, 'the broker reads r.approved directly - it must be the body, not the {status,body} wrapper');
});

test('startSystemConfirm surfaces a denied card as approved=false', async (t) => {
  const pipe = await fakeService(t, { status: 200, body: { ok: true, approved: false } });
  const r = await vaultOn(pipe).startSystemConfirm(CRED, GRANT, 'dark');
  assert.equal(r.approved, false);
});

test('startSystemConfirm rejects a non-200 route reply instead of reading undefined', async (t) => {
  const pipe = await fakeService(t, { status: 503, body: { error: 'attest_unavailable' } });
  await assert.rejects(() => vaultOn(pipe).startSystemConfirm(CRED, GRANT, 'dark'), /attest_unavailable/);
});
}

// ---- encDurableWrite.test.js ----
{
// WP8e (finding 10, F04-3): the enc-chromium write paths (encWriteProviders tmp write + bare
// rename, encRollbackFile direct write) left the bytes in the page cache: a power cut before
// the rename can leave a truncated providers file the app then opens. Both now use the
// same-layer durable idiom (writeDurableSync + fsyncDir, appInventory.js:110-127). The pin is
// behavioral through the fs seam: the data tmp is written and FSYNCED before the rename, the
// directory is fsynced after it, and the live file verifies on re-read.

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const {
  setBackupKeyProvider, encChromiumEncrypt, encChromiumDecrypt, encWriteProviders, encRollbackFile, wrapBackup,
} = require('../../src/cloak-core/appInventory');

const SYNTH_KEY = crypto.randomBytes(32);
setBackupKeyProvider(() => 'b'.repeat(32));
test.after(() => setBackupKeyProvider(null));

// fs spy: record open/fsync/rename so the test can see the durable sequence with no production
// seam to add. the suite runs serially, so the global patch is scoped to one test at a time.
function spyFs(t) {
  const opened = new Map(); // fd -> path
  const fsynced = [];       // paths fsynced, in order
  const renames = [];       // {from, to}
  const realOpen = fs.openSync;
  const realFsync = fs.fsyncSync;
  const realRename = fs.renameSync;
  fs.openSync = function (p, ...rest) {
    const fd = realOpen.call(fs, p, ...rest);
    if (typeof p === 'string') opened.set(fd, p);
    return fd;
  };
  fs.fsyncSync = function (fd) { fsynced.push(opened.get(fd) || `<fd ${fd}>`); return realFsync.call(fs, fd); };
  fs.renameSync = function (a, b) { renames.push({ from: a, to: b }); return realRename.call(fs, a, b); };
  t.after(() => {
    fs.openSync = realOpen;
    fs.fsyncSync = realFsync;
    fs.renameSync = realRename;
  });
  return { fsynced, renames };
}

function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-enc-dur-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'third-party-providers.enc');
  return { dir, file };
}

function providers(credential) {
  return [{
    id: 'p1', providerId: 'custom-x', name: 'X', baseUrl: 'https://api.example.com/v1',
    protocol: 'openai-responses', endpoints: [], credential, models: [],
  }];
}

test('encWriteProviders: the data tmp is fsynced before the rename, the dir after; the file verifies on re-read', (t) => {
  const { dir, file } = fixture(t);
  fs.writeFileSync(file, encChromiumEncrypt({ version: 1, providers: providers('sk-synth-before') }, SYNTH_KEY));

  const spy = spyFs(t);
  const res = encWriteProviders(file, SYNTH_KEY, (p) => {
    p.providers[0].credential = 'sk-synth-after-9876543210';
    return p;
  });
  assert.equal(res.ok, true, res.error || 'write ok');

  const moved = spy.renames.find(r => r.to === file && r.from.includes('.cloaktmp-'));
  assert.ok(moved, 'the cloaktmp file was renamed onto the live file (write, fsync, rename)');
  const tmpFsync = spy.fsynced.indexOf(moved.from);
  assert.ok(tmpFsync !== -1, 'the data tmp write was FSYNCED (F04-3 durable idiom)');
  const dirFsync = spy.fsynced.indexOf(dir);
  assert.ok(dirFsync !== -1, 'the containing directory was fsynced');
  assert.ok(tmpFsync < dirFsync, 'file fsync runs before the dir fsync (write, rename, fsync dir)');

  const after = encChromiumDecrypt(fs.readFileSync(file), SYNTH_KEY);
  assert.equal(after.providers[0].credential, 'sk-synth-after-9876543210', 'the live file verifies on re-read');
});

test('encRollbackFile: the restore write is durable (fsync on file and dir) and verifies on re-read', (t) => {
  const { dir, file } = fixture(t);
  const original = encChromiumEncrypt({ version: 1, providers: providers('sk-synth-original') }, SYNTH_KEY);
  const backupPath = path.join(dir, 'third-party-providers.enc.cloakbak-test');
  fs.writeFileSync(backupPath, wrapBackup(original.toString('base64'), file));
  fs.writeFileSync(file, encChromiumEncrypt({ version: 1, providers: providers('sk-synth-mutated') }, SYNTH_KEY));

  const spy = spyFs(t);
  assert.equal(encRollbackFile(backupPath, file), true, 'the restore lands');
  assert.ok(spy.fsynced.includes(file), 'the restored file was FSYNCED (F04-3 durable idiom)');
  assert.ok(spy.fsynced.includes(dir), 'the containing directory was fsynced');

  const after = encChromiumDecrypt(fs.readFileSync(file), SYNTH_KEY);
  assert.equal(after.providers[0].credential, 'sk-synth-original', 'the backup bytes verify on re-read');
});
}

// ---- filelock.test.js ----
{
/**
 * The vault's cross-process lock (audit 2026-11-11 / 2026-11-12):
 *   - M11: a stale lock is only taken over when its holder is REALLY gone. A holder that is
 *     merely slow (a DPAPI spawn, an AV scan) used to lose its lock here — and with it the
 *     mutual exclusion of the vault (two writers, a lost update).
 *   - M10: the store's secret limit covers what the detector can find (a PEM private key
 *     block of up to 16000 characters was DETECTED but could never be vaulted).
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { withFileLock, processAlive, processStartTime, readLock, lockOwnerPid } = require('../../src/cloak-core/filelock');
const { SecretStore, MAX_SECRET_CHARS } = require('../../src/cloak-core/store');
const { detectSecrets } = require('../../src/cloak-core/detector');

function tmpDir(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-filelock-'));
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* temp */ } });
  return dir;
}

test('filelock M11: a stale lock is taken over only when its holder is really gone', (t) => {
  const dir = tmpDir(t);
  const lockPath = path.join(dir, 'vault.lock');
  const stale = new Date(Date.now() - 60_000); // older than any stale threshold

  // (a) The holder CRASHED (its pid is gone): the lock may be taken over.
  fs.writeFileSync(lockPath, '999999');
  fs.utimesSync(lockPath, stale, stale);
  const ran = withFileLock(lockPath, () => 'ok', { waitMs: 500, staleMs: 1000 });
  assert.equal(ran, 'ok', "a dead holder's lock is taken over");
  assert.equal(fs.existsSync(lockPath), false, 'the lock is released again');

  // (b) The holder is ALIVE but slow: the lock is NEVER taken over — the waiter fails
  // closed with lock-timeout instead of writing at the same time.
  fs.writeFileSync(lockPath, String(process.pid));
  fs.utimesSync(lockPath, stale, stale);
  assert.throws(() => withFileLock(lockPath, () => 'ok', { waitMs: 250, staleMs: 1000 }),
    /lock-timeout/, 'a live holder keeps its lock — the waiter gives up instead of writing');
  assert.ok(fs.existsSync(lockPath), "the live holder's lock file was NOT deleted");
  fs.rmSync(lockPath, { force: true });
});

test('filelock: a live holder keeps its token-format lock past the stale threshold', (t) => {
  const dir = tmpDir(t);
  const lockPath = path.join(dir, 'live.lock');
  const stale = new Date(Date.now() - 60_000);

  // A different token and a stale stamp are NOT proof the holder died. Reclaiming here would
  // hand two writers the same vault critical section (the M11 lost-update bug).
  fs.writeFileSync(lockPath, `${process.pid}:another-holder-token`);
  fs.utimesSync(lockPath, stale, stale);
  assert.throws(() => withFileLock(lockPath, () => 'ok', { waitMs: 250, staleMs: 1000 }),
    /lock-timeout/, 'a live pid keeps the lock despite a stale stamp and a different token');
  assert.ok(fs.existsSync(lockPath), 'the live holder\'s lock file was NOT deleted');
  fs.rmSync(lockPath, { force: true });
});

test('filelock: the lock records its owner, and a live process is recognised as alive', (t) => {
  const dir = tmpDir(t);
  const lockPath = path.join(dir, 'owned.lock');
  withFileLock(lockPath, () => {
    assert.equal(lockOwnerPid(lockPath), process.pid, 'the lock records the holder pid');
    assert.equal(processAlive(process.pid), true, 'this process is alive');
    assert.equal(processAlive(999999), false, 'a pid that does not exist is not alive');
  });
  assert.equal(fs.existsSync(lockPath), false, 'the lock is released');
});

test('filelock: the mutation runs under the lock and the lock is released afterwards', (t) => {
  const dir = tmpDir(t);
  const lockPath = path.join(dir, 'mut.lock');
  const seen = [];
  withFileLock(lockPath, () => { seen.push(fs.existsSync(lockPath)); });
  assert.deepEqual(seen, [true], 'the lock file exists while the mutation runs');
  assert.equal(fs.existsSync(lockPath), false, 'and is gone afterwards');
});

test('filelock M1: the parser reads pid, token and start time, and legacy forms still work', (t) => {
  const dir = tmpDir(t);
  const p = path.join(dir, 'parse.lock');
  const now = '2026-11-22T10:00:00.0000000Z';
  fs.writeFileSync(p, `${process.pid}:holder:${now}`);
  assert.deepEqual(readLock(p), { pid: process.pid, token: 'holder', startTime: now });
  fs.writeFileSync(p, `${process.pid}:holder`);
  assert.deepEqual(readLock(p), { pid: process.pid, token: 'holder', startTime: null });
  fs.writeFileSync(p, String(process.pid));
  assert.deepEqual(readLock(p), { pid: process.pid, token: null, startTime: null });
});

test('filelock M1: a reused pid is reclaimed only when its start time differs (no live holder)', (t) => {
  const dir = tmpDir(t);
  const lockPath = path.join(dir, 'reuse.lock');
  const stale = new Date(Date.now() - 60_000);
  const now = '2026-11-22T10:00:00.0000000Z';
  const old = '2026-11-21T09:00:00.0000000Z';

  // The recorded pid is ALIVE but its start time changed: the OS reused the pid after the
  // original holder crashed. The stale lock must be reclaimed so writers are not blocked.
  fs.writeFileSync(lockPath, `${process.pid}:holder:${old}`);
  fs.utimesSync(lockPath, stale, stale);
  const ran = withFileLock(lockPath, () => 'ok', { waitMs: 500, staleMs: 1000, resolveStartTime: () => now });
  assert.equal(ran, 'ok', "a reused pid's stale lock is reclaimed");

  // Same pid, SAME start time: that IS the live holder. Never reclaim, however stale.
  fs.writeFileSync(lockPath, `${process.pid}:holder:${now}`);
  fs.utimesSync(lockPath, stale, stale);
  assert.throws(() => withFileLock(lockPath, () => 'ok', { waitMs: 250, staleMs: 1000, resolveStartTime: () => now }),
    /lock-timeout/, 'a matching start time keeps the live holder\'s lock');
  assert.ok(fs.existsSync(lockPath), "the live holder's lock file was NOT deleted");
  fs.rmSync(lockPath, { force: true });
});

test('filelock M1: a failed start-time resolution never reclaims a live holder', (t) => {
  const dir = tmpDir(t);
  const lockPath = path.join(dir, 'unresolved.lock');
  const stale = new Date(Date.now() - 60_000);
  fs.writeFileSync(lockPath, `${process.pid}:holder:2026-11-21T09:00:00.0000000Z`);
  fs.utimesSync(lockPath, stale, stale);
  for (const resolveStartTime of [() => null, () => { throw new Error('CIM query failed'); }]) {
    assert.throws(() => withFileLock(lockPath, () => 'ok', { waitMs: 200, staleMs: 1000, resolveStartTime }),
      /lock-timeout/, 'unresolved start time keeps the lock');
    assert.ok(fs.existsSync(lockPath), 'the lock file survives an unresolved start time');
  }
  fs.rmSync(lockPath, { force: true });
});

test('filelock M1: the OS start-time lookup is fault tolerant', (t) => {
  const value = processStartTime(process.pid);
  assert.ok(value === null || /^\d{4}-\d{2}-\d{2}T/.test(value), 'returns null or an ISO start time');
});

test('store M10: a PEM-sized secret can be vaulted (the detector finds up to 16000 chars)', (t) => {
  const dir = tmpDir(t);
  const store = new SecretStore(dir, { preferWeak: true });
  const pem = '-----BEGIN PRIVATE KEY-----\n' + 'A'.repeat(8000) + '\n-----END PRIVATE KEY-----';
  assert.ok(pem.length > 4096, 'the sample is longer than the old 4096 limit');
  assert.ok(detectSecrets(pem).length >= 1, 'the detector finds it');
  store.put('cred_pem', pem); // must NOT throw 'secret-too-long'
  assert.equal(store.get('cred_pem'), pem, 'the big secret round-trips');
  assert.ok(MAX_SECRET_CHARS >= 16000, 'the store limit covers the detector range');
});

test('store M10: beyond the limit the store still refuses', (t) => {
  const dir = tmpDir(t);
  const store = new SecretStore(dir, { preferWeak: true });
  assert.throws(() => store.put('cred_x', 'x'.repeat(MAX_SECRET_CHARS + 1)), /secret-too-long/);
});
}

// ---- cloakPaths.test.js ----
{
/**
 * The two absolute Windows deployment paths must be overridable (a non-C: install) while the
 * shipped defaults stay byte-identical. Both language resolvers and every script that consumes
 * them are covered here.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { resolveCloakPaths, CANONICAL_VAULT_ROOT, CANONICAL_VAULT_DIR, isValidVaultDir } = require('../../bin/cloak-args');

const root = path.resolve(__dirname, '..', '..');

test('M3: JS defaults are the exact shipped Windows paths', () => {
  assert.deepEqual(resolveCloakPaths({}), {
    runtimeDir: 'C:\\ProgramData\\CloakRuntime',
    vaultDir: 'C:\\ProgramData\\Cloak\\vault',
  });
  assert.equal(CANONICAL_VAULT_ROOT, 'c:\\programdata\\cloak');
  assert.equal(CANONICAL_VAULT_DIR, 'c:\\programdata\\cloak\\vault');
  assert.equal(isValidVaultDir('C:\\ProgramData\\Cloak\\vault'), true);
});

test('M3: a JS env override moves both paths', () => {
  assert.deepEqual(resolveCloakPaths({ CLOAK_RUNTIME_DIR: 'D:\\CloakRuntime', CLOAK_VAULT_DIR: 'D:\\Cloak\\vault' }), {
    runtimeDir: 'D:\\CloakRuntime',
    vaultDir: 'D:\\Cloak\\vault',
  });
  assert.equal(resolveCloakPaths({ CLOAK_VAULT_DIR: '' }).vaultDir, 'C:\\ProgramData\\Cloak\\vault', 'an empty override keeps the default');
});

test('M3: every PowerShell caller uses the shared resolver', () => {
  for (const file of ['scripts/restart-shield.ps1', 'scripts/setup-isolation.ps1', 'scripts/register-service-task.ps1']) {
    assert.match(fs.readFileSync(path.join(root, file), 'utf8'), /cloak-paths\.ps1/, file);
  }
});

test('M3: the PowerShell resolver honours overrides and keeps the default', { skip: process.platform !== 'win32' && 'Windows-only' }, () => {
  const helper = path.join(root, 'scripts', 'cloak-paths.ps1').replace(/'/g, "''");
  const script = `. '${helper}'; "$(Get-CloakRuntimeDir)|$(Get-CloakVaultDir)"`;
  const run = (overrides) => {
    const env = { ...process.env };
    delete env.CLOAK_RUNTIME_DIR;
    delete env.CLOAK_VAULT_DIR;
    Object.assign(env, overrides);
    const res = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand',
      Buffer.from(script, 'utf16le').toString('base64')], { encoding: 'utf8', windowsHide: true, timeout: 30000, env });
    assert.equal(res.status, 0, res.stderr || res.error);
    return res.stdout.trim().split('|');
  };
  assert.deepEqual(run({}), ['C:\\ProgramData\\CloakRuntime', 'C:\\ProgramData\\Cloak\\vault']);
  assert.deepEqual(run({ CLOAK_RUNTIME_DIR: 'D:\\CloakRuntime', CLOAK_VAULT_DIR: 'D:\\Cloak\\vault' }),
    ['D:\\CloakRuntime', 'D:\\Cloak\\vault']);
});
}

// ---- identity.test.js ----
{
/** security-v2: the kernel-verified identity layer and the
 *  stun board. Unit level: the netstat table parser, the caller-side lookup key, the
 *  strike escalation ladder and the image-level stun. The Windows gate is exercised
 *  end-to-end in test/integration/identityEnforce.test.js. */

const test = require('node:test');
const assert = require('node:assert');
const { createIdentity, parseNetstat, normAddr } = require('../../src/service/identity');

const TABLE = [
  '',
  'Active Connections',
  '',
  '  Proto  Local Address          Foreign Address        State           PID',
  '  TCP    127.0.0.1:8787         127.0.0.1:0            LISTENING       500',
  '  TCP    127.0.0.1:8787         127.0.0.1:52341        ESTABLISHED     500',
  '  TCP    127.0.0.1:52341        127.0.0.1:8787         ESTABLISHED     4242',
  '  TCP    [::1]:8787             [::]:0                 LISTENING       500',
  '  UDP    127.0.0.1:5353         *:*                                    700',
].join('\r\n');

test('identity: the netstat table parses both directions of a loopback pair', () => {
  const map = parseNetstat(TABLE);
  assert.equal(map.get('127.0.0.1:8787|127.0.0.1:52341'), 500, 'the service side of the pair');
  assert.equal(map.get('127.0.0.1:52341|127.0.0.1:8787'), 4242, 'the CALLER side — the key the gate resolves');
  assert.equal(map.get('::1:8787|:::0'), 500, 'bracketed IPv6 normalizes');
  assert.equal(map.get('127.0.0.1:5353|*:*'), undefined, 'UDP rows are skipped — the gate judges TCP callers');
});

test('identity: normAddr strips brackets and lowercases', () => {
  assert.equal(normAddr('[::1]:8787'), '::1:8787');
  assert.equal(normAddr('127.0.0.1:8787'), '127.0.0.1:8787');
});

test('identity: resolve classifies self / shield / unknown from the injected table', async () => {
  const calls = [];
  const identity = createIdentity({
    mode: 'enforce',
    netstat: (ra, rp, la, lp) => { calls.push([ra, rp, la, lp]); return TABLE; },
    readImage: async (pid) => (pid === 4242 ? 'C:\\tools\\agent.exe' : 'C:\\Program Files\\nodejs\\node.exe'),
    shieldPid: () => 4242,
  });
  // The mint's shape: withImage — the rare high-stakes caller pays the image lookup.
  const caller = await identity.resolve('127.0.0.1', 52341, '127.0.0.1', 8787, { fresh: true, withImage: true });
  assert.equal(caller.pid, 4242, 'the caller side resolves to the owning PID');
  assert.equal(caller.class, 'shield', 'the pid the shield.pid lock names classifies as shield');
  assert.equal(caller.image, 'C:\\tools\\agent.exe');
  assert.deepEqual(calls[0], ['127.0.0.1', 52341, '127.0.0.1', 8787], 'the lookup context rides to the injectable');
});

test('identity: a table miss is an honest unknown, never a guess', async () => {
  const identity = createIdentity({
    netstat: () => TABLE,
    shieldPid: () => 4242,
  });
  const miss = await identity.resolve('127.0.0.1', 9999, '127.0.0.1', 8787);
  assert.equal(miss.pid, null);
  assert.equal(miss.class, 'unknown');
});

test('identity: the strike ladder escalates 5s -> 30s -> 5min and stuns the image at 3', () => {
  let t = 1000000;
  const identity = createIdentity({ mode: 'enforce', now: () => t, netstat: () => '', readImage: async () => null });
  const s1 = identity.strike(4242, 'C:\\tools\\agent.exe', 'probe');
  assert.equal(s1.count, 1);
  assert.equal(identity.isStunned(4242, 'C:\\tools\\agent.exe').stunned, true);
  assert.equal(identity.isStunned(4242, 'C:\\tools\\agent.exe').until, 1000000 + 5000, 'strike 1 stuns 5 s');
  assert.equal(identity.isStunned(9999, 'C:\\tools\\other.exe').stunned, false, 'a different pid is not touched');

  t += 6000; // past the 5 s window
  assert.equal(identity.isStunned(4242, 'C:\\tools\\agent.exe').stunned, false, 'the stun expires');
  identity.strike(4242, 'C:\\tools\\agent.exe', 'probe');
  assert.equal(identity.isStunned(4242, 'C:\\tools\\agent.exe').until, 1006000 + 30000, 'strike 2 stuns 30 s');

  t += 31000;
  identity.strike(4242, 'C:\\tools\\agent.exe', 'probe');
  const third = identity.isStunned(4242, 'C:\\tools\\agent.exe');
  assert.equal(third.until, 1037000 + 300000, 'strike 3 stuns 5 min');
  // The IMAGE is stunned from the third strike: a respawn under a fresh PID is still cut.
  assert.equal(identity.isStunned(7777, 'C:\\tools\\agent.exe').stunned, true, 'the image-level stun reaches a respawned PID');
  assert.equal(identity.isStunned(7777, 'C:\\tools\\other.exe').stunned, false, 'other images are untouched');
});

test('identity: non-Windows resolves to an inert unknown (nothing breaks, nothing stuns)', async () => {
  const identity = createIdentity({ mode: 'enforce', netstat: () => '', readImage: async () => null });
  const id = await identity.resolve('127.0.0.1', 52341, '127.0.0.1', 8787);
  assert.equal(id.platform, process.platform === 'win32' ? 'win32' : 'unsupported');
  assert.equal(identity.isStunned(1, 'x').stunned, false);
});

test('identity: expired cache and strike entries are pruned, live ones kept', () => {
  let t = 1_000_000;
  const identity = createIdentity({ mode: 'enforce', now: () => t, netstat: () => '', readImage: async () => null });
  const { imageCache, roleCache, pidStrikes, imageStrikes } = identity._test;
  imageCache.set(111, { image: 'a.exe', at: t - 61000 }); // past the 60 s image TTL
  imageCache.set(222, { image: 'b.exe', at: t - 1000 });
  roleCache.set(111, { role: null, at: t - 31000 });      // past the 30 s role TTL
  roleCache.set(222, { role: null, at: t - 1000 });
  pidStrikes.set(333, { count: 2, until: t - 11 * 60 * 1000, reason: 'x', image: 'c.exe' });
  pidStrikes.set(444, { count: 1, until: t + 5000, reason: 'x', image: 'd.exe' });
  imageStrikes.set('c.exe', { count: 3, until: t - 11 * 60 * 1000, reason: 'x' });

  identity.isStunned(555, null); // any gate check sweeps first

  assert.equal(imageCache.has(111), false, 'an image older than its TTL is dropped');
  assert.equal(imageCache.has(222), true, 'a fresh image stays');
  assert.equal(roleCache.has(111), false, 'a role older than its TTL is dropped');
  assert.equal(roleCache.has(222), true, 'a fresh role stays');
  assert.equal(pidStrikes.has(333), false, 'a long-expired pid strike is dropped');
  assert.equal(pidStrikes.has(444), true, 'a live stun stays');
  assert.equal(imageStrikes.has('c.exe'), false, 'a long-expired image strike is dropped');
});
}

// ---- identityKernel.test.js ----
{
/** Audit fix 2026-11-20, identity-layer P2 batch:
 *  #20 the spawned binaries are ABSOLUTE paths (a caller-controlled CWD/PATH could shadow
 *      netstat/powershell and forge the kernel answers),
 *  #21 an image-level stun cuts at the gate even though the image fills asynchronously —
 *      a cached image applies immediately, an uncached one re-checks late and cuts,
 *  #22 a pid strike is confirmed to the IMAGE that earned it: a reused PID inside the stun
 *      window is no longer destroyed for its predecessor's offense. */

const test = require('node:test');
const assert = require('node:assert');
const { createIdentity, POWERSHELL, NETSTAT } = require('../../src/service/identity');
const path = require('node:path');

const TABLE_FOR = (pid) => (ra, rp, la, lp) =>
  `  TCP    ${ra}:${rp}         ${la}:${lp}        ESTABLISHED     ${pid}\r\n`;

function fakeSocket(port) {
  return {
    remoteAddress: '127.0.0.1',
    remotePort: port,
    localAddress: '127.0.0.1',
    localPort: 8787,
    destroyed: false,
    destroy() { this.destroyed = true; },
  };
}

test('identity binaries resolve to absolute System32 paths, never PATH/CWD lookups', () => {
  for (const [name, p] of [['powershell', POWERSHELL], ['netstat', NETSTAT]]) {
    assert.ok(path.isAbsolute(p), `${name} spawns by absolute path (${p})`);
    assert.ok(/System32/i.test(p), `${name} resolves inside System32`);
    assert.equal(path.basename(p).toLowerCase(), `${name}.exe`, `${name} basename`);
  }
});

test('netstat LISTENING rows parse the broker owner (ESTABLISHED rows are ignored)', () => {
  const { parseListening } = require('../../src/service/identity');
  const table =
    '  TCP    127.0.0.1:8788         0.0.0.0:0              LISTENING       8132\r\n' +
    '  TCP    127.0.0.1:50000        127.0.0.1:8787        ESTABLISHED     9999\r\n' +
    '  TCP    [::]:8788             [::]:0                 LISTENING       8132\r\n' +
    '  TCP    0.0.0.0:9000          0.0.0.0:0              LISTENING       777\r\n';
  const m = parseListening(table);
  assert.equal(m.get(8788), 8132);
  assert.equal(m.get(9000), 777);
  assert.equal(m.has(50000), false, 'an ESTABLISHED row is not a listener');
  assert.equal(m.size, 2);
});

test('resolve carries the broker owner PID from the same netstat snapshot', async () => {
  const identity = createIdentity({
    brokerPort: 8788,
    netstat: (ra, rp, la, lp) =>
      `  TCP    ${ra}:${rp}         ${la}:${lp}        ESTABLISHED     4242\r\n` +
      `  TCP    127.0.0.1:8788     0.0.0.0:0              LISTENING       777\r\n`,
    readImage: async () => null,
    shieldPid: () => null,
  });
  const id = await identity.resolve('127.0.0.1', 40010, '127.0.0.1', 8787, { fresh: true });
  assert.equal(id.pid, 4242);
  assert.equal(id.brokerPid, 777, 'the broker owner comes from the same table as the caller');
});

// The image stun (IMAGE_STUN_AT=3) is earned when ONE pid accumulates three strikes. The
// gate tests below gate a DIFFERENT pid with the SAME image, isolating the image-level
// strike path from any pid strike.
function imageStrikeOnly(identity, pid, image) {
  identity.strike(pid, image, 'probe');
  identity.strike(pid, image, 'probe');
  identity.strike(pid, image, 'probe');
}

test('gate: a cached image-stunned owner is cut at the gate immediately', async () => {
  const EVIL = 'C:\\tools\\evil.exe';
  const identity = createIdentity({
    mode: 'enforce',
    netstat: TABLE_FOR(555),
    readImage: async () => EVIL,
    shieldPid: () => null,
  });
  imageStrikeOnly(identity, 700, EVIL);
  // Warm the image cache the way earlier traffic would have.
  const id = await identity.resolve('127.0.0.1', 40000, '127.0.0.1', 8787, { fresh: true, withImage: true });
  assert.equal(id.image, EVIL);

  const sock = fakeSocket(40001);
  await identity.gateConnection(sock);
  assert.equal(sock.destroyed, true, 'the image-level stun cuts the connection at the gate');
});

test('gate: an UNCACHED image-stunned owner is cut once the image settles (late re-check)', async () => {
  const EVIL = 'C:\\tools\\slow-evil.exe';
  let resolveImage;
  const identity = createIdentity({
    mode: 'enforce',
    netstat: TABLE_FOR(556),
    // The PowerShell image lookup costs seconds and must never hold the gate: it lands
    // AFTER the gate decision, and the stun still fires.
    readImage: () => new Promise((r) => { setTimeout(() => resolveImage(EVIL), 30); resolveImage = r; }),
    shieldPid: () => null,
  });
  imageStrikeOnly(identity, 700, EVIL);

  const sock = fakeSocket(40002);
  const gate = identity.gateConnection(sock);
  const id = await sock._identityReady;
  assert.ok(id && id.pid === 556, 'the identity settles without waiting for the image');
  assert.equal(id.image, null, 'the gate decision ran with the image still in flight');
  assert.equal(sock.destroyed, false, 'an unset image does not cut by itself');
  await gate;
  await new Promise((r) => setTimeout(r, 80)); // let the late re-check land
  assert.equal(sock.destroyed, true, 'the image-level stun cuts once the image settles');
});

test('gate: an unstunned image never cuts', async () => {
  const identity = createIdentity({
    mode: 'enforce',
    netstat: TABLE_FOR(557),
    readImage: async () => 'C:\\tools\\innocent.exe',
    shieldPid: () => null,
  });
  const sock = fakeSocket(40003);
  await identity.gateConnection(sock);
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(sock.destroyed, false, 'an innocent process keeps its socket');
});

test('pid strikes are image-confirmed: a reused pid escapes its predecessor\'s strike', () => {
  const identity = createIdentity({ mode: 'enforce', netstat: () => '', readImage: async () => null });
  identity.strike(777, 'C:\\a\\old.exe', 'probe');

  assert.equal(identity.isStunned(777, 'C:\\a\\old.exe').stunned, true, 'the struck image is still stunned');
  assert.equal(identity.isStunned(777, null).stunned, true, 'an unknown image stays conservative');
  assert.equal(identity.isStunned(777, 'C:\\b\\new.exe').stunned, false, 'a DIFFERENT image owning the pid is not struck');
  assert.equal(identity.isStunned(777, 'C:\\a\\old.exe').stunned, false, 'the transferable strike was cleared with the reuse');
});

// A1-R follow-up (owner, 2026-11-29). The pin described the Shield at boot; the Shield is then
// restarted outside the service (the update, the logon task, Quit + Start from the tray) and the
// replacement was a stranger to every gate for the rest of the boot - `pipe-peer-not-shield
// pinned:23708 claimed:28704` - so the dashboard's update button queued a command the Shield
// never received and nothing happened at all. The pin now follows a replacement, but only when
// the pinned process is GONE and the kernel says the new socket owner is shield.js.
function reconcileFixture({ pinnedPid, alive, ownerPid, cmdline, image }) {
  return createIdentity({
    brokerPort: 8788,
    netstat: async () => (ownerPid
      ? `  TCP    127.0.0.1:8788     0.0.0.0:0              LISTENING       ${ownerPid}\r\n`
      : ''),
    readImage: async () => null,
    shieldPid: () => pinnedPid,
    pidAlive: () => alive,
    processRole: async () => ({ cmdline, image }),
    onEvent: () => {},
  });
}

test('pin reconcile: a LIVE pinned Shield is never displaced by whoever holds the port', async () => {
  const identity = reconcileFixture({ pinnedPid: 23708, alive: true, ownerPid: 9999, cmdline: '"C:\\Program Files\\nodejs\\node.exe"  "D:\\app\\bin\\cloak.js" shield', image: 'node.exe' });
  await identity.awaitPin();   // let the constructor's boot read settle first
  identity.pinBrokerOwner(23708, 'boot');
  const pin = await identity.reconcileBrokerPin();
  assert.equal(pin.pid, 23708, 'probe-12 still holds: the boot pin is the answer while it lives');
});

test('pin reconcile: a DEAD pin follows the Shield that replaced it', async () => {
  const identity = reconcileFixture({ pinnedPid: 23708, alive: false, ownerPid: 28704, cmdline: '"C:\\Program Files\\nodejs\\node.exe"  "D:\\app\\bin\\cloak.js" shield', image: 'node.exe' });
  await identity.awaitPin();   // let the constructor's boot read settle first
  identity.pinBrokerOwner(23708, 'boot');
  const pin = await identity.reconcileBrokerPin();
  assert.equal(pin.pid, 28704, 'the Shield restarted outside the service is pinned again');
  assert.equal(identity.brokerPin().source, 'owner-restart');
});

test('pin reconcile: a DEAD pin is not replaced by a process that is not the Shield', async () => {
  const identity = reconcileFixture({ pinnedPid: 23708, alive: false, ownerPid: 1234, cmdline: '"C:\\tools\\thief.exe" --port 8788', image: 'thief.exe' });
  await identity.awaitPin();   // let the constructor's boot read settle first
  identity.pinBrokerOwner(23708, 'boot');
  const pin = await identity.reconcileBrokerPin();
  assert.equal(pin.pid, 23708, 'a squatter taking the freed port does not become the Shield');
});

test('pin reconcile: no owner on the port leaves the pin alone (fails closed, no invention)', async () => {
  const identity = reconcileFixture({ pinnedPid: 23708, alive: false, ownerPid: null, cmdline: '', image: '' });
  await identity.awaitPin();   // let the constructor's boot read settle first
  identity.pinBrokerOwner(23708, 'boot');
  const pin = await identity.reconcileBrokerPin();
  assert.equal(pin.pid, 23708);
});

test('the Shield predicate matches a real install, not the module path', () => {
  const identity = createIdentity({ netstat: () => '' });
  // Exactly what the running Shield carries: node + ...in\cloak.js + the `shield` argument.
  assert.equal(identity.isShieldProcess({ cmdline: '"C:' + String.fromCharCode(92) + 'nvm' + String.fromCharCode(92) + 'node.exe"  "D:' + String.fromCharCode(92) + 'app' + String.fromCharCode(92) + 'bin' + String.fromCharCode(92) + 'cloak.js" shield', image: 'node.exe' }), true);
  // The entry point WITHOUT the shield argument is a different Cloak process.
  assert.equal(identity.isShieldProcess({ cmdline: 'node.exe "D:' + String.fromCharCode(92) + 'app' + String.fromCharCode(92) + 'bin' + String.fromCharCode(92) + 'cloak.js" composer', image: 'node.exe' }), false);
  assert.equal(identity.isShieldProcess({ cmdline: 'notepad.exe', image: 'notepad.exe' }), false);
});
}

// ---- filelock: the OS start-time query runs once per wait, not per retry ----
{
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { withFileLock } = require('../../src/cloak-core/filelock');

test('filelock: the holder start time is resolved once per wait, not per 15 ms retry', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-lock-memo-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const lockPath = path.join(dir, 'x.lock');
  fs.writeFileSync(lockPath, `${process.pid}:tok:START`);
  const old = new Date(Date.now() - 60000);
  fs.utimesSync(lockPath, old, old); // stale stamp, live holder
  let calls = 0;
  const resolveStartTime = () => { calls++; return 'START'; }; // same start: never reclaimable
  assert.throws(() => withFileLock(lockPath, () => {}, { waitMs: 120, staleMs: 50, resolveStartTime }), /lock-timeout/);
  assert.ok(calls <= 2, `the OS query runs once per wait (got ${calls})`);
});
}

{
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { createApprovals } = require('../../src/service/shield/approvals');

test('approval: cancellation is scoped, drops unused grants and ignores delayed acknowledgements', () => {
  const queue = new Set();
  const approvals = createApprovals((_, cmd) => queue.add(cmd.reqId), id => queue.delete(id));
  const ask = scope => approvals.issue('operation', { key: 'shared' }, 'Test', 'page', scope);
  const use = scope => approvals.consume('operation', { key: 'shared' }, scope);
  const first = ask('one');
  const sibling = ask('two');
  approvals.answer(first, true);
  const second = ask('one');
  approvals.cancel('one');
  assert.deepEqual([...queue], [sibling]);
  assert.equal(approvals.answer(second, true), null);
  assert.equal(use('one'), false);
  approvals.answer(sibling, true);
  assert.equal(use('one'), false);
  assert.equal(use('two'), true);
  assert.equal(use('two'), false);
});

test('approval: unused permission expires, even when no poll happened', () => {
  const approvals = createApprovals(() => {}, () => {});
  const req = approvals.issue('operation', {}, 'Test');
  approvals.answer(req, true);
  const now = Date.now;
  try {
    Date.now = () => now() + 61000;
    assert.equal(approvals.consume('operation', {}), false);
    assert.equal(approvals.state().last.status, 'expired');
  } finally { Date.now = now; }
});
}

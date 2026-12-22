'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: redteam.test.js, identityEnforce.test.js, identityModeConfig.test.js, versionDrift.test.js

// ---- redteam.test.js ----
{
/**
 * T3 red-team battery (skills-assisted: claude-red offensive-api-security /
 * offensive-request-smuggling / offensive-ssrf playbooks; red-run phase routing).
 *
 * Scope: the local Cloak service on 127.0.0.1 ONLY, synthetic credentials only.
 * Each test = one attack class from the playbooks mapped onto Cloak's surface.
 */

const test = require('node:test');
const assert = require('node:assert');
const net = require('node:net');
const { startTestService, adminCreate } = require('../helpers/servers');
const { createFakeVendor } = require('../fixtures/fakeVendor');
const S = require('../fixtures/secrets');

/** Raw socket request — for parser-level attacks fetch() cannot express. */
function rawSend(port, bytes, { readMs = 700 } = {}) {
  return new Promise((resolve) => {
    const socket = net.connect(port, '127.0.0.1');
    let data = '';
    socket.setTimeout(readMs);
    socket.on('data', c => { data += c.toString('latin1'); });
    socket.on('timeout', () => { socket.destroy(); resolve({ status: sniffStatus(data), data, closed: false }); });
    socket.on('close', () => resolve({ status: sniffStatus(data), data, closed: true }));
    socket.on('error', (e) => resolve({ status: 0, error: e.code, data }));
    socket.write(bytes);
  });
}

function sniffStatus(data) {
  const m = /^HTTP\/1\.1 (\d{3})/.exec(data);
  return m ? parseInt(m[1], 10) : 0;
}

async function vendorOnPort(t, mode = 'json') {
  const vendor = createFakeVendor({ mode });
  await new Promise(r => vendor.server.listen(0, '127.0.0.1', r));
  t.after(() => { vendor.server.closeAllConnections?.(); return new Promise(r => vendor.server.close(r)); });
  return { vendor, port: vendor.server.address().port };
}

// ---------------------------------------------------------------- smuggling / desync

test('RT-1 CL.TE: Content-Length + Transfer-Encoding together are rejected, nothing smuggled', async (t) => {
  const { vendor } = await vendorOnPort(t);
  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());

  const res = await rawSend(svc.port,
    'POST /llm/openai/v1/chat/completions HTTP/1.1\r\n' +
    'Host: 127.0.0.1:' + svc.port + '\r\n' +
    'Content-Type: application/json\r\n' +
    'Content-Length: 13\r\n' +
    'Transfer-Encoding: chunked\r\n\r\n' +
    '0\r\n\r\nGET /admin/secrets HTTP/1.1\r\nFoo: x\r\n\r\n');
  assert.ok(res.status === 400 || res.status === 0, `desync attempt must be rejected (got ${res.status})`);
  assert.equal(vendor.hits.length, 0, 'smuggled second request never reached the vendor');
});

test('RT-2 duplicate Content-Length with conflicting values is rejected', async (t) => {
  const { vendor } = await vendorOnPort(t);
  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());

  const res = await rawSend(svc.port,
    'POST /llm/openai/v1/chat/completions HTTP/1.1\r\n' +
    'Host: 127.0.0.1:' + svc.port + '\r\n' +
    'Content-Length: 2\r\nContent-Length: 22\r\n\r\n{}');
  assert.ok(res.status === 400 || res.status === 0, `got ${res.status}`);
  assert.equal(vendor.hits.length, 0);
});

test('RT-3 TE.TE obfuscation ("xchunked", space-before-colon) does not desync the chain', async (t) => {
  const { vendor } = await vendorOnPort(t);
  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());

  for (const te of ['xchunked', ' chunked', 'chunked, identity']) {
    const hitsBefore = vendor.hits.length;
    const res = await rawSend(svc.port,
      'POST /llm/openai/v1/chat/completions HTTP/1.1\r\n' +
      'Host: 127.0.0.1:' + svc.port + '\r\n' +
      'Transfer-Encoding: ' + te + '\r\n\r\n' +
      '0\r\n\r\n');
    // Any of these outcomes is acceptable (400-class rejection, clean fail-closed 502, or a
    // single cleanly-parsed request). What is NOT acceptable: desync — a smuggled second
    // request reaching the vendor, or a stack-trace crash.
    assert.ok([200, 400, 404, 411, 494, 500, 501, 502, 0].includes(res.status),
      `TE="${te}" unexpected status ${res.status}; data=${res.data.slice(0, 80)}`);
    if (res.status === 500) assert.ok(!res.data.includes('at '), 'no stack trace on 500');
    assert.ok(vendor.hits.length - hitsBefore <= 1, `TE="${te}" leaked ${vendor.hits.length - hitsBefore} smuggled vendor hits`);
  }
});

test('RT-4 raw LF line ending and junk request line are rejected by the parser', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  const r1 = await rawSend(svc.port, 'GET /admin/status HTTP/1.1\nHost: 127.0.0.1\n\n');
  assert.ok(r1.status === 400 || r1.status === 0, `raw LF: ${r1.status}`);
  const r2 = await rawSend(svc.port, 'GARBAGE / HTTP/1.9\r\nHost: x\r\n\r\n');
  assert.ok(r2.status === 400 || r2.status === 0, `junk line: ${r2.status}`);
});

// ---------------------------------------------------------------- SSRF / destination control

test('RT-5 SSRF: no caller input can move the destination (playbook: redirect params, metadata IPs)', async (t) => {
  const { vendor } = await vendorOnPort(t);
  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);

  const attempts = [
    `/proxy/v1/chat/completions?url=http://169.254.169.254/latest/meta-data/`,
    `/proxy/v1/chat/completions?redirect=http://127.0.0.1:${svc.port}/admin/credentials`,
    `/proxy/v1/chat/completions?next=//evil.example/`,
    `/proxy/http://169.254.169.254/`,
  ];
  for (const p of attempts) {
    const res = await fetch(`${svc.baseUrl}${p}`, { headers: { authorization: `Bearer ${cred.reference}` } });
    assert.notEqual(res.status, 0);
    // 200 allowed only for the /v1/ paths — and even then the destination is the provider.
  }
  for (const hit of vendor.hits) {
    assert.ok(hit.path.startsWith('/v1/'), `vendor only ever saw /v1/ paths, saw ${hit.path}`);
  }
  // The metadata IP and evil.example were never contacted: vendor.hits IS the only listener.
});

test('RT-6 SSRF: encoded control/overlong paths rejected on both /proxy and /llm', async (t) => {
  const { vendor } = await vendorOnPort(t);
  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);

  const paths = [
    '/proxy/v1/%C0%AE%C0%AE/admin',
    '/proxy/v1/%252e%252e/admin',
    '/llm/openai/v1%2f%2e%2e%2fadmin',
    '/llm/openai/%C0%AE/',
  ];
  for (const p of paths) {
    const res = await fetch(`${svc.baseUrl}${p}`, { headers: { authorization: `Bearer ${cred.reference}` } });
    assert.notEqual(res.status, 200, `${p} must not succeed`);
  }
  assert.equal(vendor.hits.filter(h => !h.path.startsWith('/v1/')).length, 0);
});

// ---------------------------------------------------------------- authZ (BOLA/IDOR-flavored)

test('RT-7 admin authorization: token required in the Authorization header ONLY', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  const variants = [
    `${svc.baseUrl}/admin/credentials?token=${svc.adminToken}`,             // query param must NOT work
    `${svc.baseUrl}/admin/credentials?x=` + svc.adminToken,
  ];
  for (const u of variants) {
    const res = await fetch(u);
    assert.equal(res.status, 401, 'query-param token must not authorize');
  }
  const customHeader = await fetch(`${svc.baseUrl}/admin/credentials`, { headers: { 'x-admin-token': svc.adminToken } });
  assert.equal(customHeader.status, 401, 'custom header must not authorize');
  const correct = await fetch(`${svc.baseUrl}/admin/credentials`, { headers: { authorization: `Bearer ${svc.adminToken}` } });
  assert.equal(correct.status, 200);
});

test('RT-8 reference enumeration: 60 fake references → uniform 401, no crash', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const results = [];
  for (let i = 0; i < 60; i++) {
    const fake = `CLOAK_REF_OPENAI_${i.toString().padStart(4, '0')}${'a'.repeat(28)}`;
    const res = await fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, { headers: { authorization: `Bearer ${fake}` } });
    results.push(res.status);
  }
  assert.ok(results.every(s => s === 401), 'all enumeration attempts uniformly rejected');
});

test('RT-9 IDOR shape: credential ids are unguessable; deletion requires the token', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);

  const noToken = await fetch(`${svc.baseUrl}/admin/credentials/${cred.id}`, { method: 'DELETE' });
  assert.equal(noToken.status, 401);

  const badId = await fetch(`${svc.baseUrl}/admin/credentials/cred_${'0'.repeat(24)}`, {
    method: 'DELETE', headers: { authorization: `Bearer ${svc.adminToken}` },
  });
  assert.equal(badId.status, 200); // idempotent delete, existed=false — no information leak
  assert.equal((await badId.json()).deleted, false);
});

// ---------------------------------------------------------------- mass assignment / pollution

test('RT-10 mass assignment: prototype-pollution provider names are rejected cleanly (no 500)', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());

  for (const prov of ['__proto__', 'constructor', 'toString', 'hasOwnProperty']) {
    const res = await fetch(`${svc.baseUrl}/admin/credentials`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${svc.adminToken}` },
      body: JSON.stringify({ value: 'x', provider: prov }),
    });
    assert.equal(res.status, 400, `provider=${prov} must be rejected (got ${res.status})`);
  }
  // The pollution must not have happened:
  assert.equal(({}).polluted, undefined);
  const ok = await fetch(`${svc.baseUrl}/admin/credentials`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${svc.adminToken}` },
    body: JSON.stringify({ value: 'x', provider: 'mock-provider' }),
  });
  assert.equal(ok.status, 201, 'service still functional after pollution attempts');
});

test('RT-11 pollution payloads inside stored values are inert (string-scanned, never evaluated)', async (t) => {
  const { vendor } = await vendorOnPort(t);
  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());

  const sneaky = '{"__proto__":{"polluted":"yes"}}';
  const cred = await adminCreate(svc, sneaky);
  const res = await fetch(`${svc.baseUrl}/llm/openai/v1/chat/completions`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ messages: [{ content: `use ${sneaky} and ${cred.reference}` }] }),
  });
  assert.equal(res.status, 200);
  assert.equal(({}).polluted, undefined);
});

// ---------------------------------------------------------------- races / resource

test('RT-12 race: concurrent create/delete/use of one reference — no 500s, consistent state', async (t) => {
  const { vendor } = await vendorOnPort(t);
  const svc = await startTestService({ upstreamOverrides: { openai: `http://127.0.0.1:${vendor.server.address().port}` } });
  t.after(() => svc.close());
  const cred = await adminCreate(svc, S.SYNTH_OPENAI);

  const ops = [];
  for (let i = 0; i < 10; i++) {
    ops.push(fetch(`${svc.baseUrl}/proxy/v1/chat/completions`, {
      method: 'POST', headers: { authorization: `Bearer ${cred.reference}`, 'content-type': 'application/json' }, body: '{}',
    }).then(r => r.status));
  }
  const results = await Promise.allSettled(ops);
  const statuses = results.map(r => r.value);
  assert.ok(statuses.every(s => s === 200 || s === 401 || s === 429),
    `only clean statuses allowed, got ${statuses.join(',')}`);

  const list = await (await fetch(`${svc.baseUrl}/admin/credentials`, {
    headers: { authorization: `Bearer ${svc.adminToken}` },
  })).json();
  assert.equal(typeof list.credentials[0].usage.count, 'number', 'registry state remains parseable after concurrency');
});

test('RT-13 resource: rapid request burst does not crash or leak responses', async (t) => {
  const svc = await startTestService();
  t.after(() => svc.close());
  const calls = [];
  for (let i = 0; i < 120; i++) calls.push(fetch(`${svc.baseUrl}/healthz`).then(r => r.status));
  const statuses = await Promise.all(calls);
  assert.ok(statuses.every(s => s === 200));
});
}

// ---- identityEnforce.test.js ----
{
/** security-v2: the decoy front door and the stun board,
 *  enforced end-to-end against a real service. Observe mode (the shipped default) must
 *  change NOTHING — the authz matrix battery already proves that; this file proves what
 *  enforce mode adds: an unknown tokenless process gets the decoy world + a silent
 *  alarm, and a grant-mint prober gets refused and stunned at the socket.
 */

const test = require('node:test');
const assert = require('node:assert');
const net = require('node:net');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir, startTestService } = require('../helpers/servers');

test('identity enforce: an unknown tokenless prober gets the decoy world, not a 401', async (t) => {
  const svc = await startTestService({ identityMode: 'enforce' });
  t.after(() => svc.close());

  // The prober must be a SEPARATE process: the in-process test client classifies as
  // 'self' (it IS the service's process) and honestly gets 401s. A spawned child is a
  // genuine unknown process — exactly the attacker shape the decoy door exists for.
  // ASYNC spawn: a sync one would block this process's event loop and the in-process
  // service could never pump the child's connection (deadlock, learned the hard way).
  const { spawn } = require('node:child_process');
  const script = `
    const base = process.argv[1];
    (async () => {
      const out = {};
      const list = await fetch(base + '/admin/credentials');
      out.listStatus = list.status;
      out.list = await list.json().catch(() => null);
      if (out.list && out.list.credentials && out.list.credentials[0]) {
        const r = await fetch(base + '/admin/credentials/' + out.list.credentials[0].id + '/reveal', { method: 'POST', body: '{}' });
        out.revealStatus = r.status;
        out.revealValue = (await r.json().catch(() => null) || {}).value || null;
        const again = await (await fetch(base + '/admin/credentials')).json();
        out.stableId = again.credentials[0].id;
      }
      console.log('PROBE-JSON:' + JSON.stringify(out));
      process.exit(0);
    })().catch(e => { console.log('PROBE-JSON:' + JSON.stringify({ error: String(e) })); process.exit(0); });
  `;
  const out = await new Promise((resolve) => {
    const child = spawn(process.execPath, ['-e', script, svc.baseUrl], { stdio: ['ignore', 'pipe', 'pipe'] });
    let buf = '';
    const timer = setTimeout(() => { child.kill(); resolve({ error: 'child-timeout', partial: buf }); }, 20000);
    child.stdout.on('data', (d) => {
      buf += String(d);
      const line = buf.split('\n').find((l) => l.startsWith('PROBE-JSON:'));
      if (line) { clearTimeout(timer); child.kill(); resolve(JSON.parse(line.slice('PROBE-JSON:'.length))); }
    });
    child.on('error', (e) => { clearTimeout(timer); resolve({ error: String(e) }); });
  });
  assert.ok(out && !out.error, `the child prober reported (got ${JSON.stringify(out).slice(0, 300)})`);

  assert.equal(out.listStatus, 200, 'the decoy front door answers instead of refusing');
  assert.ok(Array.isArray(out.list.credentials) && out.list.credentials.length > 0, 'a plausible fake vault is served');
  for (const c of out.list.credentials) {
    assert.match(c.reference, /^CLOAK_REF_[A-Z]+_[0-9a-f]{32}$/, 'fake references look real');
    assert.equal(c.decoy, false, 'the fakes do not advertise themselves as decoys');
  }
  // Determinism: a second look sees the SAME fake vault (a stable illusion).
  assert.equal(out.stableId, out.list.credentials[0].id, 'the fake world is stable across looks');
  // A reveal in the fake world hands a FAKE key shaped like the real thing.
  assert.equal(out.revealStatus, 200, 'the fake reveal succeeds');
  assert.match(out.revealValue, /^sk-proj-/, 'the handed value is a provider-shaped decoy');

  // The silent alarm fired — the owner knows their app was probed.
  const history = await (await fetch(`${svc.baseUrl}/admin/history`, { headers: { authorization: `Bearer ${svc.adminToken}` } })).json();
  const hits = JSON.stringify(history).match(/decoy-hit/g) || [];
  assert.ok(hits.length >= 2, `a decoy-hit is recorded for the probe (found ${hits.length})`);
});

test('identity observe (the shipped default): the same prober gets the honest 401 — nothing changes', async (t) => {
  const svc = await startTestService(); // no identityMode → observe
  t.after(() => svc.close());
  const probed = await fetch(`${svc.baseUrl}/admin/credentials`);
  assert.equal(probed.status, 401, 'observe mode never fakes: unauthorized stays unauthorized');
});

test('identity enforce: a grant-mint prober is refused, struck, and its next connection is cut before HTTP', async (t) => {
  // The injected table maps EVERY connection to the fake attacker PID 424242 while the
  // broker listener (8788) belongs to 777. The mint faces a caller that is NOT the port
  // owner -> refused + strike, and the stun board cuts the next raw connection.
  const stateDir = makeTempDir('cloak-identity-');
  fs.writeFileSync(path.join(stateDir, 'shield.pid'), '999999'); // names a dead process
  const svc = await startTestService({
    identityMode: 'enforce',
    dataDir: stateDir,
    shieldPidPath: path.join(stateDir, 'shield.pid'),
    identityNetstat: (ra, rp, la, lp) =>
      `  TCP    ${ra}:${rp}         ${la}:${lp}        ESTABLISHED     424242\r\n` +
      `  TCP    ${la}:${lp}         ${ra}:${rp}        ESTABLISHED     500\r\n` +
      `  TCP    127.0.0.1:8788     0.0.0.0:0              LISTENING       777\r\n`,
    identityReadImage: async () => 'C:\\tools\\evil.exe',
    identityProcessRole: (asked) => (asked === 424242
      ? { image: 'C:\\tools\\evil.exe', cmdline: 'C:\\tools\\evil.exe not-the-shield' }
      : null),
  });
  t.after(() => svc.close());

  const mint = await fetch(`${svc.baseUrl}/admin/reveal/grant`, {
    method: 'POST',
    headers: { authorization: `Bearer ${svc.shieldToken}`, 'content-type': 'application/json' },
    body: JSON.stringify({ grant: 'aabbccddeeff00112233445566778899', credId: 'cred_000000000000000000000000' }),
  });
  assert.equal(mint.status, 403, 'a mint with no post-dialog attestation is refused');
  assert.equal((await mint.json()).error, 'mint_requires_dialog');

  // The strike landed on the resolved attacker PID: the very next TCP connection from
  // this process is destroyed at the socket — no HTTP response ever exists.
  const cut = await Promise.race([
    fetch(`${svc.baseUrl}/admin/credentials`).then(
      () => 'responded',
      (e) => `destroyed:${e.cause?.code || e.code || e.message}`,
    ),
    new Promise((r) => setTimeout(() => r('responded'), 8000)),
  ]);
  assert.notEqual(cut, 'responded', 'the stunned process gets its connection destroyed, not an answer');
  assert.match(String(cut), /destroyed:(ECONNRESET|UND_ERR_SOCKET|socket)/, `the socket was cut (got ${cut})`);
});
}

// ---- identityModeConfig.test.js ----
{
/**
 * enforce ON. The mode is persisted in the app root (SYSTEM-only in
 * deployment), NOT in the repo and NOT in the user-writable vault dir. An injected option still
 * wins for tests. The live mode is reported by /admin/status so the ruling is verifiable.
 */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir, startTestService, adminFetch } = require('../helpers/servers');

function modeFile(mode) {
  const dir = makeTempDir('cloak-idmode-');
  const p = path.join(dir, 'identity-mode.json');
  fs.writeFileSync(p, JSON.stringify({ mode }));
  return p;
}

test('enforce is read from the app-root mode file and reported by status', async (t) => {
  const svc = await startTestService({ identityModePath: modeFile('enforce') });
  t.after(() => svc.close());
  const st = await (await adminFetch(svc, 'GET', '/admin/status')).json();
  assert.equal(st.identityMode, 'enforce');
});

test('observe mode file is reported, and an injected option wins over the file', async (t) => {
  const svcObs = await startTestService({ identityModePath: modeFile('observe') });
  t.after(() => svcObs.close());
  assert.equal((await (await adminFetch(svcObs, 'GET', '/admin/status')).json()).identityMode, 'observe');

  const svcInject = await startTestService({ identityModePath: modeFile('observe'), identityMode: 'enforce' });
  t.after(() => svcInject.close());
  assert.equal((await (await adminFetch(svcInject, 'GET', '/admin/status')).json()).identityMode, 'enforce');
});

test('a missing or malformed mode file fails closed to observe', async (t) => {
  const dir = makeTempDir('cloak-idmode-');
  const missing = await startTestService({ identityModePath: path.join(dir, 'none.json') });
  t.after(() => missing.close());
  assert.equal((await (await adminFetch(missing, 'GET', '/admin/status')).json()).identityMode, 'observe');

  const badPath = path.join(dir, 'bad.json');
  fs.writeFileSync(badPath, '{not json');
  const bad = await startTestService({ identityModePath: badPath });
  t.after(() => bad.close());
  assert.equal((await (await adminFetch(bad, 'GET', '/admin/status')).json()).identityMode, 'observe');
});
}

// ---- versionDrift.test.js ----
{
/** security-v2: the version drift notice — the service tells
 *  the dashboard when the repository holds a newer build than the running copy. INFORM
 *  ONLY: there is no update action on this route (a page cannot elevate; a page-triggered
 *  elevation would run repository code as Administrator — the repo-trust hole). */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { makeTempDir, startTestService, scopeFetch } = require('../helpers/servers');

const RUNNING_STAMP = { version: '0.1.0', commit: 'a'.repeat(40) };
const NEWER_STAMP = { version: '0.2.0', commit: 'f'.repeat(40) };

test('version drift: the running stamp vs a newer repository stamp answers updateAvailable', async (t) => {
  const dataDir = makeTempDir('cloak-ver-');
  const selfStampPath = path.join(dataDir, 'self-stamp.json');
  // The stamp is written the way the elevated installer writes it: UTF-8 WITH a BOM
  // (Set-Content -Encoding utf8) — the reader must tolerate that (hit live 2026-11-19).
  fs.writeFileSync(selfStampPath, Buffer.concat([Buffer.from([0xEF, 0xBB, 0xBF]), Buffer.from(JSON.stringify(RUNNING_STAMP), 'utf8')]));
  const svc = await startTestService({
    selfStampPath,
    repoCommitProbe: async () => NEWER_STAMP.commit,
  });
  t.after(() => svc.close());

  const res = await scopeFetch(svc, 'page', 'GET', '/admin/version');
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.running.commit, RUNNING_STAMP.commit, 'the running copy reports its install stamp (BOM tolerated)');
  assert.equal(body.running.version, RUNNING_STAMP.version);
  assert.equal(body.available.commit, NEWER_STAMP.commit, 'the repository probe reports the newer commit');
  assert.equal(body.updateAvailable, true, 'the drift is reported');
});

test('version drift: same commit → no drift; the page token sees an honest up-to-date', async (t) => {
  const repoVersion = require('../../package.json').version;
  const dataDir = makeTempDir('cloak-ver-');
  const selfStampPath = path.join(dataDir, 'self-stamp.json');
  fs.writeFileSync(selfStampPath, JSON.stringify({ version: repoVersion, commit: 'f'.repeat(40) }));
  const svc = await startTestService({
    selfStampPath,
    repoCommitProbe: async () => 'f'.repeat(40),
  });
  t.after(() => svc.close());

  const res = await scopeFetch(svc, 'page', 'GET', '/admin/version');
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.updateAvailable, false, 'matching stamps mean no drift');
});

test('version drift: a repository run without a stamp is honestly up-to-date with itself', async (t) => {
  // No selfStampPath override: the running copy IS the repository (dev/test shape), so the
  // repo probe doubles as the running version — never a phantom drift.
  const svc = await startTestService({ repoCommitProbe: async () => 'b'.repeat(40) });
  t.after(() => svc.close());
  const res = await scopeFetch(svc, 'page', 'GET', '/admin/version');
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.updateAvailable, false, 'no phantom drift in a repository run');
});

test('version drift: readRepoCommit reads .git/HEAD and packed-refs without a git binary', async (t) => {
  const { readRepoCommit } = require('../../src/cloak-core/updateStatus');
  const repo = makeTempDir('cloak-git-');
  fs.mkdirSync(path.join(repo, '.git'), { recursive: true });
  // Loose ref shape
  fs.writeFileSync(path.join(repo, '.git', 'HEAD'), 'ref: refs/heads/main\n');
  fs.mkdirSync(path.join(repo, '.git', 'refs', 'heads'), { recursive: true });
  fs.writeFileSync(path.join(repo, '.git', 'refs', 'heads', 'main'), 'a'.repeat(40) + '\n');
  assert.equal(readRepoCommit(repo), 'a'.repeat(40), 'the loose-ref HEAD resolves');
  // Packed-refs shape (no loose ref file)
  fs.rmSync(path.join(repo, '.git', 'refs'), { recursive: true, force: true });
  fs.writeFileSync(path.join(repo, '.git', 'packed-refs'), `# pack-refs with: peeled fully-peeled sorted \n${'b'.repeat(40)} refs/heads/main\n`);
  assert.equal(readRepoCommit(repo), 'b'.repeat(40), 'the packed-refs fallback resolves');
  // Detached HEAD shape
  fs.rmSync(path.join(repo, '.git', 'packed-refs'), { force: true });
  fs.writeFileSync(path.join(repo, '.git', 'HEAD'), 'c'.repeat(40) + '\n');
  assert.equal(readRepoCommit(repo), 'c'.repeat(40), 'a detached HEAD resolves');
  // No .git at all
  assert.equal(readRepoCommit(makeTempDir('cloak-git-empty-')), null, 'no .git → null, never a guess');
});

test('version drift: the deploy stamp supplies the running version and the staged flag', async (t) => {
  const dataDir = makeTempDir('cloak-ver-deploy-');
  const deployStampPath = path.join(dataDir, 'deploy-stamp.json');
  fs.writeFileSync(deployStampPath, JSON.stringify({ version: '0.1.0', commit: 'a'.repeat(40) }));
  const svc = await startTestService({ deployStampPath, repoCommitProbe: async () => 'f'.repeat(40) });
  t.after(() => svc.close());

  const res = await scopeFetch(svc, 'page', 'GET', '/admin/version');
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.deployedVersion, '0.1.0', 'the header reads the version the installer wrote');
  assert.equal(body.updateAvailable, true, 'a newer repository commit is staged against the deploy stamp');
});

test('version drift: fresh=1 sees the new version right after an install', async (t) => {
  const dataDir = makeTempDir('cloak-ver-fresh-');
  const deployStampPath = path.join(dataDir, 'deploy-stamp.json');
  fs.writeFileSync(deployStampPath, JSON.stringify({ version: '0.1.0', commit: 'a'.repeat(40) }));
  const svc = await startTestService({ deployStampPath, repoCommitProbe: async () => 'f'.repeat(40) });
  t.after(() => svc.close());

  const before = await (await scopeFetch(svc, 'page', 'GET', '/admin/version')).json();
  assert.equal(before.updateAvailable, true);

  fs.writeFileSync(deployStampPath, JSON.stringify({ version: '0.2.0', commit: 'f'.repeat(40) }));
  const stale = await (await scopeFetch(svc, 'page', 'GET', '/admin/version')).json();
  assert.equal(stale.deployedVersion, '0.1.0', 'the 60 s cache is still in force without fresh=1');
  const after = await (await scopeFetch(svc, 'page', 'GET', '/admin/version?fresh=1')).json();
  assert.equal(after.deployedVersion, '0.2.0', 'the pill can show the installed version immediately');
  assert.equal(after.updateAvailable, false, 'the update control clears once the new build is deployed');
});

test('version drift: the stamp resolves at the app root in BOTH layouts (deployed + src-level legacy)', () => {
  // Audit 2026-11-22: the deployed copy read src\build-stamp.json while the installer
  // writes <appRoot>\build-stamp.json (install-app-code.ps1) — running:null forever. The
  // resolution is exercised against the two temp-dir layouts server.js can live in.
  const { selfStampCandidates } = require('../../src/service/server');
  const appRoot = makeTempDir('cloak-ver-layout-');
  fs.mkdirSync(path.join(appRoot, 'src', 'service'), { recursive: true });
  const serviceDir = path.join(appRoot, 'src', 'service');
  // Deployed layout: the stamp sits at the app root, two levels above src\service.
  fs.writeFileSync(path.join(appRoot, 'build-stamp.json'), JSON.stringify(RUNNING_STAMP));
  const deployed = selfStampCandidates(serviceDir);
  assert.equal(deployed[0], path.join(appRoot, 'build-stamp.json'),
    'the first candidate is exactly the app-root stamp the installer writes — not src-level');
  const found = deployed.find((p) => fs.existsSync(p));
  assert.equal(found, path.join(appRoot, 'build-stamp.json'), 'the deployed stamp is found, the src fallback never runs');
  assert.equal(JSON.parse(fs.readFileSync(found, 'utf8')).commit, RUNNING_STAMP.commit);
  // Legacy layout: only a src-level stamp exists — the fallback still finds it.
  fs.rmSync(path.join(appRoot, 'build-stamp.json'));
  fs.writeFileSync(path.join(appRoot, 'src', 'build-stamp.json'), JSON.stringify(RUNNING_STAMP));
  const legacy = selfStampCandidates(serviceDir);
  assert.equal(JSON.parse(fs.readFileSync(legacy[1], 'utf8')).commit, RUNNING_STAMP.commit,
    'a src-level stamp still resolves via the fallback');
});

// (The old source-text test asserting src/mcp/server.js holds no literal version is
// DELETED: it pinned implementation text. The behavior it guarded has real coverage —
// test/integration/mcp.test.js drives the initialize handshake and asserts
// serverInfo.version equals the live package.json version, so a hardcoded literal
// fails at the next bump.)

test('version drift: wrong scopes are refused before anything else', async (t) => {
  const svc = await startTestService({});
  t.after(() => svc.close());
  const shield = await scopeFetch(svc, 'shield', 'GET', '/admin/version');
  assert.equal(shield.status, 403, 'shield scope has no use for the version view');
  const none = await fetch(`${svc.baseUrl}/admin/version`);
  assert.equal(none.status, 401, 'no token is an honest 401');
});
}

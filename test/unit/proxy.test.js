'use strict';

// one file per subject (fewer test files, same tests).
// merged, in order, from: proxyDialDrift.test.js, proxyDialNegativeRefresh.test.js, driftProbe.test.js, requestBodyInflate.test.js, pipeLaneFailClosed.test.js, pipeLaneLineDecoding.test.js

// ---- proxyDialDrift.test.js ----
{
/** (WP1): the drift memo lived on resolutionCache
 *  entries, so (a) driftLogged was set on the object a same-host re-resolution had already
 *  replaced (the alarm refired per TTL - the observed CDN round-robin re-alarms), (b) the
 *  eviction sweep deleted unexpired entries and with them the baselines, (c) a failed FIRST
 *  lookup latched firstSeen:null forever, so that host never drift-alarmed and never hit the
 *  resolution-lost fail-close. Fix under test: a per-boot side map keyed by host, outside the
 *  cache; firstSeen latches ONLY on a public answer; the alarm is truly once per host per boot;
 *  resolution TTLs and the cache bound are injection options. */

const test = require('node:test');
const assert = require('node:assert');
const { createForwardResolution } = require('../../src/service/proxyDial');

function makeRecorders() {
  const events = [];
  const history = [];
  return {
    logger: {
      event: (name, data) => events.push({ name, data }),
      security: (name, data) => events.push({ name, data }),
    },
    historyStore: { append: (r) => history.push(r) },
    events, history,
    driftCount: () => history.filter((r) => r.kind === 'event' && r.event && r.event.action === 'dns-drift').length,
  };
}

const addrs = (ip) => [{ address: ip, family: 4 }];

test('drift alarm fires ONCE per host per boot, even across cache expiry (owner 2026-12-07)', async (t) => {
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const rec = makeRecorders();
  let ip = 1;
  const assertResolution = createForwardResolution({
    dnsLookup: async () => addrs(`203.0.113.${ip++}`),
    ...rec,
  });
  await assertResolution('cdn.example');            // baseline ip1
  now += 5100;
  await assertResolution('cdn.example');            // fresh answer ip2 -> drift #1
  now += 5100;
  await assertResolution('cdn.example');            // fresh answer ip3 - must stay silent
  assert.equal(ip, 4, 'three fresh resolutions');
  assert.equal(rec.driftCount(), 1, `exactly one dns-drift event per boot (got ${rec.driftCount()})`);
});

test('a failed FIRST lookup does not latch firstSeen:null forever: later drift alarms and later loss refuses', async () => {
  let answer = null; // null = throw
  const rec = makeRecorders();
  const assertResolution = createForwardResolution({
    dnsLookup: async () => { if (!answer) throw new Error('offline'); return answer; },
    ...rec,
    resolutionTtlMs: 10,
    negativeTtlMs: 10,
  });
  const nap = () => new Promise((r) => setTimeout(r, 30));

  const offline = await assertResolution('late.example');
  assert.equal(offline.ok, true, 'never-resolved keeps the bind precedent at the resolution layer');
  assert.equal(offline.unresolved, true);

  await nap(); // past the negative cache
  answer = addrs('198.51.100.1');
  const first = await assertResolution('late.example');
  assert.equal(first.ok, true);

  await nap(); // past the resolution cache: without this the cached baseline hides the drift
  answer = addrs('198.51.100.2');
  await assertResolution('late.example');
  assert.equal(rec.driftCount(), 1, `drift after a late first resolution must alarm once (got ${rec.driftCount()})`);

  await nap(); // past the resolution cache so the lookup actually runs
  answer = null;
  const lost = await assertResolution('late.example');
  assert.equal(lost.ok, false, 'a host that resolved publicly and then vanished is fail-closed');
  assert.equal(lost.lost, true);
});

test('cache eviction never resets drift memory: the side map outlives the entry (owner 2026-12-07)', async (t) => {
  let now = Date.now();
  t.mock.method(Date, 'now', () => now);
  const rec = makeRecorders();
  let volatileHits = 0;
  const assertResolution = createForwardResolution({
    dnsLookup: async (h) => {
      if (h === 'volatile.example') { volatileHits++; return addrs(volatileHits === 1 ? '203.0.113.9' : volatileHits === 2 ? '203.0.113.10' : '203.0.113.11'); }
      return addrs(`203.0.113.${volatileHits + 100}`);
    },
    ...rec,
  });
  await assertResolution('volatile.example');            // baseline latches ip .9
  for (let i = 0; i < 520; i++) await assertResolution(`filler${i}.example`); // > 500 entries: baseline evicted
  await assertResolution('volatile.example');            // fresh answer .10 -> drift #1 (entry was evicted)
  now += 5100;
  await assertResolution('volatile.example');            // fresh answer .11 - must stay silent
  assert.equal(volatileHits, 3, 'three fresh resolutions');
  assert.equal(rec.driftCount(), 1, `eviction must not resurrect the alarm (got ${rec.driftCount()})`);
});

test('injection options are honored: the TTL comes from the caller, drift still once', async () => {
  const rec = makeRecorders();
  let ip = 1;
  const assertResolution = createForwardResolution({
    dnsLookup: async () => addrs(`203.0.113.${ip++}`),
    ...rec,
    resolutionTtlMs: 10,
    negativeTtlMs: 10,
  });
  await assertResolution('fast.example');            // baseline ip1
  await assertResolution('fast.example');            // inside the 10ms TTL: cached, no alarm
  assert.equal(rec.driftCount(), 0);
  await new Promise((r) => setTimeout(r, 30));       // past the 10ms TTL
  await assertResolution('fast.example');            // expired: fresh answer ip2 -> drift #1
  await assertResolution('fast.example');            // cached again: no new alarm
  assert.equal(rec.driftCount(), 1, `the caller's TTL drives re-resolution (got ${rec.driftCount()})`);
});
}

// ---- proxyDialNegativeRefresh.test.js ----
{
/** (R2-B approved): a cached DNS failure is a guess, not an answer. Today a
 *  single failed lookup marks the host unresolved for the whole negative TTL (3 s), and the
 *  dial refuses every request in that window - so one vendor DNS blip costs the user 3 s of
 *  failed calls that would work again immediately. Fix under test: the refusal stands for the
 *  request that sees the cached failure (no added latency, no fail-open), and ONE background
 *  lookup per host is started so the next request sees the truth. A refreshed answer still
 *  goes through the public-only check and the pinned dial. */

const test = require('node:test');
const assert = require('node:assert');
const { createForwardResolution } = require('../../src/service/proxyDial');

function makeRecorders() {
  const events = [];
  return {
    logger: {
      event: (name, data) => events.push({ name, data }),
      security: (name, data) => events.push({ name, data }),
    },
    historyStore: { append: () => {} },
    events,
  };
}

const addrs = (ip) => [{ address: ip, family: 4 }];
const tick = () => new Promise((r) => setTimeout(r, 20));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

test('back-to-back retries stay cache-only: the negative cache still absorbs them', async () => {
  const rec = makeRecorders();
  let calls = 0;
  const resolve = createForwardResolution({
    dnsLookup: async () => { calls += 1; throw new Error('EAI_AGAIN'); },
    ...rec,
  });
  await resolve('hammer.example');
  assert.equal(calls, 1);
  for (let i = 0; i < 5; i++) await resolve('hammer.example');
  assert.equal(calls, 1, 'five immediate retries inside the grace cost zero extra lookups');
});

test('past the grace one background lookup replaces the cached failure, and the request never waits', async () => {
  const rec = makeRecorders();
  let mode = 'fail';
  let calls = 0;
  const resolve = createForwardResolution({
    dnsLookup: async () => {
      calls += 1;
      await tick(); // slow dns: proves the refusing request does not wait for it
      if (mode === 'fail') throw new Error('EAI_AGAIN');
      return addrs('203.0.113.9');
    },
    negativeTtlMs: 30000,
    negativeRefreshAfterMs: 0,
    ...rec,
  });

  const first = await resolve('api.vendor.example');
  assert.equal(first.ok, true);
  assert.equal(first.unresolved, true, 'a never-resolved host keeps the bind precedent');
  assert.equal(calls, 1);

  const blipStart = Date.now();
  const blip = await resolve('api.vendor.example');
  const blipMs = Date.now() - blipStart;
  assert.equal(blip.unresolved, true, 'the request that sees the cached failure still refuses');
  assert.ok(blipMs < 15, `the refusing request does not wait for the background lookup (${blipMs}ms)`);

  mode = 'ok';
  await tick();
  assert.equal(calls, 2, 'one background lookup was started for the cached failure');

  const after = await resolve('api.vendor.example');
  assert.equal(after.ok, true);
  assert.ok(Array.isArray(after.addrs) && after.addrs[0].address === '203.0.113.9');
});

test('one in-flight refresh per host: a burst of refusing requests does not storm dns', async () => {
  const rec = makeRecorders();
  let mode = 'fail';
  let calls = 0;
  const resolve = createForwardResolution({
    dnsLookup: async () => {
      calls += 1;
      await tick();
      if (mode === 'fail') throw new Error('EAI_AGAIN');
      return addrs('203.0.113.7');
    },
    negativeTtlMs: 30000,
    negativeRefreshAfterMs: 0,
    ...rec,
  });

  await resolve('burst.example');
  assert.equal(calls, 1);
  mode = 'ok';
  await Promise.all([resolve('burst.example'), resolve('burst.example'), resolve('burst.example')]);
  await sleep(40);
  assert.equal(calls, 2, 'the three refusing requests share a single relookup');
  for (let i = 0; i < 3; i++) await resolve('burst.example');
  await sleep(40);
  assert.equal(calls, 2, 'the refreshed failure is not re-queried again in the same window');
});

test('a refreshed answer that lands private still refuses: the background path cannot skip the check', async () => {
  const rec = makeRecorders();
  let mode = 'fail';
  const resolve = createForwardResolution({
    dnsLookup: async () => {
      if (mode === 'fail') throw new Error('EAI_AGAIN');
      return addrs('127.0.0.1');
    },
    negativeTtlMs: 30000,
    negativeRefreshAfterMs: 0,
    ...rec,
  });

  await resolve('rebind.example');
  mode = 'ok';
  await resolve('rebind.example');
  await tick();
  const after = await resolve('rebind.example');
  assert.equal(after.ok, false, 'a private address is refused');
  assert.equal(after.address, '127.0.0.1');
});
}

// ---- driftProbe.test.js ----
{
/** Audit fix 2026-11-20 (finding 9): the version drift probe. In a DEPLOYED copy, repoRoot
 *  is the app dir itself — the probe compared the app's package.json to itself and drift
 *  never fired. The installer writes <appRoot>/.deploy-repo ({"repo":"<path>"}, contract C)
 *  naming the repository this build was installed from; that repo is probed instead. An
 *  unreadable/empty stamped repo reports drift 'unknown' — never a fake-equal "current". */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { deployedRepoPath } = require('../../src/service/server');
const { makeTempDir, startTestService, adminFetch } = require('../helpers/servers');

function writeJson(p, obj) {
  fs.writeFileSync(p, JSON.stringify(obj));
}

test('deployedRepoPath: reads the installer stamp; absent or corrupt reads as absent', () => {
  const root = makeTempDir('cloak-drift-');
  assert.equal(deployedRepoPath(root), null, 'no stamp: the dev/repo case');

  writeJson(path.join(root, '.deploy-repo'), { repo: 'D:\\repos\\cloak' });
  assert.equal(deployedRepoPath(root), 'D:\\repos\\cloak', 'the stamp names the repository');

  fs.writeFileSync(path.join(root, '.deploy-repo'), '{corrupt');
  assert.equal(deployedRepoPath(root), null, 'a corrupt stamp is not a repository claim');
});

async function version(svc) {
  const res = await adminFetch(svc, 'GET', '/admin/version');
  return { status: res.status, body: await res.json() };
}

test('drift: the stamped repository is probed, so a deployed copy sees repo updates', async (t) => {
  const appRoot = makeTempDir('cloak-drift-app-');
  const repoDir = makeTempDir('cloak-drift-repo-');
  writeJson(path.join(appRoot, '.deploy-repo'), { repo: repoDir });
  // The repository the stamp names: its own package version + a readable HEAD commit.
  writeJson(path.join(repoDir, 'package.json'), { name: 'credloop', version: '9.9.9' });
  fs.mkdirSync(path.join(repoDir, '.git', 'refs', 'heads'), { recursive: true });
  fs.writeFileSync(path.join(repoDir, '.git', 'HEAD'), 'ref: refs/heads/main\r\n');
  fs.writeFileSync(path.join(repoDir, '.git', 'refs', 'heads', 'main'), `${'a'.repeat(40)}\n`);

  const stampPath = path.join(makeTempDir('cloak-drift-stamp-'), 'build-stamp.json');
  writeJson(stampPath, { version: '0.1.0', commit: 'b'.repeat(40) });

  const svc = await startTestService({ repoRoot: appRoot, selfStampPath: stampPath });
  t.after(() => svc.close());

  const { status, body } = await version(svc);
  assert.equal(status, 200);
  assert.equal(body.available.version, '9.9.9', `the probe read the STAMPED repository (got ${JSON.stringify(body.available)})`);
  assert.equal(body.available.commit, 'a'.repeat(40), 'the commit comes from the stamped repo, not the app copy');
  assert.equal(body.updateAvailable, true, 'the deployed copy reports the repo update honestly');
  assert.equal(body.drift, 'ok');
});

test('drift: a stamp naming an unreadable repo reports unknown, never fake-equal', async (t) => {
  const appRoot = makeTempDir('cloak-drift-app2-');
  const emptyRepo = makeTempDir('cloak-drift-empty-'); // no package.json, no .git
  writeJson(path.join(appRoot, '.deploy-repo'), { repo: emptyRepo });

  const stampPath = path.join(makeTempDir('cloak-drift-stamp2-'), 'build-stamp.json');
  writeJson(stampPath, { version: '0.1.0', commit: 'c'.repeat(40) });

  const svc = await startTestService({ repoRoot: appRoot, selfStampPath: stampPath });
  t.after(() => svc.close());

  const { body } = await version(svc);
  assert.equal(body.available, null, 'nothing was probed, so no update claim');
  assert.equal(body.updateAvailable, false, 'no update notice without evidence');
  assert.equal(body.drift, 'unknown', `the absence of an update is NOT reported as freshness (got ${JSON.stringify(body)})`);
});

test('drift: half-install (stamp entry present, no build stamp) does not look current', async (t) => {
  const appRoot = makeTempDir('cloak-drift-app3-');
  const repoDir = makeTempDir('cloak-drift-repo3-');
  writeJson(path.join(appRoot, '.deploy-repo'), { repo: repoDir });
  writeJson(path.join(repoDir, 'package.json'), { version: '5.5.5' });
  fs.mkdirSync(path.join(repoDir, '.git'), { recursive: true });
  fs.writeFileSync(path.join(repoDir, '.git', 'HEAD'), `${'d'.repeat(40)}\n`);

  // No self stamp at all (a half-written install).
  const svc = await startTestService({ repoRoot: appRoot });
  t.after(() => svc.close());

  const { body } = await version(svc);
  assert.equal(body.running, null, 'nothing claims a running version');
  assert.equal(body.updateAvailable, false, 'and nothing claims it is current');
});
}

// ---- requestBodyInflate.test.js ----
{
/**
 * 4.2 (OWASP re-grade, 2026-11-29): a compressed request body is not bounded by its own
 * length. The raw body limit (PROXY_BODY_LIMIT) is unchanged — but 204 KB of gzip inflates
 * to ~200 MB in memory, so the DECODED size is capped too and an over-cap body is refused
 * instead of buffered. The test proves the cap is what refuses it (the same bytes decode
 * fine under the default cap) and that the undecodable path keeps its old meaning.
 */

const test = require('node:test');
const assert = require('node:assert');
const zlib = require('node:zlib');
const { decodeRequestBody, INFLATED_BODY_LIMIT } = require('../../src/service/server');

test('request body: a normal compressed body decodes', async () => {
  const body = Buffer.from(JSON.stringify({ topic: 'x'.repeat(2000) }), 'utf8');
  const out = await decodeRequestBody(zlib.gzipSync(body), 'gzip');
  assert.equal(out.ok, true);
  assert.equal(out.buffer.toString('utf8'), body.toString('utf8'));
});

test('request body: the default cap is a sane 8 MB and is re-applied on a brotli chain too', async () => {
  assert.equal(INFLATED_BODY_LIMIT, 8 * 1024 * 1024, 'the cap is 8 MB');
  const body = Buffer.from('y'.repeat(4096), 'utf8');
  for (const [encoding, encode] of [['gzip', zlib.gzipSync], ['deflate', zlib.deflateSync], ['br', zlib.brotliCompressSync]]) {
    const out = await decodeRequestBody(encode(body), encoding);
    assert.equal(out.ok, true, `${encoding} still decodes`);
    assert.equal(out.buffer.length, body.length);
  }
});

test('request body: a body that INFLATES past the cap is refused, not buffered', async () => {
  // 32 MB of one byte gzips to a few KB — the ratio the finding is about. The default cap
  // is 8 MB, so the decode must stop there instead of materialising the whole thing.
  const inflated = Buffer.alloc(32 * 1024 * 1024, 0x41);
  const gz = zlib.gzipSync(inflated, { level: 9 });
  assert.ok(gz.length < 64 * 1024, `the compressed body is tiny (${gz.length} bytes)`);
  const out = await decodeRequestBody(gz, 'gzip');
  assert.equal(out.ok, false);
  assert.equal(out.error, 'inflated_too_large', 'the refusal names the cap, not a decode failure');
  assert.equal(out.buffer, undefined, 'nothing of the inflated body was kept');
});

test('request body: the cap is the limit, not the bytes — the same payload decodes under a bigger one', async () => {
  const inflated = Buffer.alloc(4 * 1024 * 1024, 0x42);
  const gz = zlib.gzipSync(inflated);
  const refused = await decodeRequestBody(gz, 'gzip', { limit: 1024 * 1024 });
  assert.equal(refused.error, 'inflated_too_large', 'a 4 MB body is over a 1 MB cap');
  const allowed = await decodeRequestBody(gz, 'gzip', { limit: 8 * 1024 * 1024 });
  assert.equal(allowed.ok, true, 'and fine under a cap above it');
  assert.equal(allowed.buffer.length, inflated.length);
});

test('request body: an encoding with no decoder keeps the old "undecodable" meaning', async () => {
  const body = Buffer.from('plain', 'utf8');
  const out = await decodeRequestBody(body, 'zstd');
  assert.equal(out.ok, false);
  assert.equal(out.error, 'undecodable', 'an unknown codec is undecodable, not oversized');
  // Corrupt bytes for a known codec are the same class.
  const broken = await decodeRequestBody(Buffer.from('not-gzip-at-all'), 'gzip');
  assert.equal(broken.ok, false);
  assert.equal(broken.error, 'undecodable');
});
}

// ---- pipeLaneFailClosed.test.js ----
{
/** P1 (audit 2026-11-20): the pipe lane must be FAIL-CLOSED — no secret call is dispatched
 *  until the tightened SDDL verifies, and a failed tighten closes the lane permanently
 *  (every call refused, loud event). P2: an unauthenticated connection must also be bounded
 *  by an idle timer armed at connection, not only after data arrives.
 *
 *  The DACL tightener is injected (psArgs knob) so these are deterministic and PowerShell-free. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { createPipeLane, tightenSddl } = require('../../src/service/pipeLane');

const GOOD_OUTPUT = 'set-rc:1 sddl:D:P(A;;FA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-21-11-22-33)';
const FAILED_OUTPUT = 'set-rc:0 sddl:D:P(A;;FA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-21-11-22-33)';

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-test-pipefail-'));
}

/** A fake "tightener": node script that sleeps then prints the given output. */
function writeTightenHelper(dir, output, delayMs = 0) {
  const p = path.join(dir, `fake-tighten-${Math.random().toString(36).slice(2)}.js`);
  fs.writeFileSync(p, `'use strict';
setTimeout(() => { process.stdout.write(${JSON.stringify(output)}); process.exit(0); }, ${delayMs});
`);
  return p;
}

const delay = (ms) => new Promise((r) => setTimeout(r, ms));

/** Pipe protocol client: hello {token} → {ready}|{error} → msg → {id,result}|{id,error}. */
function pipeCall(full, token, msg, { timeoutMs = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(full);
    const lines = [];
    let buf = '';
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('pipe-call-timeout')); }, timeoutMs);
    const send = (o) => sock.write(JSON.stringify(o) + '\n');
    sock.on('connect', () => send({ hello: { token } }));
    sock.on('data', (d) => {
      buf += String(d);
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const parsed = JSON.parse(buf.slice(0, idx));
        buf = buf.slice(idx + 1);
        if (parsed.ready !== undefined) { send(msg); continue; }
        lines.push(parsed);
        clearTimeout(timer);
        sock.end();
        resolve(lines);
        return;
      }
    });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
}

test('fail-closed: a failed tighten (set-rc:0) refuses every call and logs loudly', async (t) => {
  const dir = tmpDir();
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch {} });
  const events = [];
  const helper = writeTightenHelper(dir, FAILED_OUTPUT);
  const lane = await createPipeLane({
    pipeName: `cloak-test-dead-${process.pid}`,
    ownerSid: 'S-1-5-21-11-22-33',
    psExe: process.execPath,
    psArgs: [helper],
    auth: (token) => token === 'good',
    onCall: async (msg) => ({ dispatched: msg.id }),
    log: { security(kind, detail) { events.push([kind, detail]); }, event() {} },
  });
  t.after(() => lane.close());
  assert.equal(lane.verified, false, 'set-rc:0 means the SetKernelObjectSecurity BOOL failed');

  const lines = await pipeCall(lane.pipeName, 'good', { id: 1, call: 'swap' });
  assert.equal(lines[0].id, 1);
  assert.equal(lines[0].error, 'lane_closed', 'a call through a dead lane is refused, never dispatched');

  assert.ok(events.some(([k]) => k === 'pipe-lane-closed-refusing-calls'), 'the loud closed-lane event was logged');
  assert.ok(events.some(([k]) => k === 'pipe-lane-tighten-unverified'), 'the unverified event was logged');
});

test('fail-closed: calls during the listen→tighten window get lane_not_ready, then the gate opens', async (t) => {
  const dir = tmpDir();
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch {} });
  const dispatched = [];
  const helper = writeTightenHelper(dir, GOOD_OUTPUT, 1200);
  const lanePromise = createPipeLane({
    pipeName: `cloak-test-window-${process.pid}`,
    ownerSid: 'S-1-5-21-11-22-33',
    psExe: process.execPath,
    psArgs: [helper],
    auth: (token) => token === 'good',
    onCall: async (msg) => { dispatched.push(msg.id); return { dispatched: msg.id }; },
    log: { security() {}, event() {} },
  });

  // Connect as soon as the listener is up — while the (slow) tighten is still running.
  let sock = null;
  for (let i = 0; i < 100 && !sock; i++) {
    sock = await new Promise((resolve) => {
      const s = net.connect(`\\\\.\\pipe\\cloak-test-window-${process.pid}`);
      s.once('connect', () => resolve(s));
      s.once('error', () => { s.destroy(); resolve(null); });
    });
    if (!sock) await delay(20);
  }
  assert.ok(sock, 'the pipe accepts connections before the tighten lands');
  const lines = await new Promise((resolve, reject) => {
    let buf = '';
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('window-call-timeout')); }, 8000);
    sock.on('data', (d) => {
      buf += String(d);
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const parsed = JSON.parse(buf.slice(0, idx));
        buf = buf.slice(idx + 1);
        if (parsed.ready !== undefined) { sock.write(JSON.stringify({ id: 7, call: 'reveal' }) + '\n'); continue; }
        clearTimeout(timer);
        sock.end();
        resolve([parsed]);
        return;
      }
    });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
    // The poll loop already consumed 'connect' — say hello right away.
    sock.write(JSON.stringify({ hello: { token: 'good' } }) + '\n');
  });
  assert.equal(lines[0].error, 'lane_not_ready', 'the window call is refused, not dispatched');
  assert.deepEqual(dispatched, [], 'nothing reached onCall during the window');

  const lane = await lanePromise;
  t.after(() => lane.close());
  assert.equal(lane.verified, true, 'the tighten verified');
  const after = await pipeCall(lane.pipeName, 'good', { id: 8, call: 'swap' });
  assert.deepEqual(after, [{ id: 8, result: { dispatched: 8 } }], 'the gate opens once verified');
  assert.deepEqual(dispatched, [8], 'exactly the post-verification call dispatched');
});

test('fail-closed: an unauthenticated socket is killed by the pre-hello idle timer', async (t) => {
  const dir = tmpDir();
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch {} });
  const helper = writeTightenHelper(dir, GOOD_OUTPUT);
  const lane = await createPipeLane({
    pipeName: `cloak-test-idle-${process.pid}`,
    ownerSid: 'S-1-5-21-11-22-33',
    psExe: process.execPath,
    psArgs: [helper],
    lineIdleMs: 400,
    auth: (token) => token === 'good',
    onCall: async () => ({}),
    log: { security() {}, event() {} },
  });
  t.after(() => lane.close());

  const closed = await new Promise((resolve, reject) => {
    const sock = net.connect(lane.pipeName);
    let saw = null;
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('the idle peer was not closed')); }, 4000);
    sock.on('data', (d) => { if (String(d).includes('auth_timeout')) saw = 'auth_timeout'; });
    sock.on('close', () => { clearTimeout(timer); resolve(saw); });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
  assert.equal(closed, 'auth_timeout', 'the silent peer got the auth_timeout answer before the close');
});

test('fail-closed: a peer that authenticates promptly is NOT killed by the pre-hello timer', async (t) => {
  const dir = tmpDir();
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch {} });
  const helper = writeTightenHelper(dir, GOOD_OUTPUT);
  const lane = await createPipeLane({
    pipeName: `cloak-test-authed-${process.pid}`,
    ownerSid: 'S-1-5-21-11-22-33',
    psExe: process.execPath,
    psArgs: [helper],
    lineIdleMs: 400,
    auth: (token) => token === 'good',
    onCall: async () => ({}),
    log: { security() {}, event() {} },
  });
  t.after(() => lane.close());

  const survived = await new Promise((resolve, reject) => {
    const sock = net.connect(lane.pipeName);
    let buf = '';
    let done = false;
    const finish = (v) => { if (!done) { done = true; clearTimeout(timer); sock.destroy(); resolve(v); } };
    const timer = setTimeout(() => finish(true), 1200);
    sock.on('data', (d) => {
      buf += String(d);
      if (buf.includes('"ready":true')) finish(true);
      if (buf.includes('auth_timeout')) finish(false);
    });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
    sock.on('connect', () => sock.write(JSON.stringify({ hello: { token: 'good' } }) + '\n'));
  });
  assert.equal(survived, true, 'the authenticated socket stays open past the pre-hello window');
});

// The SYSTEM attest lane (2026-11-22 boundary fix): D:P(A;;GA;;;SY). No owner SID,
// no Administrators, no World. The verifier is strict so a mis-tightened lane is dead.
test('attest lane: strict SDDL verification admits SYSTEM and rejects owner, BA and World', () => {
  const owner = 'S-1-5-21-3504555498-2189384013-2417783773-1001';
  assert.equal(tightenSddl('set-rc:1 sddl:D:P(A;;FA;;;SY)', true), true, 'SYSTEM-only verifies');
  assert.equal(tightenSddl('set-rc:1 sddl:D:P(A;;0x1f01ff;;;SY)', true), true, 'hex-masked SYSTEM ACE verifies');
  assert.equal(tightenSddl(`set-rc:1 sddl:D:P(A;;GA;;;SY)(A;;GA;;;${owner})`, true), false, 'owner SID reopens the card');
  assert.equal(tightenSddl('set-rc:1 sddl:D:P(A;;GA;;;SY)(A;;GA;;;BA)', true), false, 'Administrators reopens the card');
  assert.equal(tightenSddl('set-rc:1 sddl:D:P(A;;GA;;;SY)(A;;GA;;;WD)', true), false, 'World reopens the card');
  assert.equal(tightenSddl('set-rc:0 sddl:D:P(A;;GA;;;SY)', true), false, 'a failed tighten still fails closed');
});

test('attest lane: a non-SYSTEM trustee spelled as an explicit SID is rejected too', () => {
  // The mnemonic checks (SY/BA/WD/AN) miss the SID spelling of the same trustee. A loose
  // DACL readback must fail closed regardless of which form the kernel reports.
  for (const sid of ['S-1-1-0', 'S-1-5-7', 'S-1-5-32-544', 'S-1-5-11']) {
    assert.equal(tightenSddl(`set-rc:1 sddl:D:P(A;;GA;;;SY)(A;;GA;;;${sid})`, true), false,
      `${sid} reopens the SYSTEM-only pipe`);
  }
  // An allow ACE with flags is still an allow. Judge its trustee, not just its prefix.
  assert.equal(tightenSddl('set-rc:1 sddl:D:P(A;;GA;;;SY)(A;OICI;GA;;;WD)', true), false,
    'a flagged World allow ACE reopens the SYSTEM-only pipe');
  assert.equal(tightenSddl('set-rc:1 sddl:D:P(A;OICI;GA;;;SY)', true), true,
    'a flagged SYSTEM allow ACE still verifies');
});

test('attest lane: an unverified SYSTEM-only DACL closes the lane to every call', async (t) => {
  const dir = tmpDir();
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch {} });
  const helper = writeTightenHelper(dir, `set-rc:1 sddl:D:P(A;;GA;;;SY)(A;;GA;;;S-1-5-21-11-22-33)`);
  const lane = await createPipeLane({
    pipeName: `cloak-test-attestdead-${process.pid}`,
    aclMode: 'system',
    psExe: process.execPath,
    psArgs: [helper],
    auth: (token) => token === 'good',
    onCall: async (msg) => ({ dispatched: msg.id }),
    log: { security() {}, event() {} },
  });
  t.after(() => lane.close());
  assert.equal(lane.verified, false, 'an owner ACE makes the strict lane unverified');
  const lines = await pipeCall(lane.pipeName, 'good', { id: 1, call: 'attest' });
  assert.equal(lines[0].error, 'lane_closed', 'no call is dispatched through an unverified attest lane');
});

test('attest lane: a SYSTEM-only pipe refuses an owner-peered connection at the kernel', { skip: process.platform !== 'win32' ? 'Windows only' : false }, async (t) => {
  const psExe = `${process.env.SystemRoot || 'C:\\Windows'}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`;
  const lane = await createPipeLane({
    pipeName: `cloak-test-attestacl-${process.pid}`,
    aclMode: 'system',
    ownerSid: 'S-1-5-21-11-22-33', // ignored in strict mode
    psExe,
    auth: (token) => token === 'good',
    onCall: async () => ({}),
    log: { security() {}, event() {} },
  });
  t.after(() => lane.close());
  assert.equal(lane.verified, true, `the real tightener wrote a SYSTEM-only DACL (${lane.sddl})`);
  assert.doesNotMatch(lane.sddl, /S-1-5-21-|;;WD\)|;;BA\)/, 'no owner, World or BA ACE survives');

  const refused = await new Promise((resolve) => {
    const sock = net.connect(lane.pipeName);
    let sawReady = false;
    sock.on('data', (d) => { if (String(d).includes('"ready"')) sawReady = true; });
    sock.on('connect', () => sock.write(JSON.stringify({ hello: { token: 'good' } }) + '\n'));
    sock.on('error', (e) => { sock.destroy(); resolve({ error: e.code || String(e), sawReady }); });
    sock.on('close', () => resolve({ error: 'closed', sawReady }));
    setTimeout(() => { sock.destroy(); resolve({ error: 'timeout', sawReady }); }, 4000);
  });
  assert.notEqual(refused.sawReady, true, 'the owner peer never authenticated');
  assert.ok(['EACCES', 'EPERM', 'ECONNREFUSED', 'ENOENT', 'closed'].includes(refused.error),
    `the owner peer was refused by the DACL (got ${refused.error})`);
});
}

// ---- pipeLaneLineDecoding.test.js ----
{
/** P2 (audit 2026-11-20): line decoding on the pipe lane. Buffer-accumulating reads: a
 *  multi-byte UTF-8 character straddling a TCP segment must survive as that character (the
 *  old `buffer += String(d)` decoded per chunk and turned it into U+FFFD → spurious
 *  bad_json). And tightenSddl must judge hex-masked ACEs and the tightener's set-rc,
 *  failing closed on anything it cannot parse. */

const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const net = require('node:net');
const { createPipeLane, tightenSddl } = require('../../src/service/pipeLane');

const GOOD_OUTPUT = 'set-rc:1 sddl:D:P(A;;FA;;;SY)(A;;GA;;;BA)(A;;GA;;;S-1-5-21-11-22-33)';

function tmpDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-test-pipeenc-'));
}

function writeTightenHelper(dir, output) {
  const p = path.join(dir, `fake-tighten-${Math.random().toString(36).slice(2)}.js`);
  fs.writeFileSync(p, `'use strict';
setTimeout(() => { process.stdout.write(${JSON.stringify(output)}); process.exit(0); }, 0);
`);
  return p;
}

async function openVerifiedLane(t, name, onCall) {
  const dir = tmpDir();
  t.after(() => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch {} });
  const helper = writeTightenHelper(dir, GOOD_OUTPUT);
  const lane = await createPipeLane({
    pipeName: name,
    ownerSid: 'S-1-5-21-11-22-33',
    psExe: process.execPath,
    psArgs: [helper],
    auth: (token) => token === 'good',
    onCall,
    log: { security() {}, event() {} },
  });
  t.after(() => lane.close());
  assert.equal(lane.verified, true, 'the lane verified');
  return lane;
}

test('pipe lines: a multi-byte char split across two writes is decoded whole', async (t) => {
  const seen = [];
  const lane = await openVerifiedLane(t, `cloak-test-utf8-${process.pid}`, async (msg) => { seen.push(msg); return msg; });

  // '€' is E2 82 AC in UTF-8; the first write ends mid-character.
  const part1 = Buffer.concat([Buffer.from('{"id":7,"call":"', 'utf8'), Buffer.from([0xe2, 0x82])]);
  const part2 = Buffer.concat([Buffer.from([0xac]), Buffer.from('","n":"ok"}\n', 'utf8')]);
  const answer = await new Promise((resolve, reject) => {
    const sock = net.connect(lane.pipeName);
    let buf = '';
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('utf8-call-timeout')); }, 5000);
    sock.on('connect', () => { sock.write(JSON.stringify({ hello: { token: 'good' } }) + '\n'); });
    sock.on('data', (d) => {
      buf += String(d);
      if (buf.includes('"ready":true')) { sock.write(part1); setTimeout(() => sock.write(part2), 50); buf = ''; }
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const parsed = JSON.parse(buf.slice(0, idx));
        buf = buf.slice(idx + 1);
        if (parsed.ready !== undefined) continue;
        clearTimeout(timer);
        sock.end();
        resolve(parsed);
        return;
      }
    });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
  });

  assert.deepEqual(seen, [{ id: 7, call: '€', n: 'ok' }], 'the split character arrived intact (no U+FFFD, no bad_json)');
  assert.deepEqual(answer, { id: 7, result: { id: 7, call: '€', n: 'ok' } });
});

test('pipe lines: a call arriving mid-await cannot clobber a pipelined partial line', async (t) => {
  let enteredFirst;
  const firstEntered = new Promise((r) => { enteredFirst = r; });
  let releaseFirst;
  const firstGate = new Promise((r) => { releaseFirst = r; });
  const seen = [];
  const lane = await openVerifiedLane(t, `cloak-test-pipeline-${process.pid}`, async (msg) => {
    seen.push(msg.id);
    if (msg.id === 1) { enteredFirst(); await firstGate; }
    return { id: msg.id, call: msg.call };
  });

  const lines = await new Promise((resolve, reject) => {
    const sock = net.connect(lane.pipeName);
    let buf = '';
    const got = [];
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('pipelined-call-timeout')); }, 5000);
    sock.on('connect', () => sock.write(JSON.stringify({ hello: { token: 'good' } }) + '\n'));
    sock.on('data', (d) => {
      buf += String(d);
      if (buf.includes('"ready":true')) {
        buf = '';
        // First call plus the START of a second line, in one write.
        firstEntered.then(() => { sock.write('ond"}\n'); setTimeout(() => releaseFirst(), 80); });
        sock.write(JSON.stringify({ id: 1, call: 'first' }) + '\n' + '{"id":2,"call":"sec');
        return;
      }
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const parsed = JSON.parse(buf.slice(0, idx));
        buf = buf.slice(idx + 1);
        if (parsed.ready !== undefined) continue;
        if (parsed.id === 1 || parsed.id === 2) got.push(parsed);
        if (got.length === 2) { clearTimeout(timer); sock.end(); resolve(got); return; }
      }
    });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
  });

  assert.deepEqual(seen, [1, 2], 'both pipelined messages reached onCall');
  assert.deepEqual(lines.map(l => l.id).sort(), [1, 2], 'both pipelined calls got their own answer');
  assert.deepEqual(lines.slice().sort((a, b) => a.id - b.id).map(l => l.result?.call), ['first', 'second']);
});

test('pipe lines: garbage still answers bad_json (decoding rework kept the contract)', async (t) => {
  const lane = await openVerifiedLane(t, `cloak-test-badjson-${process.pid}`, async () => ({}));
  const lines = await new Promise((resolve, reject) => {
    const sock = net.connect(lane.pipeName);
    let buf = '';
    let ready = false;
    const timer = setTimeout(() => { sock.destroy(); reject(new Error('bad-json-timeout')); }, 5000);
    sock.on('connect', () => sock.write(JSON.stringify({ hello: { token: 'good' } }) + '\n'));
    sock.on('data', (d) => {
      buf += String(d);
      if (!ready && buf.includes('"ready":true')) { ready = true; buf = ''; sock.write('not json at all\n'); return; }
      let idx;
      while ((idx = buf.indexOf('\n')) >= 0) {
        const parsed = JSON.parse(buf.slice(0, idx));
        buf = buf.slice(idx + 1);
        if (parsed.ready !== undefined) continue;
        clearTimeout(timer);
        sock.end();
        resolve([parsed]);
        return;
      }
    });
    sock.on('error', (e) => { clearTimeout(timer); reject(e); });
  });
  assert.equal(lines[0].error, 'bad_json');
});

test('tightenSddl: hex-masked rights are judged, not missed', () => {
  const owner = 'S-1-5-21-11-22-33';
  assert.equal(tightenSddl(`set-rc:1 sddl:D:P(A;;0x1f01ff;;;SY)(A;;GA;;;BA)(A;;GA;;;${owner})`), true, 'tight hex DACL verifies');
  assert.equal(tightenSddl(`set-rc:1 sddl:D:P(A;;0x1f01ff;;;WD)(A;;GA;;;BA)(A;;GA;;;${owner})`), false, 'a hex Everyone ACE is a world ACE');
  assert.equal(tightenSddl(`set-rc:1 sddl:D:P(A;;GA;;;WD)(A;;FA;;;SY)(A;;GA;;;${owner})`), false, 'two-letter Everyone ACE still refused');
});

test('tightenSddl: set-rc is part of the verdict (a failed tighten can never verify)', () => {
  const owner = 'S-1-5-21-11-22-33';
  // The old code judged only the SDDL text: this output looked tight and verified TRUE
  // even though SetKernelObjectSecurity returned failure (BOOL 0).
  assert.equal(tightenSddl(`set-rc:0 sddl:D:P(A;;FA;;;SY)(A;;GA;;;${owner})`), false, 'set-rc:0 fails closed');
  assert.equal(tightenSddl(`set-rc:1 sddl:D:P(A;;FA;;;SY)(A;;GA;;;${owner})`), true);
});

test('tightenSddl: anything unparseable fails closed', () => {
  assert.equal(tightenSddl(''), false);
  assert.equal(tightenSddl(null), false);
  assert.equal(tightenSddl('spawn-failed'), false);
  assert.equal(tightenSddl('tighten-timeout'), false);
  assert.equal(tightenSddl('D:P(A;;FA;;;SY)'), false, 'a bare SDDL without the set-rc line is unverified');
  assert.equal(tightenSddl('set-rc:1 sddl:unreadable'), false);
});
}

{
const test = require('node:test');
const assert = require('node:assert/strict');
const { createAppCloak } = require('../../src/service/appCloak');

test('probe distinguishes local discovery and DNS refusal from vendor responses', async t => {
  const rec = { id: 'test', reference: 'test', provider: 'fixture', upstream: { baseUrl: 'https://vendor.example/api/v1' } };
  const { probeCredential } = createAppCloak({ ctx: { proxyBaseUrl: 'http://localhost/proxy' }, customProviders: () => new Map() });
  const local = { 'x-cloak-probe-source': 'cloak' };
  let modelsHeaders = local;
  let authHeaders = local;
  let authStatus = 502;
  t.mock.method(globalThis, 'fetch', async (url, init) => {
    if (init.method === 'GET') return Response.json({ data: [] }, { headers: modelsHeaders });
    return Response.json({ error: 'destination_unresolvable' }, { status: authStatus, headers: authHeaders });
  });
  const blocked = await probeCredential(rec);
  assert.equal(blocked.verdict, 'unreachable');
  assert.equal(blocked.status, 0);
  assert.equal(blocked.detail, 'destination-unresolved');
  assert.equal(blocked.authVerdict, 'unknown');
  assert.ok(!blocked.steps.some(s => s.step === 'vendor' && s.ok));
  assert.equal((await probeCredential(rec, { protocol: 'openai' })).detail, 'destination-unresolved');
  authHeaders = {};
  assert.equal((await probeCredential(rec)).verdict, 'vendor-error');
  modelsHeaders = {};
  assert.equal((await probeCredential(rec)).verdict, 'reachable');
  modelsHeaders = local;
  authStatus = 401;
  assert.equal((await probeCredential(rec)).verdict, 'auth-rejected');
  authStatus = 200;
  assert.equal((await probeCredential(rec)).verdict, 'working');
});
}

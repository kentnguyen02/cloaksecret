'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { approvedDeepFile, MAX_FILE_BYTES } = require('../../src/cloak-core/agentDiscovery');
const { createDeepScan } = require('../../src/service/deepScan');

test('activity deep scan keeps one operation identity and a terminal receipt on cancellation', t => {
  const scope = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-deep-receipt-'));
  t.after(() => fs.rmSync(scope, { recursive: true, force: true }));
  const file = path.join(scope, 'config.json');
  fs.writeFileSync(file, Buffer.alloc(MAX_FILE_BYTES + 1, 0x20));
  const candidate = approvedDeepFile(file, scope);
  const updates = [];
  const scan = createDeepScan({ inspect: () => ({ parseOk: true }), onComplete: () => {},
    onUpdate: job => { updates.push(job); return job.status !== 'running' ? { id: 'terminal-receipt' } : null; },
  });
  t.after(() => scan.close());
  const start = scan.start('example', [{ ...candidate, scope, format: 'json' }]).job;
  assert.match(start.operationId || '', /^[a-f0-9]{32}$/);
  const cancelled = scan.cancel('example');
  assert.equal(cancelled.operationId, start.operationId);
  assert.equal(cancelled.historyEventId, 'terminal-receipt');
  assert.equal(scan.cancel('example').historyEventId, 'terminal-receipt');
  assert.equal(updates.filter(job => job.status === 'cancelled').length, 1);
});

test('Deep Scan skips parsing when cancelled during the post-read file check', async t => {
  const scope = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-deep-cancel-'));
  t.after(() => fs.rmSync(scope, { recursive: true, force: true }));
  const file = path.join(scope, 'config.yaml');
  fs.writeFileSync(file, 'providers: {}\n');
  const candidate = approvedDeepFile(file, scope, true);
  const inspect = t.mock.fn(() => ({ parseOk: true }));
  const scan = createDeepScan({ inspect, onUpdate: () => {}, onComplete: () => {} });
  t.after(() => scan.close());
  let resolveClosed;
  const closed = new Promise(resolve => { resolveClosed = resolve; });
  const open = fs.promises.open;
  t.mock.method(fs.promises, 'open', async (name, ...args) => {
    const handle = await open(name, ...args);
    if (name !== file) return handle;
    const stat = handle.stat.bind(handle);
    const close = handle.close.bind(handle);
    let checks = 0;
    handle.stat = async () => {
      const result = await stat();
      if (++checks === 2) scan.cancel('example');
      return result;
    };
    handle.close = async () => { await close(); resolveClosed(); };
    return handle;
  });
  scan.start('example', [{ ...candidate, scope, format: 'yaml', reason: 'missing-endpoint' }]);
  await closed;
  assert.equal(scan.list()[0].status, 'cancelled');
  assert.equal(scan.approvals.has('example'), false);
  assert.equal(inspect.mock.callCount(), 0);
});

function endpointCandidate(t) {
  const scope = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-deep-endpoint-'));
  t.after(() => fs.rmSync(scope, { recursive: true, force: true }));
  const file = path.join(scope, 'config.yaml');
  fs.writeFileSync(file, 'providers: {}\n');
  return { ...approvedDeepFile(file, scope, true), scope, format: 'yaml', reason: 'missing-endpoint' };
}

test('Deep Scan drops completed approvals when scope changes without another scan', async t => {
  const candidate = endpointCandidate(t);
  let revision = 'approved';
  let resolveComplete;
  const complete = new Promise(resolve => { resolveComplete = resolve; });
  const scan = createDeepScan({
    scopeRevision: () => revision, inspect: () => ({ parseOk: true }),
    onUpdate: () => {}, onComplete: resolveComplete,
  });
  t.after(() => scan.close());
  scan.start('example', [candidate], revision);
  await complete;
  assert.equal(scan.approvals.get('example').get(candidate.file), candidate.stamp);
  revision = 'revoked';
  assert.equal(scan.approvals.has('example'), false);
});

test('Deep Scan cancellation from the last progress update is terminal', async t => {
  const candidate = endpointCandidate(t);
  const statuses = [];
  let resolveTerminal;
  const terminal = new Promise(resolve => { resolveTerminal = resolve; });
  const onComplete = t.mock.fn();
  const scan = createDeepScan({
    inspect: () => ({ parseOk: true }), onComplete,
    onUpdate: job => {
      if (job.status !== 'running') {
        statuses.push(job.status);
        resolveTerminal();
      } else if (job.completedFiles === job.totalFiles) scan.cancel(job.appId);
    },
  });
  t.after(() => scan.close());
  scan.start('example', [candidate]);
  await terminal;
  assert.deepEqual(statuses, ['cancelled']);
  assert.equal(scan.approvals.has('example'), false);
  assert.equal(onComplete.mock.callCount(), 0);
});

test('deep scan fails when no selected config can be parsed', async (t) => {
  const scope = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-deep-outcome-'));
  t.after(() => fs.rmSync(scope, { recursive: true, force: true }));
  const file = path.join(scope, 'config.json');
  fs.writeFileSync(file, Buffer.alloc(MAX_FILE_BYTES + 1, 0x20));
  const candidate = approvedDeepFile(file, scope);
  assert.ok(candidate);
  let complete = 0;
  let resolveTerminal;
  const terminal = new Promise(resolve => { resolveTerminal = resolve; });
  const scan = createDeepScan({
    inspect: () => ({ parseOk: false }),
    onUpdate: job => { if (job.status !== 'running') resolveTerminal(job); },
    onComplete: () => { complete++; },
  });
  t.after(() => scan.close());
  assert.equal(scan.start('example', [{ ...candidate, scope, format: 'json' }]).job.status, 'running');
  const result = await terminal;
  assert.equal(result.status, 'failed');
  assert.equal(result.error, 'scan-no-readable-config');
  assert.equal(complete, 0);
  assert.equal(scan.approvals.has('example'), false);
});

test('Deep Scan rechecks approval after opening a selected source and before reading it', async t => {
  const scope = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-deep-scope-'));
  t.after(() => fs.rmSync(scope, { recursive: true, force: true }));
  const file = path.join(scope, 'config.json');
  fs.writeFileSync(file, Buffer.alloc(MAX_FILE_BYTES + 1, 0x20));
  const candidate = approvedDeepFile(file, scope);
  let rev = 'approved';
  let reads = 0;
  const open = fs.promises.open;
  t.mock.method(fs.promises, 'open', async (name, ...args) => {
    const handle = await open(name, ...args);
    if (name === file) {
      rev = 'revoked';
      const read = handle.read.bind(handle);
      handle.read = (...readArgs) => { reads++; return read(...readArgs); };
    }
    return handle;
  });
  let resolveTerminal;
  const terminal = new Promise(resolve => { resolveTerminal = resolve; });
  const scan = createDeepScan({
    inspect: () => ({ parseOk: true }), scopeRevision: () => rev,
    onUpdate: job => { if (job.status !== 'running') resolveTerminal(job); }, onComplete: () => {},
  });
  t.after(() => scan.close());
  assert.equal(scan.start('example', [{ ...candidate, scope, format: 'json' }], rev).job.status, 'running');
  const result = await terminal;
  assert.equal(result.error, 'scope-changed');
  assert.equal(reads, 0);
  assert.equal(scan.approvals.has('example'), false);
});

test('deep scan completes when at least one selected config is readable', async (t) => {
  const scope = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-deep-mixed-'));
  t.after(() => fs.rmSync(scope, { recursive: true, force: true }));
  const candidates = ['bad.json', 'good.json'].map((name, index) => {
    const file = path.join(scope, name);
    fs.writeFileSync(file, Buffer.alloc(MAX_FILE_BYTES + 1, index ? 0x31 : 0x30));
    const candidate = approvedDeepFile(file, scope);
    assert.ok(candidate);
    return { ...candidate, scope, format: 'json' };
  });
  let complete = 0;
  let resolveTerminal;
  const terminal = new Promise(resolve => { resolveTerminal = resolve; });
  const scan = createDeepScan({
    inspect: (_, content) => ({ parseOk: content[0] === '1' }),
    onUpdate: job => { if (job.status !== 'running') resolveTerminal(job); },
    onComplete: () => { complete++; },
  });
  t.after(() => scan.close());
  assert.equal(scan.start('example', candidates).job.status, 'running');
  const result = await terminal;
  assert.equal(result.status, 'completed');
  assert.equal(result.completedFiles, 2);
  assert.equal(complete, 1);
  assert.equal(scan.approvals.get('example').has(candidates[0].file), false);
  assert.equal(scan.approvals.get('example').get(candidates[1].file), candidates[1].stamp);
});

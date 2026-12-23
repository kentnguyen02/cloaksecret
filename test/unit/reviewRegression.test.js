'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { runScan } = require('../../src/service/scan');
const { modelResult } = require('../../src/service/modelResult');

for (const scenario of ['concurrent edit', 'profile outside root', 'invalid UTF-8']) {
  test('scan preserves ' + scenario, async t => {
    const home = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'cloak-test-'));
    t.after(() => fs.rmSync(home, { recursive: true, force: true }));
    const dir = path.join(home, 'repo');
    fs.mkdirSync(dir);
    const file = path.join(dir, '.env');
    const profile = path.join(home, '.bashrc');
    const value = 'OPENAI_API_KEY=sk-' + require('node:crypto').randomBytes(28).toString('hex') + '\n';
    const bytes = Buffer.concat([Buffer.from(value), Buffer.from(scenario === 'invalid UTF-8' ? [35, 233] : [])]);
    fs.writeFileSync(file, bytes);
    fs.writeFileSync(profile, value);
    await runScan({ paths: [dir], home, dataDir: path.join(home, 'data'), fix: true, yes: true, sessions: false,
      stdout(line) {
        if (scenario === 'concurrent edit' && line.trim() === file) fs.appendFileSync(file, 'EDIT=true\n');
      } });
    if (scenario === 'concurrent edit') assert.equal(fs.readFileSync(file, 'utf8'), value + 'EDIT=true\n');
    if (scenario === 'invalid UTF-8') assert.deepEqual(fs.readFileSync(file), bytes);
    if (scenario === 'profile outside root') {
      assert.notEqual(fs.readFileSync(file, 'utf8'), value);
      assert.equal(fs.readFileSync(profile, 'utf8'), value);
    }
  });
}

function observe(...chunks) {
  const result = modelResult(true);
  for (const chunk of chunks) result.write(Buffer.from(chunk));
  return result.finish();
}

test('empty text delta is not model output', () => {
  const body = 'data: {"type":"content_block_delta","delta":{"type":"text_delta","text":""}}\n\ndata: {"type":"message_stop"}\n';
  assert.equal(observe(body), 'unconfirmed');
  assert.equal(observe(body.replace('""', '"ok"')), 'confirmed');
});

test('a stream error survives malformed events across chunks', () => {
  const a = 'data: invalid\n\n', b = 'event: error\ndata: {"type":"error"}\n';
  assert.equal(observe(a + b), 'error');
  assert.equal(observe(a, b), 'error');
});

'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

test('Composer reuses unchanged styles and refuses an incomplete sheet even after a cache hit', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-styles-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const src = path.resolve(__dirname, '../../src/service');
  const service = path.join(dir, 'service');
  const composer = path.join(dir, 'composer');
  fs.mkdirSync(service);
  for (const file of ['composerStyles.js', 'composerStatic.js']) {
    fs.copyFileSync(path.join(src, file), path.join(service, file));
  }
  const { STYLE_FILES } = require(path.join(service, 'composerStyles'));
  const { handleComposerStatic } = require(path.join(service, 'composerStatic'));
  for (const file of STYLE_FILES) {
    const target = path.join(composer, file);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, file + '\n');
  }
  function request() {
    let response;
    handleComposerStatic({ method: 'GET' }, {
      writeHead(status) { assert.equal(status, 200); },
      end(body) { response = body.toString(); },
    }, { pathname: '/style.css' }, (_, status, body) => { response = { status, body }; });
    return response;
  }
  const initial = request();
  const reads = t.mock.method(fs, 'readFileSync');
  assert.equal(request(), initial);
  assert.equal(reads.mock.callCount(), 0);
  const target = path.join(composer, STYLE_FILES[0]);
  fs.appendFileSync(target, 'changed\n');
  assert.equal(request(), initial.replace('\n', '\nchanged\n'));
  fs.unlinkSync(target);
  assert.deepEqual(request(), { status: 500, body: { error: 'static_unavailable' } });
  fs.writeFileSync(target, STYLE_FILES[0] + '\n');
  assert.equal(request(), initial);
});

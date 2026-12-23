'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { modelResult } = require('../../src/service/modelResult');

function observe(body, stream = false) {
  const result = modelResult(stream);
  const bytes = Buffer.from(body);
  for (let i = 0; i < bytes.length; i += 3) result.write(bytes.subarray(i, i + 3));
  return result.finish();
}

test('a completed response needs model output, including tool calls', () => {
  assert.equal(observe('{"status":"completed","output":[{"type":"function_call","name":"search"}]}'), 'confirmed');
  assert.equal(observe('{"status":"completed","output":[]}'), 'unconfirmed');
  assert.equal(observe('{"role":"assistant","type":"message","content":[{"type":"text","text":"ok"}]}'), 'confirmed');
  assert.equal(observe('{"choices":[{"message":{"tool_calls":[{"id":"one"}]}}]}'), 'confirmed');
  assert.equal(observe('<html>OK</html>'), 'unconfirmed');
});

test('stream errors and truncation never become a successful model call', () => {
  const delta = 'data: {"choices":[{"delta":{"content":"tiếng Việt"}}]}\r\n\r\n';
  assert.equal(observe(delta, true), 'unconfirmed');
  assert.equal(observe(delta + 'data: [DONE]\n', true), 'confirmed');
  assert.equal(observe(delta + 'data: {"error":{"message":"failed"}}\n\ndata: [DONE]\n', true), 'error');
  assert.equal(observe('event: error\ndata: {}\n', true), 'error');
  assert.equal(observe('data: [DONE]\n', true), 'unconfirmed');
  assert.equal(observe('data: {"type":"response.completed","response":{"status":"completed","output":[{"type":"message"}]}}\n', true), 'confirmed');
});

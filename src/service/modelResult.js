'use strict';

const { StringDecoder } = require('node:string_decoder');

// Observe scrubbed bytes only. Keep one bounded JSON document or SSE line.
function modelResult(streaming) {
  const decoder = new StringDecoder('utf8');
  let pending = '', rejected = false, output = false, complete = false, unknown = false;
  function inspect(text) {
    if (streaming) {
      if (text.startsWith('event:') && text.slice(6).trim() === 'error') rejected = true;
      if (!text.startsWith('data:')) return;
      text = text.slice(5).trim();
      if (text === '[DONE]') { complete = true; return; }
    }
    if (!text) return;
    let data;
    try { data = JSON.parse(text); } catch { unknown = true; return; }
    if (!data || typeof data !== 'object') return;
    if (data.error || ['error', 'response.failed', 'response.incomplete'].includes(data.type) ||
        data.response?.error || ['failed', 'incomplete'].includes(data.status)) {
      rejected = true;
      return;
    }
    if (Array.isArray(data.choices)) for (const choice of data.choices) {
      const msg = choice?.message || choice?.delta;
      if (choice?.finish_reason === 'error') rejected = true;
      if (msg?.content || msg?.tool_calls?.length || msg?.function_call || msg?.reasoning_content) output = true;
      if (choice?.finish_reason || (!streaming && choice?.message)) complete = true;
    }
    if (data.type === 'message' && data.role === 'assistant' && data.content?.length) output = complete = true;
    if (data.type === 'content_block_delta' && [data.delta?.text, data.delta?.thinking, data.delta?.partial_json]
      .some(value => typeof value === 'string' && value.trim())) output = true;
    if (data.content_block?.type === 'tool_use' && data.content_block.name) output = true;
    if (data.type === 'message_stop') complete = true;
    const response = data.type === 'response.completed' ? data.response : data;
    if (response?.status === 'completed' && response.output?.length) output = complete = true;
  }
  return {
    write(chunk) {
      if (rejected || (unknown && !streaming)) return;
      pending += decoder.write(chunk);
      if (streaming) {
        const lines = pending.split('\n');
        pending = lines.pop();
        for (const line of lines) inspect(line.trim());
      }
      if (pending.length > 1024 * 1024) { pending = ''; unknown = true; }
    },
    finish() {
      if (!unknown || streaming) inspect((pending + decoder.end()).trim());
      return rejected ? 'error' : !unknown && complete && output ? 'confirmed' : 'unconfirmed';
    },
  };
}

module.exports = { modelResult };

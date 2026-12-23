'use strict';

const CLOAK_PROTOCOLS = new Map([
  ['openai', '@ai-sdk/openai-compatible'],
  ['anthropic', '@ai-sdk/anthropic'],
]);
const CLOAK_PROTOCOL_NAMES = new Map([
  ['openai', 'OpenAI-compatible'], ['anthropic', 'Anthropic Messages'],
]);

const HERMES_MODES = new Map([
  ...['chat_completions', 'openai', 'openai_chat', 'openai-chat', 'chat-completions', 'chatcompletions',
    'codex_responses', 'responses', 'openai_responses', 'openai-responses'].map(mode => [mode, 'openai']),
  ...['anthropic_messages', 'anthropic', 'anthropic-messages', 'messages'].map(mode => [mode, 'anthropic']),
]);

function hermesProtocol(mode) {
  return HERMES_MODES.get(mode?.trim()) || 'unsupported';
}

function customProviderId(name, endpoint) {
  let source = String(name || '').trim().slice(0, 80);
  if (!source) {
    try { source = new URL(endpoint).hostname.replace(/^api\./, '').split('.')[0]; }
    catch { return ''; }
  }
  return source.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40);
}

function sameEndpoint(a, b) {
  try { return new URL(a).href.replace(/\/$/, '') === new URL(b).href.replace(/\/$/, ''); }
  catch { return false; }
}

function builtinMatches(app, url) {
  if (!url || !app.builtinTargets) return [];
  return app.builtinTargets.filter(target => sameEndpoint(target.url, url));
}

function resolveProtocol({ url, selected, declared }) {
  const fail = error => ({ protocol: null, error });
  let parsed;
  try { parsed = new URL(url); } catch { return fail('invalid-url'); }
  if (!['https:', 'http:'].includes(parsed.protocol) || parsed.username || parsed.password ||
      parsed.search || parsed.hash) return fail('invalid-url');
  // Recognize unsupported native endpoints without enabling installs.
  const sdk = declared === '@ai-sdk/google' ? 'gemini' : [...CLOAK_PROTOCOLS].find(([, name]) => name === declared)?.[0] || declared;
  const hints = new Set([selected, sdk].filter(Boolean));
  for (const hint of hints) if (hint !== 'gemini' && !CLOAK_PROTOCOLS.has(hint)) return fail('unsupported-protocol');
  let path = parsed.pathname.replace(/\/+$/, '');
  const action = /\/v1\/(messages|chat\/completions)$/.exec(path);
  if (action) {
    hints.add(action[1] === 'messages' ? 'anthropic' : 'openai');
    path = path.slice(0, -action[1].length - 1);
  }
  const googleAction = /\/models\/[\w.-]+:(?:generateContent|streamGenerateContent)$/.exec(path);
  if (googleAction) {
    hints.add('gemini');
    path = path.slice(0, googleAction.index);
  }
  parsed.pathname = path;
  if (parsed.hostname === 'api.anthropic.com' || /\/anthropic(?:\/v1)?$/i.test(path)) hints.add('anthropic');
  if (parsed.hostname === 'api.openai.com' || /\/openai(?:\/v1)?$/i.test(path)) hints.add('openai');
  if (parsed.hostname === 'generativelanguage.googleapis.com' && /\/v1(?:beta)?$/.test(path)) hints.add('gemini');
  if (hints.size > 1) return fail('protocol-conflict');
  if (!hints.size) return fail('protocol-required');
  return { protocol: [...hints][0], baseUrl: parsed.href.replace(/\/$/, '') };
}

function consumerProtocol(app, row, url, requested) {
  const layout = app.providerLayout;
  const id = row?.overridePlan?.id || row?.providerId || row?.providerBlock;
  const source = layout?.providers?.get(id);
  if (layout?.error || source?.error) return { error: layout?.error || source.error };
  if (id && (layout?.disabled?.includes?.(id) || (Array.isArray(layout?.enabled) && !layout.enabled.includes(id)))) {
    return { error: 'provider-disabled' };
  }
  const selected = requested === 'auto' ? undefined : requested;
  const declared = source?.declared || row?.declaredProtocol || row?.catalogueSdk;
  const result = resolveProtocol({ url, selected, declared });
  if (result.protocol && !CLOAK_PROTOCOLS.has(result.protocol)) return { error: 'unsupported-protocol' };
  if (source?.declared && row?.catalogueSdk && result.protocol) {
    return resolveProtocol({ url, selected: result.protocol, declared: row.catalogueSdk });
  }
  if (!requested && !declared && (result.error === 'protocol-required' || !url)) return {};
  return result;
}

if (typeof module !== 'undefined') {
  module.exports = { builtinMatches, customProviderId, sameEndpoint, resolveProtocol, consumerProtocol, hermesProtocol, CLOAK_PROTOCOLS, CLOAK_PROTOCOL_NAMES };
}

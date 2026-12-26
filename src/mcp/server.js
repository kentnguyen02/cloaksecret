'use strict';

// MCP server (Phase 4 item 5, Layer 2): newline-delimited JSON-RPC 2.0 over stdio, so any harness
// can discover Cloak's metadata and explicitly scoped consumer tools at runtime. No tool accepts
// or returns plaintext; mutations require a short-lived handoff scope created by the dashboard.
// Talks to the service over loopback with the metadata token, never to vault files.

const readline = require('node:readline');
const { classOf } = require('../cloak-core/classify');
const { isReference } = require('../cloak-core/reference');
const { VaultClient } = require('../cloak-core/vaultClient');

const PROTOCOL_VERSION = '2024-11-05';
// package version, so the handshake never drifts from the committed version.
const { version } = require('../../package.json');
const SERVER_INFO = { name: 'cloak', version };

const TOOLS = [
  {
    name: 'classify_reference',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Classify a token: is it a Cloak reference, a public-by-design key, or a secret? Returns { provider, class: ref|pub|svc|llm|unknown, call }. Use before storing or publishing any key-shaped string.',
    inputSchema: {
      type: 'object',
      properties: {
        token: { type: 'string', description: 'The token/key string to classify' },
        name: { type: 'string', description: 'Optional assignment/variable name it was found under (improves classification)' },
      },
      required: ['token'],
    },
  },
  {
    name: 'cloak_lookup_reference',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Look up a CLOAK_REF_* reference in the local Cloak vault: is it real, what provider it routes to, and exactly how to call through the Cloak proxy (base URL + auth header). Returns metadata only - never the underlying secret.',
    inputSchema: {
      type: 'object',
      properties: {
        reference: { type: 'string', description: 'A CLOAK_REF_<PROVIDER>_<hex> reference' },
      },
      required: ['reference'],
    },
  },
  {
    name: 'cloak_vault_status',
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
    description: 'Read-only status of the local Cloak vault: how many credentials, which providers, service health. Use to check that a reference the user mentions should exist.',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'cloak_install_consumer',
    annotations: { readOnlyHint: false, destructiveHint: true, idempotentHint: false, openWorldHint: true },
    description: 'Install a vaulted Cloak reference into only the apps and per-app references approved by a dashboard handoff. The service reuses the existing multi-app installer, never accepts a key value, and returns metadata-only results.',
    inputSchema: {
      type: 'object',
      properties: {
        handoffId: { type: 'string', description: 'Opaque handoff id copied from Cloak' },
        apps: { type: 'array', items: { type: 'string' }, description: 'Subset of approved app ids; omit only to use every approved app' },
        references: { type: 'object', additionalProperties: { type: 'string' }, description: 'Optional per-app CLOAK_REF values copied from the handoff; values must match the approved scope' },
      },
      required: ['handoffId'],
      additionalProperties: false,
    },
  },
  {
    name: 'cloak_verify_consumer',
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
    description: 'Verify only the approved apps in a Cloak handoff by reading reference/protocol/model/proxy metadata, with an optional safe connection probe. Never returns consumer config content or the underlying credential.',
    inputSchema: {
      type: 'object',
      properties: {
        handoffId: { type: 'string', description: 'Opaque handoff id copied from Cloak' },
        apps: { type: 'array', items: { type: 'string' }, description: 'Subset of approved app ids; omit only to verify every approved app' },
        probe: { type: 'boolean', description: 'Also run the existing destination/vendor probe; defaults to false' },
      },
      required: ['handoffId'],
      additionalProperties: false,
    },
  },
];

class McpStdioServer {
  // deps: mcpToken, serviceUrl, log. no token means classification only, vault tools degrade.
  constructor({ mcpToken = null, serviceUrl = null, log = () => {} } = {}) {
    this.log = log;
    let vault = null;
    try {
      vault = new VaultClient({ token: mcpToken, kind: 'mcp', serviceUrl });
    } catch (e) {
      // No mcp token available: classification still works; vault tools report degraded.
      vault = null;
      this.degraded = String(e?.message || 'no mcp token');
    }
    this.vault = vault;
  }

  async dispatch(method, params) {
    if (method === 'initialize') {
      return {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      };
    }
    if (method === 'tools/list') {
      return { tools: TOOLS };
    }
    if (method === 'tools/call') {
      const name = params?.name;
      const args = params?.arguments || {};
      try {
        const result = await this.callTool(name, args);
        return {
          content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
        };
      } catch (e) {
        return {
          content: [{ type: 'text', text: JSON.stringify({ error: String(e?.message || e), tool: name }) }],
          isError: true,
        };
      }
    }
    if (method === 'ping') return {};
    const err = new Error(`Method not found: ${method}`);
    err.code = -32601;
    throw err;
  }

  async callTool(name, args) {
    if (name === 'classify_reference') {
      const token = typeof args?.token === 'string' ? args.token : '';
      if (!token) throw new Error('token is required');
      const c = classOf(token, { name: typeof args?.name === 'string' ? args.name : null });
      const call = c.class === 'ref'
        ? { how: 'POST <cloak-proxy-base>/v1/... with Authorization: Bearer <the reference>', note: 'Ask cloak_lookup_reference for the exact base URL' }
        : c.class === 'pub'
          ? { how: 'No cloaking needed - public-by-design keys ship in client code' }
          : { how: 'Secret: recommend the owner cloak it (Shield/composer). Never send it to a model or put it in shared files as plaintext.' };
      // short tokens reconstruct whole from overlapping slices (audit 2026-11-20: 9 chars, 6+4
      // covers everything). below 16 the answer is a length label, never enough to rebuild one.
      const mask = token.length >= 16 ? `${token.slice(0, 6)}...${token.slice(-4)}` : `${token.length}-char token`;
      return { token: mask, provider: c.provider, class: c.class, publicByDesign: c.publicByDesign, confidence: c.confidence, call };
    }
    if (name === 'cloak_lookup_reference') {
      const reference = typeof args?.reference === 'string' ? args.reference : '';
      if (!isReference(reference)) {
        return { found: false, reason: 'not-a-cloak-reference (expected CLOAK_REF_<PROVIDER>_<32 hex>)' };
      }
      if (!this.vault) return { found: null, degraded: this.degraded || 'vault client unavailable' };
      const list = (await this.vault.recent(1000)).filter(r => r.reference === reference);
      if (list.length === 0) return { found: false, reason: 'not in the local vault' };
      const rec = list[0];
      return {
        found: true,
        provider: rec.provider,
        status: rec.status,
        class: 'svc',
        created: rec.createdAt,
        call: {
          method: 'POST',
          baseUrl: this.vault.serviceUrl + '/proxy',
          headers: { authorization: `Bearer ${reference}` },
          paths: (rec.caps && rec.caps.allowedPathPrefixes) || undefined,
          note: 'Send the reference as the Bearer token to the Cloak proxy; the service injects the real key at the allowlisted destination. Never ask the owner for the underlying key.',
        },
      };
    }
    if (name === 'cloak_vault_status') {
      if (!this.vault) return { degraded: this.degraded || 'vault client unavailable' };
      const list = await this.vault.recent(1000);
      const providers = {};
      for (const r of list) providers[r.provider] = (providers[r.provider] || 0) + 1;
      return { credentialCount: list.length, providers, mode: 'isolated-metadata-only' };
    }
    if (name === 'cloak_install_consumer' || name === 'cloak_verify_consumer') {
      if (!this.vault) return { degraded: this.degraded || 'vault client unavailable' };
      if (typeof args?.handoffId !== 'string' || !/^handoff_[0-9a-f]{32}$/.test(args.handoffId)) {
        throw new Error('handoffId is required');
      }
      if (Object.keys(args || {}).some(key => /^(?:value|secret|token|api[_-]?key|credential(?:value|secret)?|plaintext)$/i.test(key))) {
        throw new Error('raw-secret-not-accepted');
      }
      if (args.apps !== undefined && (!Array.isArray(args.apps) || !args.apps.every(id => typeof id === 'string'))) {
        throw new Error('apps must be an array of app ids');
      }
      if (name === 'cloak_install_consumer') {
        if (args.references !== undefined && (typeof args.references !== 'object' || Array.isArray(args.references))) {
          throw new Error('references must be an object');
        }
        try {
          return await this.vault.request('POST', '/admin/mcp/install', {
            handoffId: args.handoffId, apps: args.apps,
            references: args.references,
          });
        } catch (e) {
          if (typeof e?.body?.error === 'string') throw new Error(e.body.error);
          throw new Error('consumer-install-failed');
        }
      }
      if (args.probe !== undefined && typeof args.probe !== 'boolean') throw new Error('probe must be boolean');
      try {
        return await this.vault.request('POST', '/admin/mcp/verify', {
          handoffId: args.handoffId, apps: args.apps, probe: args.probe === true,
        });
      } catch (e) {
        if (typeof e?.body?.error === 'string') throw new Error(e.body.error);
        throw new Error('consumer-verify-failed');
      }
    }
    throw new Error(`Unknown tool: ${name}`);
  }

  start() {
    this.inflight = 0;
    const rl = readline.createInterface({ input: process.stdin, terminal: false });
    rl.on('line', (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let msg;
      try { msg = JSON.parse(trimmed); } catch {
        this.send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } });
        return;
      }
      this.inflight++;
      this.handleMessage(msg).catch((e) => {
        this.log(`mcp handler error: ${String(e?.message || e).slice(0, 120)}`);
      }).finally(() => { this.inflight--; this._maybeExit(); });
    });
    rl.on('close', () => this._maybeExit(true));
  }

  _maybeExit(stdinClosed = false) {
    // exit only when stdin is closed and no tool call is still in flight: a one-shot pipe must
    // not be killed mid-call.
    if (stdinClosed && this.inflight > 0) {
      const t = setInterval(() => {
        if (this.inflight === 0) { clearInterval(t); process.exit(0); }
      }, 100);
      setTimeout(() => process.exit(0), 30000).unref();
      return;
    }
    if (stdinClosed) process.exit(0);
  }

  async handleMessage(msg) {
    // JSON-RPC 2.0 batch (spec): an array is dispatched per entry and answered with one
    // array reply. an empty batch is a lone -32600 Invalid Request; a notifications-only
    // batch gets no reply. previously arrays were silently dropped, so a spec-conformant
    // batching client hung forever (audit 2026-12-24).
    if (Array.isArray(msg)) {
      if (msg.length === 0) {
        this.send({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } });
        return;
      }
      const replies = [];
      for (const entry of msg) {
        const reply = await this.processMessage(entry);
        if (reply) replies.push(reply);
      }
      if (replies.length > 0) this.send(replies);
      return;
    }
    const reply = await this.processMessage(msg);
    if (reply) this.send(reply);
  }

  // returns the reply object for a request, or null for a notification or a
  // response to our (unused) client-initiated calls. never sends by itself, so
  // the batch path can aggregate per-entry replies into one array.
  async processMessage(msg) {
    const isRequest = typeof msg?.id !== 'undefined' && msg?.method;
    if (!msg?.method) return null; // response to our (unused) client-initiated calls
    if (isRequest) {
      try {
        const result = await this.dispatch(msg.method, msg.params);
        return { jsonrpc: '2.0', id: msg.id, result };
      } catch (e) {
        return { jsonrpc: '2.0', id: msg.id, error: { code: e.code === -32601 ? -32601 : -32603, message: String(e?.message || 'internal error') } };
      }
    }
    return null; // Notifications (no id) are accepted and ignored.
  }

  send(obj) {
    process.stdout.write(JSON.stringify(obj) + '\n');
  }
}

// tokens ride constructor injection or the DPAPI token file, never env (token doctrine 2026-11-20).
// a non-loopback serviceUrl throws inside VaultClient, so a hostile value exits without a trace.
function startMcpStdio({ mcpToken = null, serviceUrl = null, log = (l) => process.stderr.write(l + '\n') } = {}) {
  let server;
  try {
    server = new McpStdioServer({ mcpToken, serviceUrl, log });
  } catch (e) {
    log(`cloak-mcp: refusing to start: ${e?.message || e}`);
    process.exitCode = 1;
    return null;
  }
  server.start();
  return server;
}

module.exports = { startMcpStdio };

'use strict';

// D8 stage 3 (owner plan 2026-12-11): `cloak surface` enroll/list/revoke. Inline writes the
// manifest directly in the user data dir. Isolated goes through the running service, because
// the owner CLI cannot read the vault; the page-token handout is the transport this stage
// owns (the admin token is memory-only). The CLI resolves paths from mode.json and never
// opens the vault itself.

const fs = require('node:fs');
const path = require('node:path');
const readline = require('node:readline');

const { resolveSurfacePath, scanSubcommand, flagValue, VALUE_FLAGS } = require('./cloak-args');
const {
  MAX_SEGMENTS, PROBE_DEPTH, SEAL_LABEL,
  validateEntry, readSurfaceManifest, enrollSurface, revokeSurface, parseVendorDeclaration,
} = require('../src/cloak-core/surfaceManifest');
const { SecretStore } = require('../src/cloak-core/store');
const { layout } = require('../src/cloak-core/cloakPaths');
const { createHistoryStore } = require('../src/cloak-core/history');
const { createSealedHistory } = require('../src/cloak-core/alarmSeal');

const USAGE = [
  'Usage: cloak surface <list|enroll|revoke>',
  '  list                              show the operative manifest',
  '  enroll <app> --from <vendor-file> [--yes]',
  '  revoke <app>',
].join('\n');

function positional(argv, cmd) {
  const i = argv.indexOf(cmd);
  for (let j = i + 1; j >= 0 && j < argv.length; j++) {
    const a = argv[j];
    if (a.startsWith('--')) { if (VALUE_FLAGS.includes(a)) j++; continue; }
    return a;
  }
  return null;
}

// The vault is opened only in inline mode, where the CLI runs as its owner.
function openVault(dataDir) {
  const keyed = ['master.key.dpapi', 'master.key.weak-fallback'].some(f => fs.existsSync(path.join(dataDir, f)));
  if (!keyed || !fs.existsSync(path.join(dataDir, 'secrets.enc'))) return null;
  return new SecretStore(dataDir);
}

function vaultKey(dataDir) {
  const store = openVault(dataDir);
  if (!store) return null;
  try { return store.deriveKey(SEAL_LABEL); } finally { store.zeroize(); }
}

function ask(question, ctx) {
  if (typeof ctx.confirm === 'function') return Promise.resolve(ctx.confirm(question));
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise((resolve) => rl.question(question, (a) => { rl.close(); resolve(/^y(es)?$/i.test(String(a).trim())); }));
}

// ---- the isolated-mode transport (new in this stage) -------------------------------------

async function serviceToken(serviceUrl, fetchImpl) {
  const res = await fetchImpl(serviceUrl + '/session/page-token', { method: 'GET' });
  let body = null;
  try { body = await res.json(); } catch { /* not json */ }
  const token = body && typeof body.pageToken === 'string' ? body.pageToken : '';
  if (!res.ok || !/^[0-9a-f]{64}$/.test(token)) throw new Error('page token handout failed (HTTP ' + res.status + ')');
  return token;
}

async function serviceCall(serviceUrl, method, route, payload, fetchImpl) {
  const token = await serviceToken(serviceUrl, fetchImpl);
  const init = { method, headers: { authorization: 'Bearer ' + token } };
  if (payload !== null && payload !== undefined) {
    init.headers['content-type'] = 'application/json';
    init.body = JSON.stringify(payload);
  }
  const res = await fetchImpl(serviceUrl + route, init);
  let body = {};
  try { body = await res.json(); } catch { /* empty body */ }
  if (!res.ok) throw new Error((body && (body.reason || body.error)) || ('HTTP ' + res.status));
  return body;
}

// ---- commands ---------------------------------------------------------------------------

function printPlan(parsed, target, out) {
  out('Parsed entries:');
  for (const e of parsed) out('  ' + e.app + '  ' + e.path);
  out('Target rows:');
  for (const e of parsed) out('  ' + e.app + ' -> ' + e.path);
  out('Write: ' + target.path + (target.mode === 'isolated' ? ' (isolated vault, through the service)' : ' (inline)'));
  out(`Caps: max ${MAX_SEGMENTS} path segments from the profile root; files probed at depth ${PROBE_DEPTH} below the declared dir`);
}

async function enrollCommand(rest, ctx) {
  const app = positional(rest, 'enroll');
  const from = flagValue(rest, '--from');
  const yes = rest.includes('--yes');
  if (!app || !from) { ctx.err('Usage: cloak surface enroll <app> --from <vendor-file> [--yes]'); return 2; }
  let text;
  try { text = fs.readFileSync(from, 'utf8'); } catch { ctx.err('Cannot read vendor file: ' + from); return 2; }
  let parsed;
  try { parsed = parseVendorDeclaration(text, app); } catch (e) { ctx.err('Refused: ' + e.message); return 2; }
  const target = resolveSurfacePath(ctx.dataDir);
  if (target.error) { ctx.err('Refused: ' + target.error); return 2; }
  const refusals = parsed.map(e => validateEntry(e)).filter(v => !v.ok);
  if (refusals.length) {
    for (const r of refusals) ctx.err(`Refused (${r.reason}): ${r.app} ${r.path}`);
    return 2;
  }
  printPlan(parsed, target, ctx.out);
  if (target.mode === 'isolated' && !target.serviceUrl) {
    ctx.err('Refused: mode.json has no loopback serviceUrl; cannot reach the Cloak service.');
    return 2;
  }
  if (!yes && !(await ask('Enroll these entries? [y/N] ', ctx))) { ctx.out('Nothing enrolled.'); return 1; }
  if (target.mode === 'isolated') {
    try {
      const res = await serviceCall(target.serviceUrl, 'POST', '/admin/surface/enroll', { app, from, entries: parsed }, ctx.fetchImpl);
      ctx.out(`[+] Enrolled ${parsed.length} entr${parsed.length === 1 ? 'y' : 'ies'} for ${app} through the service.`);
      if (res.replacedInvalid) ctx.out('    The previous manifest did not verify; it was replaced.');
      return 0;
    } catch (e) { ctx.err('Enrollment failed: ' + e.message); return 1; }
  }
  const key = ctx.sealKey !== undefined ? ctx.sealKey : vaultKey(ctx.dataDir);
  if (!key) { ctx.err('Refused: no vault at ' + ctx.dataDir + ' (start Cloak once so the master key exists).'); return 2; }
  try {
    const res = enrollSurface({ manifestPath: target.path, app, from, entries: parsed, key, now: ctx.now });
    ctx.out(`[+] Enrolled ${res.entries.length} entr${res.entries.length === 1 ? 'y' : 'ies'} in ${res.path}`);
    if (res.replacedInvalid) ctx.out('    The previous manifest did not verify; it was replaced.');
    return 0;
  } catch (e) { ctx.err('Enrollment failed: ' + e.message); return 1; }
}

async function listCommand(ctx) {
  const target = resolveSurfacePath(ctx.dataDir);
  if (target.error) { ctx.err('Refused: ' + target.error); return 2; }
  if (target.mode === 'isolated') {
    if (!target.serviceUrl) { ctx.err('Refused: mode.json has no loopback serviceUrl; cannot reach the Cloak service.'); return 2; }
    try {
      const res = await serviceCall(target.serviceUrl, 'GET', '/admin/surface', null, ctx.fetchImpl);
      ctx.out('Manifest: ' + (res.path || target.path) + ' (isolated)');
      ctx.out('Seal: ' + res.seal);
      for (const e of res.entries || []) ctx.out('  ' + e.app + '  ' + e.path + (e.enrolledAt ? '  (' + e.enrolledAt + ')' : ''));
      for (const r of res.refusals || []) ctx.out('  refused ' + r.app + '  ' + r.path + '  [' + r.reason + ']');
      return 0;
    } catch (e) { ctx.err('List failed: ' + e.message); return 1; }
  }
  const key = ctx.sealKey !== undefined ? ctx.sealKey : vaultKey(ctx.dataDir);
  const view = readSurfaceManifest({ manifestPath: target.path, key });
  ctx.out('Manifest: ' + target.path + (view.present ? '' : ' (none)'));
  ctx.out('Seal: ' + view.seal);
  for (const e of view.entries) ctx.out('  ' + e.app + '  ' + e.path + (e.enrolledAt ? '  (' + e.enrolledAt + ')' : ''));
  for (const r of view.refusals) ctx.out('  refused ' + r.app + '  ' + r.path + '  [' + r.reason + ']');
  return 0;
}

async function revokeCommand(rest, ctx) {
  const app = positional(rest, 'revoke');
  if (!app) { ctx.err('Usage: cloak surface revoke <app>'); return 2; }
  const target = resolveSurfacePath(ctx.dataDir);
  if (target.error) { ctx.err('Refused: ' + target.error); return 2; }
  if (target.mode === 'isolated') {
    if (!target.serviceUrl) { ctx.err('Refused: mode.json has no loopback serviceUrl; cannot reach the Cloak service.'); return 2; }
    try {
      const res = await serviceCall(target.serviceUrl, 'POST', '/admin/surface/revoke', { app }, ctx.fetchImpl);
      ctx.out(res.removed ? `[+] Removed ${res.removed} entr${res.removed === 1 ? 'y' : 'ies'} for ${app}.` : `No entries for ${app}.`);
      return 0;
    } catch (e) { ctx.err('Revoke failed: ' + e.message); return 1; }
  }
  const store = ctx.sealKey !== undefined && ctx.history !== undefined ? null : openVault(ctx.dataDir);
  if (!store && (ctx.sealKey === undefined || ctx.history === undefined)) {
    ctx.err('Refused: no vault at ' + ctx.dataDir + ' (start Cloak once so the master key exists).');
    return 2;
  }
  try {
    const key = ctx.sealKey !== undefined ? ctx.sealKey : store.deriveKey(SEAL_LABEL);
    let history = ctx.history;
    if (history === undefined) {
      const auditDir = layout(ctx.dataDir).auditDir;
      fs.mkdirSync(auditDir, { recursive: true });
      // sealed like the service's trail, so one appended event never breaks its chain
      history = createSealedHistory(createHistoryStore(auditDir), { masterKey: store.masterKey });
    }
    const res = revokeSurface({ manifestPath: target.path, app, key, history });
    ctx.out(res.removed ? `[+] Removed ${res.removed} entr${res.removed === 1 ? 'y' : 'ies'} for ${app}.` : `No entries for ${app}.`);
    return 0;
  } catch (e) { ctx.err('Revoke failed: ' + e.message); return 1; }
  finally { if (store) store.zeroize(); }
}

async function runSurfaceCommand(argv, opts = {}) {
  const ctx = {
    dataDir: path.resolve(opts.dataDir || process.cwd()),
    out: typeof opts.stdout === 'function' ? opts.stdout : (l) => console.log(l),
    err: typeof opts.stderr === 'function' ? opts.stderr : (l) => console.error(l),
    fetchImpl: opts.fetchImpl || ((url, init) => globalThis.fetch(url, init)),
    confirm: opts.confirm,
    sealKey: opts.sealKey,
    history: opts.history,
    now: opts.now,
  };
  const rest = argv.slice(Math.max(0, argv.indexOf('surface') + 1));
  const cmd = scanSubcommand(rest) || 'list';
  if (cmd === 'help' || rest.includes('--help')) { ctx.out(USAGE); return 0; }
  if (cmd === 'enroll') return enrollCommand(rest, ctx);
  if (cmd === 'revoke') return revokeCommand(rest, ctx);
  if (cmd === 'list') return listCommand(ctx);
  ctx.err('Unknown surface command: ' + cmd);
  ctx.err(USAGE);
  return 2;
}

module.exports = { runSurfaceCommand, USAGE, serviceCall };

#!/usr/bin/env node
'use strict';

/**
 * One-shot vault migration for Stage 2 Option A activation. Run by scripts/setup-isolation.ps1
 * inside the owner's elevated session: reads the OLD (pre-isolation) vault — readable by the
 * owner's DPAPI — and pushes the credentials into the isolated service over loopback /migrate
 * with the one-time migration key. Plaintext crosses loopback once, inside this process, then
 * is gone. Nothing is printed but counts.
 *
 * The key arrives on STDIN (--key-stdin): a one-shot vault key on the command line is
 * WMI-readable by any same-user process (audit 2026-11-20), so the command-line form is gone.
 *
 * Usage: echo <key> | node scripts/migrate-push.js --from <old-data-dir> --url http://127.0.0.1:8787 --key-stdin
 */

const fs = require('node:fs');

function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  return i !== -1 && process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[i + 1] : null;
}

function keyFromStdin() {
  try { return fs.readFileSync(0, 'utf8').trim(); } catch { return ''; }
}

(async () => {
  const from = arg('from');
  const url = (arg('url') || 'http://127.0.0.1:8787').replace(/\/+$/, '');
  const checkOnly = process.argv.includes('--check-only');
  const key = checkOnly ? null : keyFromStdin();
  if (!from || (!checkOnly && !key)) {
    console.error('Usage: echo <migrate-key> | node scripts/migrate-push.js --from <old-data-dir> --url <service-url> --key-stdin');
    process.exit(2);
  }
  if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(url) || Number(new URL(url).port) < 1024) throw Error('Invalid local service');
  const { SecretStore } = require('../src/cloak-core/store');
  const { Registry } = require('../src/cloak-core/registry');

  const store = new SecretStore(from);
  const registry = new Registry(from, { masterKeyProvider: () => store.masterKey });
  const out = [];
  for (const rec of registry.list()) {
    if (rec.decoy || rec.status !== 'active') continue;
    const row = registry.get(rec.id);
    if (!row || row.bindings?.length || row.pausedSlots?.length || row.upstream) {
      throw Error('Review existing routes before isolation');
    }
    if (!store.has(rec.id)) throw Error('Missing source credential');
    const value = store.get(rec.id);
    if (!value) throw Error('Unreadable credential');
    out.push({
      value,
      provider: rec.provider,
      reference: rec.reference,
      label: rec.label || 'migrated from pre-isolation vault',
    });
  }
  if (out.length > 1000 || new Set(out.map(item => item.value)).size !== out.length) throw Error('Migration would skip credentials');
  if (checkOnly) return;

  const res = await fetch(`${url}/migrate`, {
    method: 'POST',
    redirect: 'error',
    signal: AbortSignal.timeout(30000),
    headers: { 'content-type': 'application/json', 'x-migrate-key': key },
    body: JSON.stringify({ credentials: out }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok || body.migrated !== out.length) throw Error('Incomplete migration');
  console.log(`MIGRATE_RESULT ${res.status} ${JSON.stringify({ migrated: body.migrated })}`);
})().catch(() => { console.error('MIGRATE_FAIL Review the source Vault and its connections.'); process.exit(1); });

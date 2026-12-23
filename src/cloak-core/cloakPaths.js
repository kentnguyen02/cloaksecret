'use strict';

// where every cloak artifact lives and which boundary holds it (audit 2026-11-28, F08-2).
// root = the vault (ciphertext, master key, registry, decoys), gates/ = what authorises,
// audit/ = what records. each root gets its own explicit ACL instead of inherited profile rights.
// inline mode the real boundary is still the account; isolated mode (SYSTEM vault) is the wall.

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const GATES_DIRNAME = 'gates';
const AUDIT_DIRNAME = 'audit';

// artifact catalog. the boundary map doc is generated from this table, so it cannot drift.
// boundary: who can reach the row on a default install. why: what a read costs.
const ARTIFACTS = [
  {
    id: 'ciphertext', file: 'secrets.enc', dir: 'root', acl: 'dir',
    boundary: 'the account (inline) / SYSTEM (isolated)',
    why: 'every key, AES-256-GCM; useless without the master key',
  },
  {
    id: 'master-key', file: 'master.key.dpapi', dir: 'root', acl: 'file',
    boundary: 'the account (inline) / SYSTEM (isolated)',
    why: 'unwraps the ciphertext; DPAPI CurrentUser makes it machine+user bound',
  },
  {
    id: 'master-key-weak', file: 'master.key.weak-fallback', dir: 'root', acl: 'file',
    boundary: 'the account (inline) / SYSTEM (isolated)',
    why: 'plain key beside the ciphertext: this vault directory is portable (A5)',
  },
  {
    id: 'registry', file: 'registry.enc', dir: 'root', acl: 'dir',
    boundary: 'the account (inline) / SYSTEM (isolated)',
    why: 'references, providers and bindings (metadata, not material)',
  },
  {
    id: 'decoy-map', file: 'decoys.json', dir: 'root', acl: 'dir',
    boundary: 'the account (inline) / SYSTEM (isolated)',
    why: 'which ids were planted as decoys: the list a thief would filter on',
  },
  {
    id: 'shield-token', file: 'shield-token.json', dir: 'gates', acl: 'file',
    boundary: 'the account (inline) / SYSTEM (isolated)',
    why: 'the shield scope. Since A1/A1-R it is NOT the reveal gate: the kernel pid is',
  },
  {
    id: 'mcp-token', file: 'mcp-token.json', dir: 'gates', acl: 'file',
    boundary: 'the account (inline) / SYSTEM (isolated)',
    why: 'the mcp scope: metadata only, no reveal path',
  },
  {
    id: 'history', file: 'history.jsonl', dir: 'audit', acl: 'dir',
    boundary: 'the account (inline) / SYSTEM (isolated)',
    why: 'the alarm trail: decoy hits, reveals, strikes. Hash-chained per boot (F08-3)',
  },
  {
    id: 'service-log', file: 'service.log', dir: 'audit', acl: 'dir',
    boundary: 'the account (inline) / SYSTEM (isolated)',
    why: 'the service log; shape-masked values only',
  },
  {
    id: 'shield-log', file: 'shield.log', dir: 'root', acl: 'dir',
    boundary: 'the account (inline) / SYSTEM (isolated)',
    why: 'written by the Shield process (run.js), not by this service; key-SHAPE masked',
  },
  {
    id: 'shield-pid', file: 'shield.pid', dir: 'root', acl: 'file',
    boundary: 'the account (inline) / SYSTEM (isolated)',
    why: 'liveness only since A1: no longer decides any reveal hop, so its writability is moot',
  },
];

function layout(dataDir) {
  const root = path.resolve(dataDir);
  return {
    root,
    gatesDir: path.join(root, GATES_DIRNAME),
    auditDir: path.join(root, AUDIT_DIRNAME),
  };
}

function dirFor(layoutObj, kind) {
  if (kind === 'gates') return layoutObj.gatesDir;
  if (kind === 'audit') return layoutObj.auditDir;
  return layoutObj.root;
}

// replace the inherited DACL with full control for owner and SYSTEM. (OI)(CI) makes later files
// inherit the same two entries. windows only. failures are reported, never thrown: an ACL is
// hardening, not a boot gate.
function applyDirAcl(target) {
  if (process.platform !== 'win32') return { ok: true, applied: false, acl: 'posix (mode bits apply)' };
  const owner = process.env.USERDOMAIN && process.env.USERNAME
    ? `${process.env.USERDOMAIN}\\${process.env.USERNAME}`
    : (process.env.USERNAME || '');
  const grants = [owner ? `${owner}:(OI)(CI)F` : null, 'SYSTEM:(OI)(CI)F'].filter(Boolean);
  let res = null;
  try {
    res = spawnSync('icacls.exe', [target, '/inheritance:r', '/grant:r', ...grants], { encoding: 'utf8', windowsHide: true, timeout: 15000 });
  } catch (e) {
    res = { error: e };
  }
  if (res && !res.error && res.status === 0) return { ok: true, applied: true, acl: aclOf(target).summary };
  const why = String((res && ((res.error && res.error.message) || res.stderr || res.stdout)) || 'icacls failed').trim().slice(0, 300);
  return { ok: false, applied: false, acl: why };
}

/** read the DACL back as the kernel reports it: the evidence is the ACL, not our intent. */
function aclOf(target) {
  if (process.platform !== 'win32') return { trustees: [], summary: 'posix', raw: '' };
  let out = '';
  try {
    const res = spawnSync('icacls.exe', [target], { encoding: 'utf8', windowsHide: true, timeout: 15000 });
    out = String((res && (res.stdout || res.stderr)) || '');
  } catch { out = ''; }
  // icacls prints the path first, then one trustee per line: strip it so the first trustee survives.
  const body = out.split(target).join(' ');
  const entries = body.split(/\r?\n/)
    .map((l) => l.replace(/\s+/g, ' ').trim())
    .filter((l) => l && !/^Successfully processed/i.test(l));
  const trustees = entries.map((l) => l.split(':')[0].trim()).filter(Boolean);
  return { trustees, summary: entries.join(' | ').slice(0, 400), raw: out.trim() };
}

/** create the narrowed roots and move pre-layout files in. idempotent, safe on every boot.
 *  returns the layout plus anything that failed; this module owns no logger. */
function ensureLayout(dataDir) {
  const l = layout(dataDir);
  const notes = [];
  // 4.3 (OWASP re-grade): narrow the root only when THIS call creates it, creation is when the
  // inherited ACEs are ours to replace. SecretStore applies it on later opens.
  const rootExisted = fs.existsSync(l.root);
  const dirs = [l.gatesDir, l.auditDir];
  if (!rootExisted) dirs.unshift(l.root);
  for (const d of dirs) {
    try {
      fs.mkdirSync(d, { recursive: true });
    } catch (e) {
      notes.push(`mkdir-failed ${d}: ${String(e && e.message || e).slice(0, 120)}`);
      continue;
    }
    const acl = applyDirAcl(d);
    if (!acl.ok) notes.push(`acl-failed ${d}: ${acl.acl}`);
  }
  const moves = [
    ['shield-token.json', l.gatesDir],
    ['mcp-token.json', l.gatesDir],
    ['shield.token', l.gatesDir],
    ['mcp.token', l.gatesDir],
    ['history.jsonl', l.auditDir],
    ['history.jsonl.1', l.auditDir],
    ['service.log', l.auditDir],
  ];
  for (const [name, destDir] of moves) {
    const from = path.join(l.root, name);
    const to = path.join(destDir, name);
    try {
      if (!fs.existsSync(from) || fs.existsSync(to)) continue;
      fs.renameSync(from, to);
      notes.push(`migrated ${name} -> ${path.basename(destDir)}/`);
    } catch (e) {
      notes.push(`migrate-failed ${name}: ${String(e && e.message || e).slice(0, 120)}`);
    }
  }
  return { ...l, notes };
}

// one row per artifact: the real dir, its ACL as the kernel reports it, who can reach it, cost.
// inline is the account and isolated is SYSTEM, so the row text differs by vaultMode.
function boundaryMap(dataDir, { vaultMode = 'inline' } = {}) {
  const l = layout(dataDir);
  const acls = new Map();
  const aclFor = (dir) => {
    if (!acls.has(dir)) acls.set(dir, aclOf(dir));
    return acls.get(dir);
  };
  const rows = ARTIFACTS.map((a) => {
    const dir = dirFor(l, a.dir);
    const filePath = path.join(dir, a.file);
    let present = false;
    try { present = fs.existsSync(filePath); } catch { present = false; }
    return {
      id: a.id,
      file: a.file,
      filePath,
      dir,
      dirKind: a.dir,
      present,
      boundary: vaultMode === 'isolated'
        ? 'SYSTEM service; the owner account cannot read the isolated vault'
        : 'the owner account (inline: the service IS the user, so same-user code reaches this)',
      why: a.why,
      acl: present ? aclOf(filePath).summary : aclFor(dir).summary,
      aclSource: present ? 'file' : 'directory (inherit)',
    };
  });
  return {
    dataDir: l.root,
    vaultMode,
    dirs: {
      root: { path: l.root, acl: aclFor(l.root).summary },
      gates: { path: l.gatesDir, acl: aclFor(l.gatesDir).summary },
      audit: { path: l.auditDir, acl: aclFor(l.auditDir).summary },
    },
    rows,
    boundarySentence: vaultMode === 'isolated'
      ? 'Isolated mode: the vault root, gates and audit are SYSTEM-only; the owner account is inside the boundary only for its own copies.'
      : 'Inline mode: ONE boundary — the OS account. Directories buy a narrower ACL per artifact, not a wall: a process running as the owner reads all three.',
  };
}

module.exports = {
  layout,
  ensureLayout,
  boundaryMap,
};

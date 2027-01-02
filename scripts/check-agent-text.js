'use strict';

/**
 * Agent-text drift lint. Prose claims about the code (README, AGENTS.md, skills) rot
 * silently: audit 2026-11-28 A12 found fifteen prose/code contradictions, and the
 * 2026-12-05 audit found verification recipes pointing at DOM ids that no longer exist.
 * This script turns each checkable claim family into a machine assertion so the prose
 * can stay thin. Run: npm run check:docs. CI runs it after npm run check.
 *
 * Enforced set: README.md, AGENTS.md, every .md under skills/, plus the LIVE docs listed
 * below. Dated design records under docs/ are EXEMPT by design (they are history, not living
 * documentation); they are listed as exempt so nobody mistakes silence for agreement.
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const root = path.resolve(__dirname, '..');
const MAX_AGENTS_MD_BYTES = 4096;

// Files whose prose is held to the code. Missing optional entries are skipped.
const ENFORCED = [
  'README.md',
  'AGENTS.md',
  'CLAUDE.md',
  'docs/ROADMAP.md',
];
// Dated records: kept for the owner, never linted, never agent instructions. The directory rule
// is the design (docs/ = history); the one live doc is re-included in ENFORCED above.
const EXEMPT_PATTERNS = [
  /^docs\/(?!ROADMAP\.md$).*\.md$/,
];

// Retired routes and dead DOM handles. Any hit is a regression of a past drift bug.
const BANNED = [
  /session\/client-token/,
  /pagecap\.json/,
  /#btn-update-available/,
  /#btn-cloak-only/,
  /#btn-cloak-send/,
  /#composer\b/,
  /#safe-preview/,
  /#cloaked-list/,
  /#btn-go-back/,
  /#btn-send-anyway/,
];

// Routes whose subpaths are built dynamically: the prefix in src is the contract.
const ROUTE_PREFIX_OK = ['/llm/', '/proxy/'];
// Route literals the code serves but builds from parts, verified by hand and pinned here.
const ROUTE_LITERALS_OK = ['/docs', '/docs/', '/healthz'];
// Runtime state files the app creates in the data dir. Not repo files, never linted.
const RUNTIME_FILES = new Set([
  'providers.json', 'shield-token.json', 'shield-arm.json', 'deploy-stamp.json',
  'AGENTS.md', 'cloak_dark_mode_midnight_copper_smoked_copper_tokens.md',
]);

function read(p) { return fs.readFileSync(path.join(root, p), 'utf8'); }
function exists(p) { return fs.existsSync(path.join(root, p)); }

// ---- corpus: every shipped js plus package.json, as one searchable blob -----------
function walkJs(dir, out) {
  for (const e of fs.readdirSync(path.join(root, dir), { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name === '.git') continue;
    const rel = path.join(dir, e.name);
    if (e.isDirectory()) walkJs(rel, out);
    else if (e.name.endsWith('.js')) out.push(rel);
  }
  return out;
}
const codeFiles = [...walkJs('src', []), ...walkJs('bin', []), ...walkJs('scripts', [])];
const corpus = codeFiles.map(read).join('\n') + '\n' + read('package.json');
const indexHtml = read('src/composer/index.html');
const mcpServer = read('src/mcp/server.js');

const violations = [];
function fail(file, line, token, family, why) {
  violations.push(`${file}:${line}: [${family}] ${token}: ${why}`);
}

// ---- enforced text files, inline spans plus fenced block lines --------------------
function textSpans(file) {
  if (!exists(file)) return null;
  const lines = read(file).split(/\r?\n/);
  const spans = [];
  let inFence = false;
  lines.forEach((raw, i) => {
    const line = i + 1;
    if (/^\s*```/.test(raw)) { inFence = !inFence; return; }
    if (inFence) {
      if (raw.trim() && !/^\s*#/.test(raw)) spans.push({ text: raw, line, block: true });
      return;
    }
    for (const m of raw.matchAll(/`([^`\n]+)`/g)) spans.push({ text: m[1], line, block: false });
  });
  return { file, spans, raw: lines };
}

const enforcedFiles = [...ENFORCED];
(function walkSkills(dir) {
  const d = path.join(root, dir);
  if (!fs.existsSync(d)) return;
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    const rel = path.posix.join(dir, e.name);
    if (e.isDirectory()) walkSkills(rel);
    else if (e.name.endsWith('.md')) enforcedFiles.push(rel);
  }
})('skills');
(function walkDocs() {
  if (!fs.existsSync(path.join(root, 'docs'))) return;
  const seen = new Set(enforcedFiles);
  for (const e of fs.readdirSync(path.join(root, 'docs'), { withFileTypes: true })) {
    if (!e.isFile() || !e.name.endsWith('.md')) continue;
    const rel = `docs/${e.name}`;
    if (seen.has(rel)) continue;
    if (EXEMPT_PATTERNS.some((r) => r.test(rel))) continue;
    enforcedFiles.push(rel); // a new live doc: lint it or move it under a pattern above
  }
})();

const docs = enforcedFiles.map(textSpans).filter(Boolean);

// Invalid UTF-8 decodes to U+FFFD. Double-encoded punctuation can still be valid UTF-8.
const badEncoding = /\uFFFD|\u00C2[\u00A0-\u00BF]|\u00C3[\u0080-\u00BF]|\u00E2(?:\u0080|\u20AC)[^\s]|\u00EF\u00BB\u00BF/u;
for (const d of docs) {
  d.raw.forEach((line, i) => {
    if (badEncoding.test(line)) {
      fail(d.file, i + 1, 'UTF-8', 'encoding', 'check for invalid bytes or double-encoded text');
    }
  });
}

// ---- family: CLI subcommands (dispatch vs --help vs prose) -------------------------
const binMain = read('bin/cloak.js');
const dispatch = [...binMain.matchAll(/sub === '([a-z-]+)'/g)].map((m) => m[1]);
const helpRes = spawnSync(process.execPath, [path.join(root, 'bin', 'cloak.js'), '--help'], {
  encoding: 'utf8', timeout: 30000, windowsHide: true,
});
if (helpRes.status !== 0) violations.push('cli: `node bin/cloak.js --help` must exit 0');
else {
  for (const sub of dispatch) {
    if (sub === 'help') continue; // internal alias, documented by --help itself
    if (!helpRes.stdout.includes(sub)) violations.push(`cli: --help does not list subcommand '${sub}'`);
  }
}
for (const d of docs) {
  for (const s of d.spans) {
    const m = /^(?:node )?(?:bin\/cloak\.js )?cloak ([a-z][a-z-]+)/.exec(s.text);
    if (!m) continue;
    if (!dispatch.includes(m[1]) && m[1] !== 'help') {
      fail(d.file, s.line, m[1], 'cli', 'prose names a subcommand the CLI does not dispatch');
    }
  }
}

// ---- family: DOM ids in prose must exist in the served page ------------------------
for (const d of docs) {
  for (const s of d.spans) {
    if (!s.text.startsWith('#')) continue;
    const m = /^#([a-z][a-z0-9-]*)/.exec(s.text);
    if (!m) continue;
    const id = m[1];
    if (/^[0-9a-f]{3,8}$/i.test(id)) continue; // hex colour, not a handle
    if (!indexHtml.includes(`id="${id}"`)) {
      fail(d.file, s.line, `#${id}`, 'dom', 'handle does not exist in src/composer/index.html');
    }
  }
}

// ---- family: routes named in prose must be served by src ---------------------------
for (const d of docs) {
  for (const s of d.spans) {
    if (!s.text.startsWith('/')) continue;
    let route = s.text.split(/[\s`]/)[0].replace(/\*+$/, '').replace(/…$/, '');
    route = route.replace(/#.*$/, '').replace(/<[^>]*>/g, '').replace(/\/+$/, '');
    route = '/' + route.replace(/^\/+/, '');
    if (route === '/' || route.length < 3) continue;
    if (/\.(md|js|html|css|json|txt)$/.test(route)) continue; // file path, checked by the path family
    if (ROUTE_PREFIX_OK.some((p) => route.startsWith(p))) continue;
    if (ROUTE_LITERALS_OK.includes(route)) continue;
    if (!corpus.includes(`'${route}'`) && !corpus.includes(`"${route}"`) && !corpus.includes(route)) {
      fail(d.file, s.line, route, 'route', 'route literal not found in src/bin/scripts');
    }
  }
}

// ---- family: CLOAK_* env vars and base-URL vars ------------------------------------
for (const d of docs) {
  for (const s of d.spans) {
    for (const m of s.text.matchAll(/\bCLOAK_[A-Z0-9_]+/g)) {
      if (!corpus.includes(m[0])) {
        fail(d.file, s.line, m[0], 'env', 'env var not found in src/bin/scripts');
      }
    }
    for (const m of s.text.matchAll(/\b(ANTHROPIC_BASE_URL|OPENAI_BASE_URL|OPENAI_API_BASE|GOOGLE_GEMINI_BASE_URL)\b/g)) {
      if (!read('src/service/sessionEnv.js').includes(m[1])) {
        fail(d.file, s.line, m[1], 'env', 'base-URL var not set by sessionEnv.js');
      }
    }
  }
}

// ---- family: MCP tool names ---------------------------------------------------------
const MCP_TOOLS = ['classify_reference', 'cloak_lookup_reference', 'cloak_vault_status'];
for (const t of MCP_TOOLS) {
  if (!mcpServer.includes(t)) violations.push(`mcp: tool '${t}' missing from src/mcp/server.js`);
}

// ---- family: error and status literals ----------------------------------------------
const LITERALS = [
  'invalid_reference', 'reference_revoked', 'unknown_provider', 'destination_not_allowed',
  'reveal_needs_broker', 'mock_provider_disabled', 'demo_provider_disabled',
  'CLOAK_REF_', 'AES-256-GCM',
];
for (const lit of LITERALS) {
  if (!corpus.includes(lit)) violations.push(`literal: '${lit}' not found in src/bin/scripts`);
}

// ---- family: version claims match package.json --------------------------------------
const pkg = JSON.parse(read('package.json'));
for (const d of docs) {
  d.raw.forEach((raw, i) => {
    for (const m of raw.matchAll(/\b0\.1\.\d+\b/g)) {
      if (m[0] !== pkg.version) {
        fail(d.file, i + 1, m[0], 'version', `prose version does not match package.json (${pkg.version})`);
      }
    }
  });
}

// ---- family: cited file paths must exist on disk ------------------------------------
const fileIndex = new Map(); // relative path -> true
const baseMap = new Map();   // basename -> [relative paths]
(function indexTree(dir) {
  const d = path.join(root, dir);
  if (!fs.existsSync(d)) return;
  for (const e of fs.readdirSync(d, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name === '.git') continue;
    const rel = path.posix.join(dir, e.name);
    if (e.isDirectory()) indexTree(rel);
    else {
      fileIndex.set(rel, true);
      if (!baseMap.has(e.name)) baseMap.set(e.name, []);
      baseMap.get(e.name).push(rel);
    }
  }
})('.');
function resolveRepoPath(p, fromDir) {
  const clean = p.replace(/^\.\//, '');
  if (fileIndex.has(clean)) return true;
  if (fromDir && fileIndex.has(path.posix.normalize(path.posix.join(fromDir, clean)))) return true;
  return baseMap.has(path.posix.basename(clean));
}
for (const d of docs) {
  for (const s of d.spans) {
    if (/^[~%]/.test(s.text) || /:\/\//.test(s.text)) continue;
    if (/^[A-Za-z0-9_.\-\/]+\.(?:js|ps1|html|css|json):\d+/.test(s.text)) continue; // cite family owns it
    if (s.text.startsWith('artifacts/')) continue; // run output, created by the recipe itself
    const m = /^(\.?[A-Za-z0-9_][A-Za-z0-9_.\-\/]*)\.(js|ps1|md|html|css|json|ya?ml|ttf|ico|png|svg|txt|cmd|sh|mjs|cjs)\b/.exec(s.text);
    if (!m) continue;
    const p = m[1] + '.' + m[2];
    if (p === 'package.json' || p === 'LICENSE') continue;
    if (RUNTIME_FILES.has(p)) continue;
    if (!resolveRepoPath(p, path.posix.dirname(d.file))) {
      fail(d.file, s.line, p, 'path', 'cited file does not exist in the repo');
    }
  }
}

// ---- family: file:line citations must still be inside the file ----------------------
for (const d of docs) {
  for (const s of d.spans) {
    const m = /^([A-Za-z0-9_.\-\/]+\.(?:js|ps1|html|css|json)):(\d+)(?:-(\d+))?$/.exec(s.text);
    if (!m) continue;
    const file = m[1];
    const end = Number(m[3] || m[2]);
    if (!resolveRepoPath(file)) {
      fail(d.file, s.line, s.text, 'cite', 'cited file does not exist');
      continue;
    }
    // A bare basename resolves to the candidate that can actually contain the cited line.
    let target = file;
    if (!exists(file)) {
      const candidates = baseMap.get(path.posix.basename(file)) || [];
      const fits = candidates.find((rel) => read(rel).split('\n').length >= end);
      target = fits || candidates[0] || '';
    }
    if (!target) {
      fail(d.file, s.line, s.text, 'cite', 'cited file does not exist');
      continue;
    }
    const lineCount = read(target).split('\n').length;
    if (end > lineCount) {
      fail(d.file, s.line, s.text, 'cite', `cited line ${end} is past end of file (${lineCount} lines)`);
    }
  }
}

// ---- family: markdown links to .md files must resolve -------------------------------
for (const d of docs) {
  const dir = path.posix.dirname(d.file);
  d.raw.forEach((raw, i) => {
    for (const m of raw.matchAll(/\]\((\.{0,2}\/?[^)#\s]+\.md)\)/g)) {
      const target = path.posix.normalize(path.posix.join(dir, m[1]));
      if (!exists(target)) fail(d.file, i + 1, m[1], 'link', 'linked doc does not exist');
    }
  });
}

// ---- family: retired names must never come back -------------------------------------
for (const d of docs) {
  d.raw.forEach((raw, i) => {
    for (const b of BANNED) {
      if (b.test(raw)) fail(d.file, i + 1, b.source, 'banned', 'retired route/handle re-introduced');
    }
  });
}

// ---- family: AGENTS.md stays minimal ------------------------------------------------
if (!exists('AGENTS.md') && !exists('.cloak-public-snapshot')) {
  violations.push('agents: AGENTS.md is missing: root instructions live there');
} else if (exists('AGENTS.md')) {
  const size = fs.statSync(path.join(root, 'AGENTS.md')).size;
  if (size > MAX_AGENTS_MD_BYTES) {
    violations.push(`agents: AGENTS.md is ${size} bytes, budget is ${MAX_AGENTS_MD_BYTES}: move facts into checks`);
  }
}

// ---- report -------------------------------------------------------------------------
const exempt = fs.existsSync(path.join(root, 'docs'))
  ? fs.readdirSync(path.join(root, 'docs'))
    .filter((f) => f.endsWith('.md') && !enforcedFiles.includes(`docs/${f}`))
  : [];
console.log(`agent-text: ${enforcedFiles.length} enforced files, ${codeFiles.length} code files in corpus`);
if (exempt.length) console.log(`agent-text: exempt dated records (not linted): ${exempt.join(', ')}`);
if (violations.length) {
  console.error(`agent-text: ${violations.length} drift violation(s):`);
  for (const v of violations) console.error('  ' + v);
  process.exit(1);
}
console.log('agent-text: 0 drift violations');

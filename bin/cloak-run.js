#!/usr/bin/env node
'use strict';

/**
 * cloak run <command...> — run ANY AI coding CLI through Cloak.
 *
 * Starts (or fails closed if it cannot start) a local Cloak service, then launches the
 * command with base-URL env vars pointing at the format-level pass-through routes:
 *   ANTHROPIC_BASE_URL     -> /llm/anthropic/*  (Claude-format)
 *   OPENAI_BASE_URL        -> /llm/openai/*     (OpenAI-format)
 *   OPENAI_API_BASE        -> /llm/openai/*     (legacy name)
 *   GOOGLE_GEMINI_BASE_URL -> /llm/google/*     (Gemini-format)
 *
 * Every model request the CLI makes is scrubbed before the vendor sees it: stored secrets
 * become references; uncloaked likely secrets are auto-cloaked (default) or blocked
 * (CLOAK_AUTOCLOAK=strict). The CLI's own vendor key transits untouched and is never stored.
 *
 * The service uses the same data directory as the composer (one vault, multiple surfaces).
 */

const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { parsePort } = require('./cloak-args');
const { startService } = require('../src/service/server');
const { buildSessionEnv } = require('../src/service/sessionEnv');

function resolveWindowsCommand(cmd) {
  if (process.platform !== 'win32') return null;
  if (path.extname(cmd) && fs.existsSync(cmd)) return cmd; // absolute path given
  const exts = (process.env.PATHEXT || '.COM;.EXE;.BAT;.CMD').split(';');
  const dirs = (process.env.PATH || '').split(';').filter(Boolean);
  for (const dir of dirs) {
    for (const ext of exts) {
      const candidate = path.join(dir, cmd + (path.extname(cmd) ? '' : ext));
      try { if (fs.statSync(candidate).isFile()) return candidate; } catch { /* no */ }
    }
  }
  return null;
}
function parseArgs(argv) {
  const opts = { port: 0, dataDir: null, autocloak: null, command: [] };
  let i = 0;
  for (; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--port' && argv[i + 1]) {
      const raw = argv[++i];
      const port = parsePort(raw);
      if (port === null) {
        console.error('Rejected: --port must be an integer between 1024 and 65535 (got: ' + JSON.stringify(raw) + ').');
        process.exit(2);
      }
      opts.port = port;
      continue;
    }
    if (a === '--data-dir' && argv[i + 1]) { opts.dataDir = argv[++i]; continue; }
    if (a === '--autocloak' && argv[i + 1]) { opts.autocloak = argv[++i]; continue; }
    if (a === '--') { opts.command = argv.slice(i + 1); break; }
    if (a.startsWith('-')) { console.error(`Unknown option: ${a}`); process.exit(2); }
    // First bare word: treat rest (including it) as the command for convenience.
    opts.command = argv.slice(i);
    break;
  }
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.command.length === 0) {
    console.error('Usage: cloak run [--autocloak on|off|strict] -- <ai-cli> [args...]');
    console.error('Example: cloak run -- gemini');
    process.exit(2);
  }

  let svc;
  try {
    svc = await startService({
      port: opts.port,
      dataDir: opts.dataDir,
      quiet: false,
      ...(opts.autocloak ? { autocloakMode: opts.autocloak } : {}),
    });
  } catch (e) {
    // Fail closed: never launch the AI CLI without the protective layer.
    console.error('Cloak: REFUSING to start — the protective service could not start (fail closed).');
    console.error('  Reason:', e.message);
    process.exit(1);
  }

  const base = `http://127.0.0.1:${svc.port}`;
  const childEnv = buildSessionEnv(base);

  console.log(`Cloak session active (port ${svc.port}, autocloak=${svc.ctx.autocloakMode}).`);
  console.log(`  Model traffic: ${base}/llm/{openai,anthropic,google} — scrubbed before the vendor sees it.`);
  console.log(`  Launching: ${opts.command.join(' ')}`);

  let spawnCmd = opts.command[0];
  let spawnArgs = opts.command.slice(1);
  if (process.platform === 'win32') {
    const resolved = resolveWindowsCommand(opts.command[0]);
    if (resolved && /\.(cmd|bat)$/i.test(resolved)) {
      spawnCmd = 'cmd';
      spawnArgs = ['/c', opts.command.map(c => (/\s/.test(c) ? `"${c}"` : c)).join(' ')];
    }
  }

  const child = spawn(spawnCmd, spawnArgs, {
    stdio: 'inherit',
    env: childEnv,
    shell: false,
  });

  const shutdown = () => { try { child.kill(); } catch { /* already gone */ } };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  child.on('error', async (e) => {
    console.error(`Cloak: failed to launch "${opts.command[0]}":`, e.message);
    await svc.close();
    process.exit(1);
  });

  child.on('exit', async (code, signal) => {
    const s = svc.ctx.llmStats;
    console.log('');
    console.log('Cloak session summary:');
    console.log(`  Model requests forwarded : ${s.requests}`);
    console.log(`  Stored secrets scrubbed  : ${s.replacements}`);
    console.log(`  New secrets auto-cloaked : ${s.newCloaked}`);
    if (s.blocked > 0) console.log(`  Requests BLOCKED (strict/fail-closed): ${s.blocked}`);
    console.log('  Counts only — no request content is ever recorded.');
    await svc.close();
    process.exit(code === null ? (signal ? 1 : 0) : code);
  });
}

main();

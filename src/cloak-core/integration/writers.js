'use strict';

const path = require('node:path');
const fs = require('node:fs');
const { withConfigLock, beforePublish, managing } = require('../integrationPlan');
const { configStamp, providerBlocks } = require('../inventory/manifests');
const {
  planProviderRemoval, emptyEnvValue, countOccurrences, replaceEnvKey, planYamlBlocks,
  envAssignmentRegex, envEndpoint, planJsonInsert, planTomlInsert,
} = require('./planning');
const { escapesScope } = require('./scope');
const { takeBackup, pruneBackups, writeDurableSync, fsyncDir } = require('./backup');
const { extractEnv, EXTRACTORS, extractYamlBindings } = require('../inventory/parsers');
const { rollbackFile } = require('./rollback');

function removeProvider(key) {
  return writeWithBackupAndVerify(key.file, '', '', [], {
    scopeRoot: key.root, transform: text => {
      if (configStamp(text) !== key.removalStamp) throw new Error('config-changed');
      return planProviderRemoval(text, key);
    },
  });
}

function fillEmptySlot(slot, reference) {
  const result = writeWithBackupAndVerify(slot.file, '', '', [], {
    scopeRoot: path.dirname(slot.file), transform: text => emptyEnvValue(text, slot.context, reference),
  });
  return { ...result, ok: result.verified && !result.error, replacements: 1 };
}

// shared write discipline: encrypted backup first (never plaintext), atomic tmp+rename, byte-for-byte
// verify on re-read, roll back the moment verify fails. never throws. no backup key means REFUSED.
// A10 (audit 2026-11-28, F04-2): the sequence runs under withFileLock and the transform is re-applied to
// the bytes re-read inside it, so a concurrent edit survives. the lock binds only lock-takers, so the file
// is compared once more before the rename (CONFIG_WRITE_ATTEMPTS), then the last writer wins.
const CONFIG_WRITE_ATTEMPTS = 3;
function writeWithBackupAndVerify(file, original, updated, rollbackNeedles, opts) {
  const created = !!(opts && opts.created);
  const transform = opts && typeof opts.transform === 'function' ? opts.transform : null;
  const out = { verified: false, backupPath: null, error: null, rolledBack: false };
  const readNow = () => {
    try {
      return fs.readFileSync(file, 'utf8');
    } catch {
      // a file this write was told it would CREATE may still be absent; anything else that vanishes under
      // the lock must not be resurrected from the caller's older copy.
      if (!created) throw new Error('file-vanished-under-lock');
      return '';
    }
  };
  try {
    // scope first, outside the lock: a target outside the scanned tree is not the file the caller was told about.
    if (escapesScope(file, opts)) {
      out.error = 'target-outside-scope';
      return out;
    }
    return withConfigLock(file, () => {
      for (let attempt = 1; ; attempt++) {
        const current = readNow();
        const next = transform ? transform(current) : updated;
        if (next === current) {
          out.verified = true;
          out.backupPath = takeBackup(file, current);
          pruneBackups(file, out.backupPath);
          return out;
        }
        const tmp = `${file}.cloak-tmp-${process.pid}`;
        let backupPath;
        try {
          writeDurableSync(tmp, next);
          let movedUnder = null;
          if (attempt < CONFIG_WRITE_ATTEMPTS) {
            try { const seen = fs.readFileSync(file, 'utf8'); if (seen !== current) movedUnder = seen; } catch { /* vanished: the rename recreates it */ }
          }
          if (movedUnder !== null) {
            continue;
          }
          backupPath = takeBackup(file, current);
          // Fail closed, as before: a rewrite never runs without a backup to roll back to.
          if (!backupPath) throw new Error('backup-key-unavailable');
          out.backupPath = backupPath;
          beforePublish(file, next);
          fs.renameSync(tmp, file);
          fsyncDir(path.dirname(file));
        } finally {
          try { fs.unlinkSync(tmp); } catch { /* rename already moved it, or the write never landed */ }
        }
        // verify-after-write: the live file must equal exactly the content this write produced.
        const reread = fs.readFileSync(file, 'utf8');
        out.verified = reread === next;
        if (!out.verified) {
          out.error = 'verify-after-write-failed';

          out.rolledBack = undoWrite(file, backupPath, created, rollbackNeedles);
          if (!out.rolledBack) out.error = 'verify-after-write-failed; rollback-failed (restore backup manually)';
          return out;
        }
        pruneBackups(file, backupPath);
        return out;
      }
    });
  } catch (e) {
    out.error = String(e?.message || e).slice(0, 120);
    return out;
  }
}

// rewrite exact strings in one file, per-pair counting, backup and verify-after-write (incident fix
// 2026-11-07: summed counts let a present URL pair "pay" for a missing key pair and the write landed
// half-done). a missing pair refuses before the first byte, a failed verify rolls back. never throws.
function rewriteValueToFile(file, valueOrPairs, maybeReference, opts) {
  const pairs = Array.isArray(valueOrPairs)
    ? valueOrPairs
    : (maybeReference !== undefined ? [{ from: valueOrPairs, to: maybeReference }] : null);
  const result = { ok: false, verified: false, backupPath: null, replacements: 0, error: null, counts: null, rolledBack: false };
  if (!pairs || !pairs.length || pairs.some(p => !p || typeof p.from !== 'string' || typeof p.to !== 'string')) {
    result.error = 'invalid-replacements';
    return result;
  }
  try {
    const original = fs.readFileSync(file, 'utf8');
    const envContext = opts?.binding?.format === 'env' ? opts.binding.context : null;
    const counts = pairs.map((pair, index) => index === 0 && envContext
      ? extractEnv(original).filter(row => row.context === envContext && row.value === pair.from).length
      : countOccurrences(original, pair.from));
    result.counts = counts;
    if (envContext && counts[0] !== 1) {
      result.error = 'override-key-changed';
      return result;
    }
    if (opts?.jsonContext && pairs.length === 2 && counts[0] === 1 && counts[1] > 1) {
      const [key, url] = pairs;
      const transform = text => {
        if (text !== original) throw new Error('config-changed');
        const doc = JSON.parse(text);
        const context = opts.jsonContext;
        const rule = /^config\.providerConfigRules\.providerRules\[(\d+)\]\.config\.access\.apiKey$/.exec(context);
        const map = /^providers\.(.+?)\.(options\.)?apiKey$/.exec(context);
        const config = rule && doc.config.providerConfigRules.providerRules[rule[1]].config;
        const row = map && Object.hasOwn(doc.providers, map[1]) && doc.providers[map[1]];
        const slot = map?.[2] ? row?.options : row;
        const auth = config ? config.access : slot;
        const api = config ? config.api : slot;
        const field = map?.[2] ? 'baseURL' : 'baseUrl';
        if (auth?.apiKey !== key.from || api?.[field] !== url.from) throw new Error('endpoint-not-unique-in-file');
        auth.apiKey = key.to;
        api[field] = url.to;
        return JSON.stringify(doc, null, 2) + '\n';
      };
      const w = writeWithBackupAndVerify(file, original, transform(original), [key.from, url.from], { transform, scopeRoot: opts.scopeRoot });
      return { ...w, ok: w.verified, replacements: w.verified ? 2 : 0 };
    }
    if (opts && opts.requireUnique && counts.some(c => c !== 1)) {
      result.error = 'endpoint-not-unique-in-file';
      return result;
    }
    // F04-6 (audit 2026-11-28): a duplicated key line makes this row's needle legitimately absent, the
    // first row already replaced every copy. missing needle + replacement present is the wanted end state.
    if (pairs.some((pair, i) => counts[i] === 0 && !original.includes(pair.to))) {
      result.error = 'value-not-found-in-file';
      return result;
    }
    if (counts.every(c => c === 0)) {
      result.ok = true;
      result.verified = true;
      result.error = null;
      result.replacements = 0;
      result.alreadyApplied = true;
      // nothing written, but the cross-file flow rolls back from backupPath when a later leg fails.
      result.backupPath = takeBackup(file, original);
      if (result.backupPath) pruneBackups(file, result.backupPath);
      return result;
    }
    if (counts.some(c => c === 0)) result.alreadyApplied = true;
    const applyPairs = (text) => {
      if (envContext) {
        if (pairs.slice(1).some(p => countOccurrences(text, p.from) !== 1)) throw new Error('override-key-changed');
        const updated = replaceEnvKey(text, envContext, pairs[0]);
        return pairs.slice(1).reduce((acc, pair) => acc.split(pair.from).join(pair.to), updated);
      }
      if (opts?.binding) {
        const { format, context, opencodeAuth } = opts.binding;
        const matches = EXTRACTORS[format]?.(text, { opencodeAuth }).filter(k => k.context === context);
        if (matches?.length !== 1 || matches[0].value !== pairs[0].from
          || pairs.some(p => countOccurrences(text, p.from) !== 1)) throw new Error('override-key-changed');
      }
      return pairs.reduce((acc, pair) => acc.split(pair.from).join(pair.to), text);
    };
    const updated = applyPairs(original);
    if (updated === original) { result.error = 'replacement-is-noop'; return result; }
    const wv = writeWithBackupAndVerify(file, original, updated, pairs.map(p => p.from), { transform: applyPairs, scopeRoot: opts && opts.scopeRoot });
    result.backupPath = wv.backupPath;
    result.verified = wv.verified;
    result.rolledBack = wv.rolledBack;
    if (!wv.verified) { result.error = wv.error || 'write-failed'; return result; }
    result.replacements = counts.reduce((a, b) => a + b, 0);
    result.ok = true;
    return result;
  } catch (e) {
    result.error = String(e?.message || e).slice(0, 120);
    return result;
  }
}

// block-scoped yaml rewrite (incident fix 2026-11-07) for hermes-shaped binding tables: for each
// { envVar, fromUrl, toUrl }, every block whose key_env names envVar and whose base_url equals fromUrl
// gets that one line re-pointed, nothing else. the walk is planYamlBlocks, shared with the extractor.
function rewriteYamlBlocks(file, bindings, opts) {
  const result = { ok: false, verified: false, backupPath: null, replacements: 0, error: null, blocks: [], rolledBack: false };
  const list = Array.isArray(bindings) ? bindings : [bindings];
  if (!list.length || list.some(b => !b || typeof b.envVar !== 'string' || typeof b.fromUrl !== 'string' || typeof b.toUrl !== 'string')) {
    result.error = 'invalid-replacements';
    return result;
  }
  try {
    const original = fs.readFileSync(file, 'utf8');
    const plan = planYamlBlocks(original, list);
    result.blocks = plan.blocks;
    if (plan.error) { result.error = plan.error; return result; }
    const wv = writeWithBackupAndVerify(file, original, plan.updated, list.map(b => b.fromUrl), {
      scopeRoot: opts && opts.scopeRoot,
      transform: (text) => {
        const again = planYamlBlocks(text, list);
        if (again.error) throw new Error(again.error);
        return again.updated;
      },
    });
    result.backupPath = wv.backupPath;
    result.verified = wv.verified;
    result.rolledBack = wv.rolledBack;
    if (!wv.verified) { result.error = wv.error || 'write-failed'; return result; }
    result.replacements = plan.edits;
    result.ok = true;
    return result;
  } catch (e) {
    result.error = String(e?.message || e).slice(0, 120);
    return result;
  }
}

function undoWrite(file, backupPath, created, rollbackNeedles) {
  if (managing(file)) return false;
  // WP8c (finding 10): the declared needles reach rollbackFile and are verified on restore.
  if (!created) return rollbackFile(backupPath, file, rollbackNeedles || []);
  try { fs.unlinkSync(file); } catch { /* already gone */ }
  try { fs.unlinkSync(backupPath); } catch { /* no backup */ }
  return true;
}

// add a provider entry to an app that has none (owner demand 2026-11-25). env + yaml: key line plus a
// providers.<id> block. json: into the existing providers container, or a new top-level one. toml: a
// [providers.<id>] block that extractToml reads back as a paired key ([model_providers.<id>] if used).
// every write is atomic with a .cloakbak backup, a failure in the second file restores the first.
function insertProviderEntry(configs, opts) {
  const { providerId, providerName, envVar, reference, proxyUrl, apiMode } = opts || {};
  const out = { ok: false, reason: null, changes: [], backups: [], rollback: null };
  const undoAll = () => { for (const b of out.backups) undoWrite(b.file, b.backupPath, b.created); };
  if (!providerId || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(envVar || '') || !reference || !/^https?:\/\//.test(String(proxyUrl))) {
    out.reason = 'insert-arguments-missing';
    return out;
  }
  const byFormat = (f) => (configs || []).find(c => c.format === f && c.path);
  const envCfg = byFormat('env');
  const yamlCfg = byFormat('yaml');
  const jsonCfg = byFormat('json');
  // ---- env + yaml app -------------------------------------------------
  if (envCfg && yamlCfg) {
    // create-if-absent: a missing config is CREATED, so a never-opened install
    // becomes connectable. present-but-unreadable still refuses.
    const readOrCreate = (cfg) => {
      try { return { text: fs.readFileSync(cfg.path, 'utf8'), created: false }; } catch {
        if (fs.existsSync(cfg.path)) return null;
        return { text: '', created: true };
      }
    };
    const envRead = readOrCreate(envCfg);
    if (!envRead) { out.reason = 'env-file-unreadable'; return out; }
    const envText = envRead.text;
    if (envAssignmentRegex(envVar, 'm').test(envText)) {
      out.reason = 'env-var-exists';
      return out;
    }
    const yamlRead = readOrCreate(yamlCfg);
    if (!yamlRead) { out.reason = 'yaml-file-unreadable'; return out; }
    const yamlText = yamlRead.text;
    const providerHeader = /^providers\s*:/gm;
    const headers = [...yamlText.matchAll(providerHeader)];
    if (headers.length > 1 || (headers.length === 1 && !/^providers\s*:[ \t]*(?:#.*)?\r?$/m.test(yamlText))) {
      return { ...out, reason: 'insert-shape-unknown' };
    }
    if (providerBlocks({ text: yamlText }).some(b => b.id === providerId || b.envs.includes(envVar)) ||
        extractYamlBindings(yamlText).some(b => b.envName === envVar)) {
      out.reason = 'binding-exists';
      return out;
    }
    const block = [
      '  ' + providerId + ':',
      '    name: ' + JSON.stringify(providerName),
      ...(apiMode ? ['    api_mode: ' + apiMode] : []),
      ...(opts.modelId ? ['    default_model: ' + JSON.stringify(opts.modelId)] : []),
      '    base_url: ' + proxyUrl,
      '    key_env: ' + envVar,
    ];
    const envMarker = envAssignmentRegex(envVar, 'm');
    const envLine = envVar + '=' + reference;
    const applyEnv = (text) => (envMarker.test(text)
      ? text
      : text.replace(/\s*$/, '') + '\n' + envLine + '\n');
    const applyYaml = (text) => {
      if (extractYamlBindings(text).some(b => b.envName === envVar)) return text;
      const lines = text.split('\n');
      const top = lines.findIndex(l => /^providers\s*:[ \t]*(?:#.*)?\r?$/.test(l));
      if (top < 0) return text.replace(/\s*$/, '') + '\nproviders:\n' + block.join('\n') + '\n';
      let at = lines.length;
      for (let i = top + 1; i < lines.length; i++) {
        const l = lines[i];
        if (!l.trim() || /^\s*#/.test(l)) continue;
        if (!/^\s/.test(l)) { at = i; break; }
      }
      return [...lines.slice(0, at), ...block, ...lines.slice(at)].join('\n');
    };
    if (opts.endpointEnv) {
      const transform = text => envEndpoint(emptyEnvValue(text, envVar, reference), opts.endpointEnv, proxyUrl);
      const write = writeWithBackupAndVerify(envCfg.path, envText, transform(envText), [envLine, proxyUrl],
        { created: envRead.created, transform, scopeRoot: envCfg.root });
      if (!write.verified) return { ...out, reason: 'env-write-failed' };
      out.backups.push({ file: envCfg.path, backupPath: write.backupPath, created: envRead.created });
      out.changes.push({ file: envCfg.path, from: 'absent', to: envVar + '=<reference>' });
      out.ok = true;
      return out;
    }
    const envNext = applyEnv(envText);
    const envW = writeWithBackupAndVerify(envCfg.path, envText, envNext, [envLine], { created: envRead.created, transform: applyEnv, scopeRoot: envCfg.root });
    if (!envW.verified) { out.reason = 'env-write-failed: ' + (envW.error || 'unknown'); return out; }
    out.backups.push({ file: envCfg.path, backupPath: envW.backupPath, created: envRead.created });
    const yamlW = writeWithBackupAndVerify(yamlCfg.path, yamlText, applyYaml(yamlText), [providerId + ':', 'base_url: ' + proxyUrl, 'key_env: ' + envVar,
      ...(opts.modelId ? ['default_model: ' + JSON.stringify(opts.modelId)] : []),
      ...(apiMode ? ['api_mode: ' + apiMode] : [])], { created: yamlRead.created, transform: applyYaml, scopeRoot: yamlCfg.root });
    if (!yamlW.verified) {
      undoWrite(envCfg.path, envW.backupPath, envRead.created);
      out.backups.pop();
      out.reason = 'yaml-write-failed: ' + (yamlW.error || 'unknown');
      return out;
    }
    out.backups.push({ file: yamlCfg.path, backupPath: yamlW.backupPath, created: yamlRead.created });
    out.changes.push({ file: envCfg.path, from: 'absent', to: envVar + '=<reference>' }, { file: yamlCfg.path, from: 'absent', to: providerId + ' provider block' });
    out.ok = true;
    out.rollback = undoAll;
    return out;
  }
  // ---- json app ----------------------------------------------------------
  if (jsonCfg) {
    let text = null, jsonCreated = false;
    try { text = fs.readFileSync(jsonCfg.path, 'utf8'); } catch {
      if (fs.existsSync(jsonCfg.path)) { out.reason = 'json-parse-failed'; return out; }
      text = '{}';
      jsonCreated = true;
    }
    const shape = { templateId: opts.templateId, desktopPackage: opts.desktopPackage, customShape: opts.customShape, apiMode, sdk: opts.sdk, modelId: opts.modelId, created: jsonCreated, providerId, providerName, proxyUrl, reference };
    const plan = planJsonInsert(text, shape);
    if (plan.reason) { out.reason = plan.reason; return out; }
    if (plan.exists) { out.reason = 'provider-id-exists'; return out; }
    const w = writeWithBackupAndVerify(jsonCfg.path, text, plan.next, [reference, proxyUrl], {
      created: jsonCreated,
      scopeRoot: jsonCfg.root,
      transform: (current) => {
        const again = planJsonInsert(current, shape);
        if (again.reason) throw new Error(again.reason);
        return again.next;
      },
    });
    if (!w.verified) { out.reason = 'json-write-failed: ' + (w.error || 'unknown'); return out; }
    out.backups.push({ file: jsonCfg.path, backupPath: w.backupPath, created: jsonCreated });
    out.changes.push({ file: jsonCfg.path, from: 'absent', to: providerId + ' provider entry' });
    out.ok = true;
    out.rollback = undoAll;
    return out;
  }
  // ---- toml app (codex shape) -------------------------------------------
  const tomlCfg = byFormat('toml');
  if (tomlCfg) {
    let text = '', tomlCreated = false;
    try { text = fs.readFileSync(tomlCfg.path, 'utf8'); } catch {
      if (fs.existsSync(tomlCfg.path)) { out.reason = 'toml-file-unreadable'; return out; }
      tomlCreated = true;
    }
    const shape = { providerId, providerName, proxyUrl, reference };
    const plan = planTomlInsert(text, shape);
    if (plan.exists) { out.reason = 'provider-id-exists'; return out; }
    const header = plan.header;
    const w = writeWithBackupAndVerify(tomlCfg.path, text, plan.next, [header, 'base_url = "' + proxyUrl + '"', 'api_key = "' + reference + '"'], {
      created: tomlCreated,
      scopeRoot: tomlCfg.root,
      transform: (current) => {
        const again = planTomlInsert(current, shape);
        if (again.exists) return current;
        return again.next;
      },
    });
    if (!w.verified) { out.reason = 'toml-write-failed: ' + (w.error || 'unknown'); return out; }
    out.backups.push({ file: tomlCfg.path, backupPath: w.backupPath, created: tomlCreated });
    out.changes.push({ file: tomlCfg.path, from: 'absent', to: header + ' provider block' });
    out.ok = true;
    out.rollback = undoAll;
    return out;
  }
  out.reason = 'insert-unsupported-format';
  return out;
}

module.exports = {
  writeWithBackupAndVerify, removeProvider, fillEmptySlot, insertProviderEntry, rewriteValueToFile,
  rewriteYamlBlocks,
};

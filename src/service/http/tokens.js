'use strict';

const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const { dpapiUnwrap, dpapiWrap } = require('../../cloak-core/store');

function createHttpTokens({
  paths, dir, logger, options, ownerContext,
}) {
// ---- Token classes -----------------
  // adminToken: memory only, full control (incl. the honeypot map).
  // pageToken: per boot, loopback handout. metadata, UI, apps matrix, shield toggle, decoy
  //   plant/rotate, scrub. cannot ack confirms or see the honeypot map. any same-user
  //   process can hold it: accepted residual.
  // shieldToken: persistent, Shield process only (poll, ack, swap/scrub). DPAPI-wrapped
  //   inline; plain SYSTEM file in the isolated vault.
  // mcpToken: persistent, `cloak mcp` metadata only. never written into harness configs.
  function resolveComponentToken(name) {
    // isolated: plain hex file in the SYSTEM vault. inline: DPAPI json. missing -> mint.
    // F08-2: lives in gates/, with a root copy still read for pre-layout installs.
    const plainPath = path.join(paths.gatesDir, `${name}.token`);
    const jsonPath = path.join(paths.gatesDir, `${name}-token.json`);
    const legacyPlain = path.join(dir, `${name}.token`);
    const legacyJson = path.join(dir, `${name}-token.json`);
    const present = (p) => { try { return fs.existsSync(p); } catch { return false; } };
    try {
      const plain = [plainPath, legacyPlain].find(present);
      if (plain) return fs.readFileSync(plain, 'utf8').trim();
      const json = [jsonPath, legacyJson].find(present);
      if (json) {
        const stored = JSON.parse(fs.readFileSync(json, 'utf8'));
        if (stored.format === 'dpapi-v1') return dpapiUnwrap(Buffer.from(stored.payload, 'base64')).toString('utf8');
        if (stored.format === 'plain-fallback') return stored.token;
      }
    } catch (e) {
      // only ENOENT is quiet (first boot). corrupt/unreadable/unwrap failure LOGS: a Shield
      // still holding the old token would fail auth after this boot with no other signal.
      if (e && e.code === 'ENOENT') {  }
      else {
        logger.security('component-token-remint', { component: name, code: String(e?.code || e?.name || 'unreadable'), message: String(e?.message || e).slice(0, 80) });
      }
    }
    const token = crypto.randomBytes(32).toString('hex');
    try {
      if (options.vaultMode === 'isolated') {
        fs.writeFileSync(plainPath, token, { mode: 0o600 });
      } else {
        try {
          const wrapped = dpapiWrap(Buffer.from(token, 'utf8'));
          fs.writeFileSync(jsonPath, JSON.stringify({ format: 'dpapi-v1', payload: wrapped.toString('base64') }), { mode: 0o600 });
        } catch {
          fs.writeFileSync(jsonPath, JSON.stringify({ format: 'plain-fallback', token }), { mode: 0o600 });
          logger.security(`${name}-token-plain-fallback`, {});
        }
      }
    } catch (e) {
      logger.security(`${name}-token-persist-failed`, { message: String(e?.message || e).slice(0, 80) });
    }
    return token;
  }
  const shieldToken = resolveComponentToken('shield');
  const mcpToken = resolveComponentToken('mcp');
  try { fs.rmSync(path.join(dir, 'pagecap.json'), { force: true }); } catch {  }
  try { if (ownerContext.userDir) fs.rmSync(path.join(ownerContext.userDir, 'pagecap.json'), { force: true }); } catch {  }
  return {
    shieldToken, mcpToken,
  };
}

module.exports = { createHttpTokens };

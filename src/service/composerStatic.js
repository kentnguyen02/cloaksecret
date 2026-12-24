'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { readComposerStyles } = require('./composerStyles');

const COMPOSER_DIR = path.join(__dirname, '..', 'composer');

const STATIC_FILES = {
  '/': ['index.html', 'text/html; charset=utf-8'],
  '/index.html': ['index.html', 'text/html; charset=utf-8'],
  '/endpointProtocol.js': ['../cloak-core/endpointProtocol.js', 'text/javascript; charset=utf-8'],
  '/features/discovery/scan.js': ['features/discovery/scan.js', 'text/javascript; charset=utf-8'],
  '/features/discovery/events.js': ['features/discovery/events.js', 'text/javascript; charset=utf-8'],
  '/composer.js': ['composer.js', 'text/javascript; charset=utf-8'],
  '/historyView.js': ['historyView.js', 'text/javascript; charset=utf-8'],
  '/historyRows.js': ['historyRows.js', 'text/javascript; charset=utf-8'],
  '/components/notifications.js': ['components/notifications.js', 'text/javascript; charset=utf-8'],
  '/features/history/index.js': ['features/history/index.js', 'text/javascript; charset=utf-8'],
  '/features/shield/index.js': ['features/shield/index.js', 'text/javascript; charset=utf-8'],
  '/features/diagnostics/index.js': ['features/diagnostics/index.js', 'text/javascript; charset=utf-8'],
  '/features/settings/updates.js': ['features/settings/updates.js', 'text/javascript; charset=utf-8'],
  '/features/discovery/index.js': ['features/discovery/index.js', 'text/javascript; charset=utf-8'],
  '/features/home/index.js': ['features/home/index.js', 'text/javascript; charset=utf-8'],
  '/features/connections/index.js': ['features/connections/index.js', 'text/javascript; charset=utf-8'],
  '/features/unassigned/index.js': ['features/unassigned/index.js', 'text/javascript; charset=utf-8'],
  '/features/vault/actions.js': ['features/vault/actions.js', 'text/javascript; charset=utf-8'],
  '/api/client.js': ['api/client.js', 'text/javascript; charset=utf-8'],
  '/features/settings/theme.js': ['features/settings/theme.js', 'text/javascript; charset=utf-8'],
  '/features/discovery/addApp.js': ['features/discovery/addApp.js', 'text/javascript; charset=utf-8'],
  '/layout/navigation.js': ['layout/navigation.js', 'text/javascript; charset=utf-8'],
  '/features/vault/editors.js': ['features/vault/editors.js', 'text/javascript; charset=utf-8'],
  '/features/connections/conveyor.js': ['features/connections/conveyor.js', 'text/javascript; charset=utf-8'],
  '/features/connections/keySetup.js': ['features/connections/keySetup.js', 'text/javascript; charset=utf-8'],
  '/features/discovery/switchboard.js': ['features/discovery/switchboard.js', 'text/javascript; charset=utf-8'],
  '/features/vault/reveal.js': ['features/vault/reveal.js', 'text/javascript; charset=utf-8'],
  '/features/vault/summary.js': ['features/vault/summary.js', 'text/javascript; charset=utf-8'],
  '/features/vault/credentials.js': ['features/vault/credentials.js', 'text/javascript; charset=utf-8'],
  '/features/vault/rows.js': ['features/vault/rows.js', 'text/javascript; charset=utf-8'],
  '/features/vault/index.js': ['features/vault/index.js', 'text/javascript; charset=utf-8'],
  '/style.css': [readComposerStyles, 'text/css; charset=utf-8'],
  '/icon.png': ['icon.png', 'image/png'],
  // the LOAK wordmark's typeface is self-hosted (OFL, see assets/OFL.txt)
  '/docs': ['docs/index.html', 'text/html; charset=utf-8'],
  '/docs/': ['docs/index.html', 'text/html; charset=utf-8'],
  '/docs/index.html': ['docs/index.html', 'text/html; charset=utf-8'],
  '/docs/start.html': ['docs/start.html', 'text/html; charset=utf-8'],
  '/docs/how-it-works.html': ['docs/how-it-works.html', 'text/html; charset=utf-8'],
  '/docs/agents.html': ['docs/agents.html', 'text/html; charset=utf-8'],
  '/docs/security.html': ['docs/security.html', 'text/html; charset=utf-8'],
  '/docs/reference.html': ['docs/reference.html', 'text/html; charset=utf-8'],
  '/docs/playground.html': ['docs/playground.html', 'text/html; charset=utf-8'],
  '/docs/docs.css': ['docs/docs.css', 'text/css; charset=utf-8'],
  '/docs/docs.js': ['docs/docs.js', 'text/javascript; charset=utf-8'],
  '/docs/playground.js': ['docs/playground.js', 'text/javascript; charset=utf-8'],
};

function handleComposerStatic(req, res, url, sendJson) {
  const entry = STATIC_FILES[url.pathname];
  if (!entry || (req.method !== 'GET' && req.method !== 'HEAD')) return sendJson(res, 404, { error: 'not_found' });
  const [asset, type] = entry;
  try {
    const isFile = typeof asset === 'string';
    let content = isFile ? fs.readFileSync(path.join(COMPOSER_DIR, asset)) : asset();
    if (isFile && asset.startsWith('docs/') && asset.endsWith('.html')) {
      const dashboard = fs.readFileSync(path.join(COMPOSER_DIR, 'index.html'), 'utf8');
      const word = dashboard.match(/<h1 class="brand-word"[^>]*>([\s\S]*?)<\/h1>/);
      if (word) content = Buffer.from(content.toString().replace('<span class="doc-word">Cloak</span>', () =>
        '<span class="doc-word">' + word[1] + '</span>'));
    }
    res.writeHead(200, {
      'content-type': type,
      'content-length': content.length,
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'x-frame-options': 'DENY',
      // CSP connect-src admits the Shield broker's loopback port (8788): the dashboard's
      // reveal hop needs it. F05-3: form-action is not inherited from default-src. the
      // script-src hash is load-bearing: do not touch it.
      'content-security-policy': "default-src 'self'; script-src 'self' 'sha256-HAvP6J2eZfJdpnDD8ZjsKrngogJSZNGzWccLAqI11Ik='; style-src 'self'; connect-src 'self' http://127.0.0.1:8788 http://localhost:8788; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
      'referrer-policy': 'no-referrer',
    });
    res.end(req.method === 'HEAD' ? undefined : content);
  } catch {
    sendJson(res, 500, { error: 'static_unavailable' });
  }
}

module.exports = { handleComposerStatic };

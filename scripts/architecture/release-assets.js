'use strict';

const path = require('node:path').posix;
const { BROWSER } = require('./dependencies');
const { regular } = require('./git-view');

const COMPOSER = 'src/composer';
const STATIC = 'src/service/composerStatic.js';
const STYLES = 'src/service/composerStyles.js';
const STYLE_ROUTE = '/style.css';
const STYLE_ENTRY = `${COMPOSER}${STYLE_ROUTE}`;
const STYLE_FRAGMENT = /^src\/composer\/(?:styles|features)\/.+\.css$/;
const BUNDLE = 'src/service/coreBundle.js';
const BUILD = 'installer/windows/build.ps1';
const SCRIPT_ORDER = ['/core.js', '/endpointProtocol.js', '/historyView.js', '/historyRows.js', '/composer.js'];

function privatePath(name) { return /^(?:docs|doc|\.agents|\.codex|AGENTS\.md|CLAUDE\.md|test-artifacts)(?:\/|$)/i.test(name.replaceAll('\\', '/')); }

function fileSpecMatches(spec, name) {
  const pattern = spec.replace(/^\.?\//, '').replace(/\/+$/, '');
  if (!pattern) return true;
  if (!Array.from('*?[]{}()').some(c => pattern.includes(c))) {
    return name === pattern || name.startsWith(pattern + '/');
  }
  if (!path.matchesGlob) throw new Error('Glob patterns require a Node version with path.matchesGlob');
  const segments = name.split('/');
  return segments.some((_, i) => path.matchesGlob(segments.slice(0, i + 1).join('/'), pattern));
}

function checkPackage(view, needed, pkg, report) {
  const files = pkg.files;
  if (!Array.isArray(files) || !files.length || !files.every(spec => typeof spec === 'string')) {
    report('private-path', 'the npm package needs an explicit public files allowlist');
    return;
  }
  const includes = name => files.some(spec => !spec.startsWith('!') && fileSpecMatches(spec, name));
  const privateSamples = ['docs/README.md', '.agents/skills/SKILL.md', 'AGENTS.md', 'CLAUDE.md', '.codex/config.toml', 'test-artifacts/report.json'];
  const explicitlyPrivate = files.some(spec => privatePath(spec.replace(/^\.?\//, '')));
  if (explicitlyPrivate || privateSamples.some(includes) || [...view.files.keys()].some(name => privatePath(name) && includes(name))) {
    report('private-path', 'the npm files allowlist includes private project paths');
  }
  for (const file of needed) {
    if (file !== 'package.json' && !includes(file)) report('package-assets', `npm files allowlist excludes ${file}`);
  }
  for (const file of Object.values(pkg.bin || {})) {
    if (typeof file !== 'string' || !view.has(file.replace(/^\.\//, ''))) report('package-assets', 'an npm bin target is missing');
  }
}

function staticMap(view) {
  const source = view.read(STATIC) || '';
  const body = /\bconst\s+STATIC_FILES\s*=\s*\{([\s\S]*?)\n?\s*\};/.exec(source)?.[1] || '';
  const entries = body.matchAll(/(['"])(\/[^'"]*)\1\s*:\s*\[\s*(?:(['"])([^'"]+)\3|readComposerStyles)\s*,/g);
  return new Map([...entries].map(([, , route, , file]) => [route, file ? path.join(COMPOSER, file) : null]));
}

function composerStyleInputs(view, routes, report) {
  const source = view.read(STYLES);
  const bundled = routes.get(STYLE_ROUTE) === null;
  if (!bundled && source === null) return null;
  if (!bundled) report('browser-assets', '/style.css must serve the Composer stylesheet inputs');

  const inputs = new Set();
  const body = /\bconst\s+STYLE_FILES\s*=\s*\[([^\]]*)\]\s*;/.exec(source || '')?.[1] || '';
  if (!/^\s*'[^']+'(?:\s*,\s*'[^']+')*\s*,?\s*$/.test(body)) {
    report('browser-assets', '/style.css inputs are missing or unreadable');
    return inputs;
  }

  for (const [, file] of body.matchAll(/'([^']+)'/g)) {
    const target = `${COMPOSER}/${file}`;
    if (!/^(?:[\w-][\w.-]*\/)*[\w-][\w.-]*\.css$/.test(file) ||
        (target !== STYLE_ENTRY && !STYLE_FRAGMENT.test(target))) {
      report('browser-assets', '/style.css lists an input outside the approved Composer styles');
      continue;
    }
    if (inputs.has(target)) report('browser-assets', `/style.css lists duplicate stylesheet input ${target}`);
    inputs.add(target);
  }
  for (const file of [STYLE_ENTRY, ...[...view.files.keys()].filter(name => STYLE_FRAGMENT.test(name))]) {
    if (!inputs.has(file)) report('browser-assets', `/style.css omits stylesheet input ${file}`);
  }
  return inputs;
}

function assetURL(source, link) {
  if (/^(?:[\w+.-]+:|\/\/|#)/.test(link)) return null;
  const url = link.split(/[?#]/, 1)[0];
  if (!url) return null;
  return url.startsWith('/') ? path.normalize(url) : path.resolve(path.dirname(source), url);
}

function attr(element, name) {
  const match = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i').exec(element);
  return match && (match[1] ?? match[2] ?? match[3]);
}

function browserAssets(view, previous, report) {
  const needed = new Set();
  const missing = new Set();
  const routes = staticMap(view);
  const oldRoutes = staticMap(previous);
  const styles = composerStyleInputs(view, routes, report);
  if ((view.has(STATIC) || previous.has(STATIC)) && !routes.size) report('browser-assets', 'the Composer static allowlist is missing or unreadable');
  for (const [route, target] of routes) {
    if (target === null) {
      if (route !== STYLE_ROUTE) report('browser-assets', `${route} exposes the composed Composer stylesheet outside ${STYLE_ROUTE}`);
      continue;
    }
    if (styles && (target === STYLE_ENTRY || STYLE_FRAGMENT.test(target))) {
      report('browser-assets', `${route} exposes a Composer stylesheet input`);
    } else if (!target.startsWith(`${COMPOSER}/`) && !BROWSER.has(target)) {
      report('browser-assets', `${route} exposes an asset outside the approved browser surface`);
    } else if (!view.has(target)) missing.add(target);
    else needed.add(target);
  }
  // Preserve working routes while allowing dead entries to be retired.
  for (const [route, target] of oldRoutes) {
    if ((target === null || previous.has(target)) && !routes.has(route)) report('browser-assets', `the existing static route ${route} is missing`);
  }
  for (const target of styles || []) {
    if (view.has(target)) needed.add(target);
    else missing.add(target);
  }

  const bundle = view.read(BUNDLE);
  if (bundle || previous.has(BUNDLE)) {
    const files = [...(/\bconst\s+FILES\s*=\s*\[([^\]]+)\]/.exec(bundle || '')?.[1] || '')
      .matchAll(/['"]([^'"]+)['"]/g)].map(match => path.join('src/cloak-core', match[1]));
    if (!files.length) report('browser-assets', '/core.js bundle inputs are missing or unreadable');
    for (const target of files) {
      if (!BROWSER.has(target)) report('browser-assets', '/core.js lists a source outside the approved browser surface');
      else if (!view.has(target)) missing.add(target);
      else needed.add(target);
    }
  }

  function checkUrl(source, url) {
    if (!url) return;
    const target = assetURL(source, url);
    if (!target) return;
    if (target === '/core.js' && bundle) return;
    if (!routes.has(target)) report('browser-assets', `${source} references an asset with no static route ${target}`);
  }

  for (const [file] of view.files) {
    if (!file.startsWith(`${COMPOSER}/`) || !view.has(file) || !/\.(html|css)$/.test(file)) continue;
    const url = '/' + file.slice(COMPOSER.length + 1);
    const source = view.read(file);
    if (file.endsWith('.css')) {
      const cssUrl = styles?.has(file) ? STYLE_ROUTE : [...routes].find(([, target]) => target === file)?.[0] || url;
      for (const match of source.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/(?:url\(\s*|@import\s+)(?:'([^']+)'|"([^"]+)"|([^\s)'";]+))/gi)) {
        checkUrl(cssUrl, match[1] || match[2] || match[3]);
      }
      continue;
    }
    const html = source.replace(/<!--[\s\S]*?-->/g, '');
    const scripts = [...html.matchAll(/<script\b[^>]*>[\s\S]*?<\/script\s*>/gi)];
    const external = scripts.map(match => attr(match[0].split('>', 1)[0], 'src'));
    for (const source of external) checkUrl(url, source);
    for (const [element] of html.matchAll(/<(?:link|img|source)\b[^>]*>/gi)) {
      checkUrl(url, attr(element, element.startsWith('<link') ? 'href' : 'src'));
    }
    if (file !== `${COMPOSER}/index.html`) continue;
    const scriptUrls = external.map(source => source ? assetURL(url, source) : null);
    let previousIndex = -1;
    for (const script of SCRIPT_ORDER) {
      const index = scriptUrls.indexOf(script);
      if (index < 0) continue;
      if (index <= previousIndex) report('browser-assets', `Composer script ${script} loads out of order`);
      previousIndex = index;
    }
    const oldHtml = (previous.read(file) || '').replace(/<!--[\s\S]*?-->/g, '');
    const tokenBoot = scripts.findIndex(match => !attr(match[0].split('>', 1)[0], 'src') && match[0].includes('window.__cloakAdminToken'));
    const firstScript = external.findIndex(Boolean);
    if ((tokenBoot < 0 && oldHtml.includes('window.__cloakAdminToken')) || (firstScript >= 0 && tokenBoot > firstScript)) {
      report('browser-assets', 'the Composer token bootstrap must run before any external script');
    }
    for (const script of SCRIPT_ORDER) {
      if (!scriptUrls.includes(script) && oldHtml.includes(`src="${script}"`)) report('browser-assets', `Composer no longer loads ${script}`);
    }
  }
  return { needed, missing };
}

function checkInstaller(view, previous, index, required, report) {
  const build = view.read(BUILD);
  const hasInstaller = !!build || previous.has(BUILD);
  const scripts = new Set();
  for (const file of [
    'src/shield/helperProcess.js', 'src/service/server.js', 'src/service/shield/reveal.js', 'src/cloak-core/psRuntime.js',
  ]) {
    const source = view.read(file) || '';
    for (const match of source.matchAll(/\bpath\.join\(\s*__dirname\s*,\s*((?:['"][^'"]+['"]\s*,\s*)*['"][^'"]+\.ps1['"])\s*\)/g)) {
      const parts = [...match[1].matchAll(/['"]([^'"]+)['"]/g)].map(item => item[1]);
      scripts.add(path.join(path.dirname(file), ...parts));
    }
  }
  for (const script of scripts) {
    if (!view.has(script)) report('installer-assets', `${script} is referenced by runtime code but missing`);
    else required.add(script);
  }
  if (!hasInstaller) return;

  const assignment = /\bgit\s+-C\s+\$repo\s+ls-files\s+--\s+([^\r\n)]+)/i.exec(build || '');
  const paths = assignment?.[1].trim().split(/\s+/).map(p => p.replace(/^['"]|['"]$/g, '').replace(/\\/g, '/')) || [];
  const rule = /-notmatch\s+'([^']+)'/.exec(build || '')?.[1];
  if (!paths.length || !rule) {
    report('installer-assets', 'Windows installer payload rules are missing or unreadable');
    return;
  }
  const allowed = new RegExp(rule, 'i');
  const includes = name => paths.some(item => name === item || name.startsWith(`${item}/`));
  if (paths.some(privatePath) || [...index.keys()].some(name => privatePath(name) && includes(name))) {
    report('private-path', 'the Windows installer payload includes private project paths');
  }
  for (const file of required) {
    if (!view.has(file) || !regular(index.get(file)) || !includes(file) || !allowed.test(file)) {
      report('installer-assets', `Windows installer cannot stage ${file}`);
    }
  }
  for (const file of index.keys()) {
    if (includes(file) && (!view.has(file) || !regular(index.get(file)) || !allowed.test(file))) {
      report('installer-assets', `Windows installer payload contains an unavailable or unsupported entry ${file}`);
    }
  }
  for (const [file] of view.files) {
    if (file.startsWith('test-doubles/') && !includes(file)) report('installer-assets', `Windows installer excludes ${file}`);
  }
  for (const match of (build || '').matchAll(/\(Join-Path\s+\$PSScriptRoot\s+'([^']+\.(?:ps1|iss))'\)/g)) {
    const target = path.join(path.dirname(BUILD), match[1]);
    if (!view.has(target)) report('installer-assets', `Windows installer input ${target} is missing`);
  }
}

module.exports = { privatePath, checkPackage, browserAssets, checkInstaller };

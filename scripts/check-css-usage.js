'use strict';

// Dead-selector check: every class and id that src/composer/style.css
// names in a SELECTOR must be used by the app DOM — the markup (index.html) or the JS
// (the Composer entry and its loaded UI scripts). CSS whose elements no longer exist survived earlier cleanups
// because nothing checked it (the syntax check only parses). This check went red first on
// the orphan set before the sweep landed.
//
// Selector regions only: the source is split on { } ; and a chunk is a selector exactly when
// the next separator is '{'. Declarations are never scanned, so hex colors cannot masquerade
// as ids and url(#svg-def) refs are not treated as selectors.
//
// Usage = the name appears in the DOM corpus as a whole token (so .ac-app does NOT pass on
// .ac-app-icon), OR the corpus builds it dynamically: a literal fragment ending in '-' that
// sits against a concatenation or interpolation boundary ('led-' + x, 'hw-led led-' + x,
// `diag-${x}`) is a productive prefix and excuses every name under it. The prefix rule is
// deliberately over-broad in the SAFE direction: it may excuse a stale name under a live
// family, but it must never flag a live rule — a flagged rule gets deleted.

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const CSS_FILE = path.join(ROOT, 'src', 'composer', 'style.css');
const DOM_FILES = [
  path.join(ROOT, 'src', 'composer', 'index.html'),
  path.join(ROOT, 'src', 'composer', 'composer.js'),
  path.join(ROOT, 'src', 'composer', 'historyRows.js'),
];

function selectorNames(css) {
  // blank out comments but keep their newlines, so reported lines are real file lines
  const noComments = css.replace(/\/\*[\s\S]*?\*\//g, (m) => m.replace(/[^\n]/g, ' '));
  const parts = noComments.split(/([{};])/);
  const names = new Map(); // name -> line of first selector use
  let pos = 0;
  for (let i = 0; i < parts.length; i += 1) {
    const chunk = parts[i];
    const sep = parts[i + 1];
    const isSelector = chunk !== '{' && chunk !== '}' && chunk !== ';' && sep === '{';
    if (isSelector) {
      const line = noComments.slice(0, pos).split('\n').length;
      for (const m of chunk.matchAll(/[.#](-?[_a-zA-Z][\w-]*)/g)) {
        if (!names.has(m[1])) names.set(m[1], line);
      }
    }
    pos += chunk.length;
  }
  return names;
}

function productivePrefixes(dom) {
  const out = new Set();
  const take = (lit) => {
    for (const seg of lit.split(/\s+/)) if (seg.endsWith('-')) out.add(seg);
  };
  for (const m of dom.matchAll(/['"`]([^'"`]*-)['"`]\s*\+/g)) take(m[1]);
  for (const m of dom.matchAll(/\+\s*['"`]([^'"`]*-)['"`]/g)) take(m[1]);
  for (const m of dom.matchAll(/([a-zA-Z0-9-]+-)\$\{/g)) out.add(m[1]);
  return out;
}

function run() {
  const css = fs.readFileSync(CSS_FILE, 'utf8');
  const html = fs.readFileSync(DOM_FILES[0], 'utf8');
  const uiScripts = [...html.matchAll(/<script\s+src="(\/(?:features|components|layout|state|api)\/[\w/-]+\.js)"/g)]
    .map((match) => path.join(path.dirname(CSS_FILE), match[1].slice(1)));
  const dom = [html, ...DOM_FILES.slice(1).concat(uiScripts).map((file) => fs.readFileSync(file, 'utf8'))].join('\n');
  const names = selectorNames(css);
  const prefixes = productivePrefixes(dom);
  const orphans = [];
  for (const [name, line] of names) {
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const used = new RegExp(`(?<![\\w-])${escaped}(?![\\w-])`).test(dom)
      || [...prefixes].some((p) => name.startsWith(p));
    if (!used) orphans.push({ name, line });
  }
  if (orphans.length) {
    console.error(`[css-usage] ${orphans.length} selector name(s) in style.css have no DOM use:`);
    for (const o of orphans.sort((a, b) => a.line - b.line)) {
      console.error(`  style.css:${o.line}  .${o.name} / #${o.name}`);
    }
    console.error('[css-usage] Remove unused selectors or include them in the UI.');
    process.exit(1);
  }
  console.log(`[css-usage] all ${names.size} selector names in style.css are used by Composer`);
}

if (require.main === module) run();
module.exports = { selectorNames, productivePrefixes };
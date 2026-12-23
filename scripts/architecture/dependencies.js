'use strict';

const { isBuiltin } = require('node:module');
const path = require('node:path').posix;

const ROOTS = ['cloak-core', 'service', 'composer', 'shield', 'mcp'];
const ALLOWED = {
  'cloak-core': ['cloak-core'],
  service: ['service', 'cloak-core'],
  composer: ['composer'],
  shield: ['shield', 'cloak-core'],
  mcp: ['mcp', 'cloak-core'],
  bin: ['bin', 'cloak-core', 'service', 'shield', 'mcp'],
};
const BROWSER = new Set(['detector.js', 'reference.js', 'sendGuard.js', 'variants.js', 'endpointProtocol.js']
  .map(file => `src/cloak-core/${file}`));
const JS = /\.(?:js|cjs|mjs)$/;

function runtimeRoot(name) {
  const parts = name.split('/');
  if (parts[0] === 'bin') return 'bin';
  if (parts[0] === 'src' && parts.length >= 3) return parts[1];
  return null;
}

function runtimeJs(name) { return !!runtimeRoot(name) && JS.test(name); }

// A lexer for literal dependencies. It leaves computed module names to runtime checks.
function tokens(source) {
  const token = /\s+|\/\/[^\n]*|\/\*[\s\S]*?\*\/|#![^\n]*|"(?:\\[\s\S]|[^"\\\r\n])*"|'(?:\\[\s\S]|[^'\\\r\n])*'|[\w$]+|=>|[^]/gy;
  const regex = /\/(?:\\[^\r\n]|\[(?:\\[^\r\n]|[^\]\\\r\n])*\]|[^/\\\[\r\n])+\/[a-z]*/gy;
  const result = [];
  let cursor = 0;

  function scan(interpolation = false) {
    let braces = 0;
    while (cursor < source.length) {
      token.lastIndex = cursor;
      const word = token.exec(source)[0];
      const start = cursor;
      cursor = token.lastIndex;
      if (/^(?:\s|\/\/|\/\*|#!)/.test(word)) continue;
      if (word === '}' && interpolation && braces === 0) return;
      if (word === '{') braces++;
      if (word === '}') braces--;
      if (word === '`') {
        result.push('`');
        while (cursor < source.length) {
          const char = source[cursor++];
          if (char === '`') break;
          if (char === '\\') cursor++;
          if (char === '$' && source[cursor] === '{') {
            cursor++;
            result.push('{');
            scan(true);
            result.push('}');
          }
        }
        result.push('`');
      } else if (word === '/' && /^(?:|return|throw|case|typeof|yield|await|void|delete|in|of|[({\[=:;,!&|?~+*^%<>-]|=>)$/.test(result.at(-1) || '')) {
        regex.lastIndex = start;
        if (regex.exec(source)) {
          cursor = regex.lastIndex;
          result.push('/regex/');
        } else result.push(word);
      } else result.push(word);
    }
  }

  scan();
  return result;
}

function literal(word) {
  if (!word || !['"', "'"].includes(word[0])) return null;
  return word.slice(1, -1).replace(/\\(?:u\{([\da-f]+)\}|u([\da-f]{4})|x([\da-f]{2})|([^]))/gi,
    (_, code, utf16, hex, escaped) => {
      if (escaped) return escaped;
      const number = Number.parseInt(code || utf16 || hex, 16);
      return number <= 0x10ffff ? String.fromCodePoint(number) : '\ufffd';
    });
}

function specifiers(source) {
  const words = tokens(source);
  const modules = new Set();
  for (let i = 0; i < words.length; i++) {
    const word = words[i];
    if (!['require', 'import', 'export'].includes(word) || words[i - 1] === '.') continue;
    let next = i + 1;
    let name = null;
    if (word === 'require' && words[next] === '.' && words[next + 1] === 'resolve') next += 2;
    if (words[next] === '(' && word !== 'export') {
      if ([')', ','].includes(words[next + 2])) name = literal(words[next + 1]);
    } else if (word === 'import') {
      name = literal(words[next]);
      if (!name) {
        while (next < words.length && /^[\w$*{},]+$/.test(words[next]) && words[next] !== 'from') next++;
        if (words[next] === 'from') name = literal(words[next + 1]);
      }
    } else if (word === 'export' && ['{', '*'].includes(words[next])) {
      if (words[next] === '{') while (next < words.length && words[next++] !== '}') { /* export list */ }
      else next += words[next + 1] === 'as' ? 3 : 1;
      if (words[next] === 'from') name = literal(words[next + 1]);
    }
    if (name) modules.add(name);
  }
  return modules;
}

function resolveLocal(view, source, name) {
  const target = path.normalize(path.join(path.dirname(source), name));
  const candidates = [target, ...['.js', '.cjs', '.mjs', '.json'].map(ext => target + ext),
    ...['index.js', 'index.cjs', 'index.mjs', 'index.json'].map(file => path.join(target, file))];
  return candidates.find(candidate => view.has(candidate));
}

function importGraph(view, report = () => {}) {
  const graph = new Map();
  for (const source of view.files.keys()) {
    if (!runtimeJs(source) || !Object.hasOwn(ALLOWED, runtimeRoot(source)) || !view.has(source)) continue;
    const edges = new Set();
    graph.set(source, edges);
    for (const name of specifiers(view.read(source))) {
      if (isBuiltin(name)) continue;
      if (!name.startsWith('./') && !name.startsWith('../')) {
        report('runtime-dependency', `${source} imports a module outside Node built-ins and relative source`);
        continue;
      }
      const target = resolveLocal(view, source, name);
      if (target) edges.add(target);
      else report('missing-target', `${source} cannot resolve ${JSON.stringify(name)}`);
    }
  }
  return graph;
}

function forbiddenEdges(graph) {
  const edges = [];
  for (const [source, targets] of graph) {
    const root = runtimeRoot(source);
    for (const target of targets) {
      if (target === 'package.json' || ALLOWED[root].includes(runtimeRoot(target)) || (root === 'composer' && BROWSER.has(target))) continue;
      edges.push([source, target]);
    }
  }
  return edges;
}

// Record edges inside each strongly connected component so adding a chord is new too.
function cycles(graph) {
  let next = 0;
  const stack = [];
  const open = new Set();
  const visited = new Map();
  const low = new Map();
  const groups = [];
  function visit(name) {
    visited.set(name, next++);
    low.set(name, visited.get(name));
    stack.push(name);
    open.add(name);
    for (const target of graph.get(name) || []) {
      if (!graph.has(target)) continue;
      if (!visited.has(target)) {
        visit(target);
        low.set(name, Math.min(low.get(name), low.get(target)));
      } else if (open.has(target)) low.set(name, Math.min(low.get(name), visited.get(target)));
    }
    if (low.get(name) !== visited.get(name)) return;
    const group = new Set();
    let member;
    do {
      member = stack.pop();
      open.delete(member);
      group.add(member);
    } while (member !== name);
    const edges = [];
    for (const source of group) for (const target of graph.get(source)) {
      if (group.has(target)) edges.push(`${source}->${target}`);
    }
    if (edges.length) groups.push(edges.sort());
  }
  for (const name of graph.keys()) if (!visited.has(name)) visit(name);
  return groups;
}

module.exports = { ROOTS, BROWSER, runtimeJs, importGraph, forbiddenEdges, cycles };

'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const root = path.join(__dirname, '../..');
const source = fs.readFileSync(path.join(root, 'src/composer/composer.js'), 'utf8');
const notifications = fs.readFileSync(path.join(root, 'src/composer/components/notifications.js'), 'utf8');
const history = fs.readFileSync(path.join(root, 'src/composer/features/history/index.js'), 'utf8');
const html = fs.readFileSync(path.join(root, 'src/composer/index.html'), 'utf8');
const start = source.indexOf('// ---- pure-logic (unit-tested; keep DOM-free) ----');
const end = source.indexOf('// ---- end pure-logic (unit-tested) ----');
assert.ok(start >= 0 && end > start);
const pure = new Function(source.slice(start, end) + '\nreturn { pushToastEntry, toastRepeatCount };');

test('repeat count is the consecutive matching suffix within 30 seconds of the newest notice', () => {
  const { toastRepeatCount } = pure();
  const entry = (ts, changes = {}) => ({ ts, text: 'Notice', level: 'warn', actionLabel: 'Review', ...changes });
  assert.equal(toastRepeatCount([]), 0);
  assert.equal(toastRepeatCount([entry(1000)]), 1);
  assert.equal(toastRepeatCount([entry(1000), entry(31000)]), 2);
  assert.equal(toastRepeatCount([entry(999), entry(31000)]), 1);
  for (const changes of [{ text: 'Other' }, { level: 'err' }, { actionLabel: 'Open' }]) {
    assert.equal(toastRepeatCount([entry(1000), entry(2000, changes), entry(3000)]), 1);
  }
  assert.equal(toastRepeatCount([entry(0), entry(20000), entry(40000)]), 2);
});

test('toast log retains duplicate full entries and caps at fifty', () => {
  const { pushToastEntry } = pure();
  const action = () => {};
  const log = [];
  for (let ts = 0; ts < 52; ts++) pushToastEntry(log, { ts, text: 'Full notice '.repeat(30), level: 'warn', actionLabel: 'Open', actionFn: action });
  assert.equal(log.length, 50);
  assert.equal(log[0].ts, 2);
  assert.equal(log.at(-1).ts, 51);
  assert.equal(log[0].text, 'Full notice '.repeat(30));
  assert.equal(log[0].actionFn, action);
  assert.equal(log[1].actionFn, action);
});

test('toast line exposes separate repeat, unread, action and collapse controls', () => {
  for (const id of ['toast-repeat', 'toast-unread', 'toast-line-open', 'toast-action', 'toast-strip', 'toast-text', 'toast-time', 'toast-collapse']) {
    assert.match(html, new RegExp(`id="${id}"`), id);
  }
  const start = html.indexOf('id="toast-line-open"');
  const end = html.indexOf('</button>', start);
  assert.ok(start >= 0 && end > start);
  assert.doesNotMatch(html.slice(start, end), /id="toast-action"|id="toast-collapse"/);
});

test('unread notices reset on opening or clearing, and actions remain callable', () => {
  const nodes = new Map();
  function node() {
    const listeners = {};
    const classes = new Set();
    return {
      hidden: false, dataset: {}, children: [], textContent: '',
      classList: { contains: x => classes.has(x), remove: x => classes.delete(x), toggle(x, on) { if (on) classes.add(x); else classes.delete(x); } },
      setAttribute(name, value) { this[name] = value; },
      addEventListener(name, fn) { listeners[name] = fn; },
      click() { if (this.onclick) this.onclick(); else listeners.click?.(); },
      append(...items) { this.children.push(...items); },
      replaceChildren(...items) { this.children = items; }, focus() {},
    };
  }
  const $ = id => { if (!nodes.has(id)) nodes.set(id, node()); return nodes.get(id); };
  $('toast-log').hidden = true;
  const createNotifications = new Function(notifications + '\nreturn createComposerNotifications;')();
  const helpers = new Function(source.slice(start, end) + '\nreturn { pushToastEntry, toastClock, toastRepeatCount };')();
  const { toast } = createNotifications({ $, document: { createElement: node, addEventListener() {} }, ...helpers });
  let calls = 0;
  toast('A long notice', 'warn', { actionLabel: 'Review', actionFn: () => calls++ });
  toast('A long notice', 'warn', { actionLabel: 'Review', actionFn: () => calls++ });
  assert.equal($('toast-unread').textContent, '2 new');
  assert.equal($('toast-repeat').textContent, '×2');
  $('toast-action').click();
  assert.equal(calls, 1);
  $('toast-line-open').click();
  assert.equal($('toast-unread').hidden, true);
  assert.equal($('toast-log-list').children.length, 2);
  $('toast-log-list').children[0].children[2].click();
  assert.equal(calls, 2);
  toast('Next', 'warn');
  assert.equal($('toast-unread').textContent, '1 new');
  $('toast-log-clear').click();
  assert.equal($('toast-unread').hidden, true);
  assert.equal($('toast-strip').hidden, true);
});

test('History toast only promises details for an exact receipt', () => {
  const start = history.indexOf('  function toastHistoryAction(');
  assert.notEqual(start, -1);
  const opened = [];
  const action = new Function('openHistoryReceipt', history.slice(start, history.indexOf('\n  }', start)+4) + ';return toastHistoryAction;')(id => opened.push(id));
  for (const [id, label] of [[undefined, 'History'], ['event-1', 'History → details']]) {
    const link = action(id);
    assert.equal(link.actionLabel, label);
    link.actionFn();
  }
  assert.deepEqual(opened, [undefined, 'event-1']);
});

'use strict';

const fs = require('node:fs');
const assert = require('node:assert/strict');
const pages = ['https://github.com/kentnguyen02/credloop', 'https://www.npmjs.com/package/credloop'];

function badgeUrls(markdown, version) {
  return ['npm/v/credloop/latest', 'github/release/kentnguyen02/credloop/pre'].map(route => {
    const prefix = 'https://badgen.net/' + route + '?';
    const url = markdown.split('](').map(s => s.split(')')[0]).find(s => s.startsWith(prefix));
    assert.ok(url && new URL(url).searchParams.get('v') === version, 'Missing or stale README URL for ' + route);
    return url;
  });
}

function renderedUrl(html, url) {
  for (const [img] of html.replaceAll('&amp;', '&').matchAll(/<img\b[^>]*>/gi)) {
    const src = img.match(/\ssrc="([^"]+)"/)?.[1];
    if (src === url) return src;
    if (img.includes('data-canonical-src="' + url + '"') && /^https:\/\/camo\.githubusercontent\.com\//.test(src)) return src;
  }
  throw new Error('Versioned image missing from rendered page');
}

async function read(url) {
  const r = await fetch(url, { signal: AbortSignal.timeout(15000) });
  if (!r.ok) throw new Error(new URL(url).hostname + ' HTTP ' + r.status);
  return r.text();
}

async function verify(version) {
  const urls = badgeUrls(fs.readFileSync('README.md', 'utf8'), version);
  async function check(url, label) {
    const title = (await read(url)).match(/<title>([^<]+)<\/title>/)?.[1];
    assert.equal(title?.split(' ').at(-1), 'v' + version, label + ' shows ' + (title || 'no version'));
    console.log(label, title);
  }
  const results = await Promise.allSettled([
    ...urls.map(url => check(url, 'Badgen')),
    ...pages.map(async page => {
      const html = await read(page);
      await Promise.all(urls.map(url => check(renderedUrl(html, url), page)));
    }),
  ]);
  for (const [i, result] of results.entries()) {
    if (result.status === 'rejected') {
      console.error((pages[i - 2] || 'Badgen') + ' unverified:', result.reason.message);
      process.exitCode = 1;
    }
  }
}

if (require.main === module) verify(require('../package.json').version).catch(err => {
  console.error(err.message);
  process.exitCode = 1;
});
module.exports = { badgeUrls, renderedUrl };

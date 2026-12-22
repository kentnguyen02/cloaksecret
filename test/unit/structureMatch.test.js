'use strict';

// D8 stage 1 (owner plan 2026-12-11): structural predicates P1 (co-location) and P2
// (id-linkage) over parsed trees, plus the shipped-catalogue endpoint bridge.
const test = require('node:test');
const assert = require('node:assert');

const S = require('../fixtures/secrets');
const {
  p1ProviderBlocks, p1SlotBlocks, p2IdLinkage, matchStructure, secretShape,
} = require('../../src/cloak-core/structureMatch');
const { endpointsFromCatalogue, endpointForProvider } = require('../../src/cloak-core/builtinEndpoints');

// an opaque unprefixed key: >= 40 chars, mixed classes, no vendor prefix.
const OPAQUE = 's-51LroHKcndoxbv8mUMqffNOhbAvfSPb7zHnWWiZGtdNyOYuZl9PHDfFCsdjvCDN3FEM3I';
// the same shape under an id-named field: Freebuff's 31 identifier rows.
const ID72 = OPAQUE;

test('P1: a co-located block in an unknown-named dir is a provider block, no catalog entry', () => {
  const tree = {
    providers: {
      'mystery-agent': { apiKey: S.SYNTH_GENERIC_ASSIGNED, baseUrl: 'https://api.mystery.example/v1' },
    },
  };
  const rows = p1ProviderBlocks(tree, '.mystery-agent/config.json');
  assert.equal(rows.length, 1);
  assert.equal(rows[0].pairing, 'co-location');
  assert.equal(rows[0].provider, 'mystery-agent');
  assert.equal(rows[0].endpoint, 'https://api.mystery.example/v1');
  assert.equal(rows[0].value, S.SYNTH_GENERIC_ASSIGNED);
  assert.equal(rows[0].keyFile, '.mystery-agent/config.json');
});

test('P1: a secret without a URL, or a URL without a secret, is not a provider block', () => {
  assert.deepEqual(p1ProviderBlocks({ p: { apiKey: S.SYNTH_GENERIC_ASSIGNED } }, 'x.json'), []);
  assert.deepEqual(p1ProviderBlocks({ p: { baseUrl: 'https://api.example.com/v1' } }, 'x.json'), []);
});

test('P2: a split key and URL join by provider id across files', () => {
  const files = [
    { path: 'auth.json', format: 'json', text: JSON.stringify({ openrouter: { type: 'api', key: OPAQUE } }) },
    { path: 'opencode.json', format: 'json', text: JSON.stringify({ provider: { openrouter: { options: { baseURL: 'https://openrouter.ai/api/v1' } } } }) },
  ];
  const rows = p2IdLinkage(files);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].pairing, 'id-linkage');
  assert.equal(rows[0].provider, 'openrouter');
  assert.equal(rows[0].endpoint, 'https://openrouter.ai/api/v1');
  assert.equal(rows[0].endpointSource, 'config');
  assert.equal(rows[0].keyFile, 'auth.json');
  assert.equal(rows[0].endpointFile, 'opencode.json');
});

test('P2: no shared id on either side means no join', () => {
  const files = [
    { path: 'auth.json', format: 'json', text: JSON.stringify({ anthropic: { key: OPAQUE } }) },
    { path: 'opencode.json', format: 'json', text: JSON.stringify({ provider: { openai: { options: { baseURL: 'https://api.openai.com/v1' } } } }) },
  ];
  assert.deepEqual(p2IdLinkage(files), []);
  const bare = [
    { path: 'a.json', format: 'json', text: JSON.stringify({ key: OPAQUE }) },
    { path: 'b.json', format: 'json', text: JSON.stringify({ baseURL: 'https://api.example.com/v1' }) },
  ];
  assert.deepEqual(p2IdLinkage(bare), [], 'a side with no id never joins');
});

test('identifier cut stays silent (freebuff pin)', () => {
  assert.equal(secretShape('projectId', ID72), null);
  assert.equal(secretShape('activeId', ID72), null);
  assert.deepEqual(p1ProviderBlocks({ projectId: ID72, baseUrl: 'https://api.example.com/v1' }, 'freebuff.json'), []);
});

test('credential-ish names still surface unprefixed values (opencode pin)', () => {
  for (const name of ['key', 'credentialRef', 'SOME_API_KEY']) {
    assert.ok(secretShape(name, OPAQUE), `${name} keeps an unprefixed value visible`);
  }
  const files = [
    { path: 'auth.json', format: 'json', text: JSON.stringify({ openrouter: { key: OPAQUE } }) },
    { path: 'opencode.json', format: 'json', text: JSON.stringify({ provider: { openrouter: { baseURL: 'https://openrouter.ai/api/v1' } } }) },
  ];
  assert.equal(p2IdLinkage(files).length, 1);
});

test('catalogue bridge: a provider id answers its shipped endpoint', () => {
  const map = endpointsFromCatalogue({ openrouter: { api: 'https://openrouter.ai/api/v1' } });
  assert.equal(endpointForProvider(map, 'openrouter'), 'https://openrouter.ai/api/v1');
  assert.equal(endpointForProvider(map, 'OPENROUTER'), 'https://openrouter.ai/api/v1', 'ids match case-insensitively');
  assert.equal(endpointForProvider(map, 'missing'), null);
});

test('catalogue bridge: two endpoints for one id fail closed', () => {
  const map = endpointsFromCatalogue({
    a: { id: 'x', api: 'https://one.example/v1' },
    b: { id: 'x', api: 'https://two.example/v1' },
  });
  assert.equal(endpointForProvider(map, 'x'), null);
});

test('Hermes models map: conflicting fields stay unknown and empty slots stay empty', () => {
  const api = 'https://one.example/v1';
  const catalogue = { alpha: { api, options: { baseURL: 'https://two.example/v1' } }, beta: { api, url: api } };
  assert.equal(endpointForProvider(catalogue, 'alpha'), null);
  assert.equal(endpointForProvider(catalogue, 'beta'), api);
  const files = [{ path: 'auth.json', format: 'json', text: JSON.stringify({ beta: { apiKey: '' } }) }];
  assert.deepEqual(p2IdLinkage(files, { catalogue }), []);
});

test('P2: conflicting config endpoints block catalogue fallback', () => {
  const catalogue = { alpha: { api: 'https://default.example/v1' } };
  const files = [
    { path: 'auth.json', format: 'json', text: JSON.stringify({ alpha: { key: OPAQUE } }) },
    { path: 'config.json', format: 'json', text: JSON.stringify({
      provider: { alpha: { baseURL: 'https://one.example/v1', options: { baseURL: 'https://two.example/v1' } } },
    }) },
  ];
  assert.equal(p2IdLinkage(files, { catalogue }).length, 0);
});

test('P2: the catalogue is a fallback and a real config endpoint wins', () => {
  const catalogue = { openrouter: { api: 'https://openrouter.ai/api/v1' } };
  const keyOnly = [{ path: 'auth.json', format: 'json', text: JSON.stringify({ openrouter: { key: OPAQUE } }) }];
  const fallback = p2IdLinkage(keyOnly, { catalogue });
  assert.equal(fallback.length, 1);
  assert.equal(fallback[0].endpointSource, 'catalogue');
  assert.equal(fallback[0].endpoint, 'https://openrouter.ai/api/v1');
  assert.equal(fallback[0].endpointFile, null);
  const withConfig = keyOnly.concat([{ path: 'opencode.json', format: 'json', text: JSON.stringify({ provider: { openrouter: { options: { baseURL: 'https://proxy.openrouter.example/v1' } } } }) }]);
  const direct = p2IdLinkage(withConfig, { catalogue });
  assert.equal(direct.length, 1);
  assert.equal(direct[0].endpointSource, 'config');
  assert.equal(direct[0].endpoint, 'https://proxy.openrouter.example/v1', 'the reachable config endpoint beats the catalogue');
});

test('P1 over yaml uses the slot path, never a tree walk', () => {
  const rows = p1SlotBlocks([
    { block: 'river', name: 'api_key', value: S.SYNTH_GENERIC_ASSIGNED },
    { block: 'river', name: 'base_url', value: 'https://api.river.ai/v1' },
  ], 'config.yaml');
  assert.equal(rows.length, 1);
  assert.equal(rows[0].pairing, 'co-location');
  assert.equal(rows[0].provider, 'river');
  assert.equal(rows[0].endpoint, 'https://api.river.ai/v1');
});

test('P2: a yaml binding joins the env key it names', () => {
  const files = [
    { path: '.env', format: 'env', text: `X_API_KEY=${OPAQUE}\n` },
    { path: 'config.yaml', format: 'yaml', bindings: [{ envName: 'X_API_KEY', baseUrl: 'https://api.river.ai/v1', block: 'river' }] },
  ];
  const rows = p2IdLinkage(files);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].endpoint, 'https://api.river.ai/v1');
  assert.equal(rows[0].keyFile, '.env');
  assert.equal(rows[0].endpointFile, 'config.yaml');
});

test('matchStructure: P1 wins over P2 for the same secret', () => {
  const files = [{
    path: 'q.json', format: 'json',
    text: JSON.stringify({ providers: { q: { apiKey: S.SYNTH_GENERIC_ASSIGNED, baseUrl: 'https://api.q.example/v1' } } }),
  }];
  const rows = matchStructure({ files });
  assert.equal(rows.length, 1);
  assert.equal(rows[0].pairing, 'co-location');
});

test('co-location only supersedes linkage for the same slot', () => {
  const key = S.SYNTH_OPENAI;
  const rows = matchStructure({ files: [
    { format: 'json', path: 'auth.json', tree: { primary: { key, baseUrl: 'https://one.example' }, secondary: { key } } },
    { format: 'json', path: 'config.json', tree: { secondary: { baseUrl: 'https://two.example' } } },
  ] });
  assert.deepEqual(rows.map(r => [r.context, r.endpoint]), [
    ['primary.key', 'https://one.example'], ['secondary.key', 'https://two.example'],
  ]);
});

test('array positions identify slots, never providers across files', () => {
  const key = S.SYNTH_OPENAI;
  const rows = matchStructure({ files: [
    { format: 'json', path: 'keys.json', tree: { providers: [
      { key, baseUrl: 'https://one.example' }, { id: 'beta', key }, { key },
    ] } },
    { format: 'json', path: 'urls.json', tree: { providers: [
      { id: 'beta', baseUrl: 'https://two.example' }, {}, { baseUrl: 'https://unrelated.example' },
    ] } },
  ] });
  assert.deepEqual(rows.map(r => [r.context, r.endpoint]), [
    ['providers[0].key', 'https://one.example'], ['providers[1].key', 'https://two.example'],
  ]);
});

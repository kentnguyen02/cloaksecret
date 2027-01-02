'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const run = require('../../scripts/community.cjs');
const user = { type: 'User', login: 'visitor' };
const issue = { number: 7, user, labels: [], state_reason: 'completed' };
const repo = { owner: { login: 'owner' } };
const event = (action, fields = {}) => ({ repository: repo, issue: { ...issue, ...fields }, action });
const pr = { repository: repo, action: 'opened', pull_request: issue };

test('welcome only first human PR and never duplicate a comment', async () => {
  const api = fake();
  await run(pr, api);
  await run(pr, api);
  assert.equal(api.posts.length, 1);
  assert.match(api.posts[0], /first pull request/i);
  const other = fake();
  other.history = [{ number: 2, pull_request: {} }];
  await run(pr, other);
  assert.equal(other.posts.length, 0);
});

function fake() {
  return {
    posts: [], history: [], comments: [], releases: [],
    async *list(path) {
      yield* (path.includes('comments') ? this.comments : this.history);
    },
    post(path, body) {
      this.posts.push(body);
      this.comments.push({ user: { login: 'github-actions[bot]' }, body });
    },
    published() { return this.releases; },
    announce(tag) { this.posts.push(tag); },
    async exists(tag) { return this.posts.includes(tag); },
  };
}

test('ignore owner, bot, ordinary opens and uncompleted closures', async () => {
  const api = fake();
  for (const author of [repo.owner, { ...user, login: 'OWNER' }, { ...user, type: 'Bot' }]) {
    await run(event('closed', { user: author }), api);
  }
  await run(event('opened'), api);
  await run(event('closed', { state_reason: 'not_planned' }), api);
  await run(event('closed', { state_reason: null }), api);
  assert.deepEqual(api.posts, []);
  await run(event('closed'), api);
  await run(event('closed'), api);
  assert.equal(api.posts.length, 1);
});

test('one invitation per integration, including relabels and closure', async () => {
  const api = fake();
  const labels = [{ name: 'integration' }];
  await run(event('opened', { labels }), api);
  await run({ ...event('labeled', { labels }), label: labels[0] }, api);
  await run(event('closed'), api);
  assert.equal(api.posts.length, 1);
  assert.match(api.posts[0], /integration/);
});

test('only announce published versions once, including automated publication', async () => {
  const api = fake();
  const release = { tag_name: 'v0.2.44-beta.1', published_at: '2027-01-02T11:00:00Z', draft: false };
  api.releases = [release, { ...release, draft: true, tag_name: 'v0.2.45' },
    { ...release, tag_name: 'v0.2.41', published_at: '2027-01-01T11:00:00Z' }];
  await run({ workflow_run: { created_at: '2027-01-02T10:00:00Z' } }, api);
  assert.deepEqual(api.posts, [release.tag_name]);
  await run({ release }, api);
  await run({ release: { ...release, tag_name: '@everyone' } }, api);
  assert.deepEqual(api.posts, [release.tag_name]);
});

test('adding the integration label later works only on an open issue', async () => {
  const api = fake();
  const labeled = state => ({ ...event('labeled', { state }), label: { name: 'integration' } });
  await run(labeled('closed'), api);
  assert.equal(api.posts.length, 0);
  await run(labeled('open'), api);
  await run(labeled('open'), api);
  assert.equal(api.posts.length, 1);
  assert.match(api.posts[0], /integration/);
});

test('a human cannot spoof the bot marker and issue history does not count as a PR', async () => {
  const api = fake();
  api.history = [{ number: 1 }, { number: 7, pull_request: {} }];
  api.comments.push({ user, body: '<!-- credloop-community:v1 -->' });
  await run(pr, api);
  assert.equal(api.posts.length, 1);
});

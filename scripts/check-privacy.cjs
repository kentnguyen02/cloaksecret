'use strict';

// Check the index before a commit and every outgoing tree before publication.
const fs = require('node:fs');
const { createHash } = require('node:crypto');
const { execFileSync } = require('node:child_process');
const { tracked, regular, readBlobs } = require('./architecture/git-view');
const cwd = process.cwd();
const git = (...args) => execFileSync('git', args, { cwd, windowsHide: true, encoding: 'utf8',
  maxBuffer: 32 * 1024 * 1024, stdio: ['ignore', 'pipe', 'pipe'] }).trim();
const files = new Set(('.cloak-public-snapshot .gitignore LICENSE llms.txt package.json package-lock.json src/mcp/server.json ' +
  'README.md credit.md REFERENCE.md CHANGELOG.md CODE_OF_CONDUCT.md CONTRIBUTING.md PRIVACY.md ROADMAP.md ecosystem/anthropic.md ecosystem/exa.md ecosystem/neon.md ecosystem/openai.md ecosystem/xai.md examples/claude/access-request.js examples/codex/connection-review.js examples/grok/connection-preview.js examples/neon/branch-access.js ' +
  'SECURITY.md SUPPORT.md THIRD_PARTY_NOTICES.md .githooks/pre-commit .githooks/pre-push .github/CODEOWNERS').split(' '));
const paths = [
  /^src\/(?:cloak-core|composer|service|shield|mcp)\/.+\.(?:js|html|css|ps1)$/,
  /^(?:scripts|bin|test|test-doubles)\/.+\.(?:cjs|js|ps1|py)$/,
  /^scripts\/architecture\/baseline\.json$/,
  /^test\/performance\/README\.md$/,
  /^skills\/(?:cloak-agent|cloak-setup|verify-cloak)\/.+\.(?:md|js)$/,
  /^installer\/windows\/.+\.(?:md|cjs|iss|ps1)$/,
  /^\.github\/.+\.(?:md|yml)$/,
];
const images = new Map([
  ["src/composer/credloop.png", "aa44fd83245e868303b5436c409f4c90777460da"],
  [
    "assets/cloak-shield.ico",
    "eadbd73de5c6f574f5c40ad6073931d48b913722"
  ],
  [
    "assets/dashboard.png", "b533719fdc5836faeb0ff74e0f5d52a6a2359a30"
  ],
  [
    "assets/credloop/dashboard.png",
    "45fd6b002da1a712b9ff601398e26e772b8db8d5"
  ],
  [
    "assets/playground.gif", "95ecbe2742cf0807ec083b9017bbe36b852bf376"
  ],
  [
    "assets/credloop/playground.gif",
    "d4fabb9eed725a02b4ca2424cf9880c399aec05e"
  ],
  [
    "assets/social-preview.png",
    "77b1979330f68d6e02db85308a88f09d16f4ff72"
  ],
  [
    "assets/social-preview-shot.png",
    "260b546bb1f64dcbce0ae779ddf7c5af0c578f6b"
  ],
  [
    "src/composer/icon.png",
    "0145d638325958cf553aa1926941e995d323287f"
  ]
]);
const privateName = /(?:^|\/)(?:docs-private|node_modules|data|test-artifacts|AGENTS\.md|CLAUDE\.md|\.env[^/]*|\.agents|\.codex|\.git|\.cloak[^/]*\/|[^/]*\.(?:bak|tmp|log|key|enc|db|pem|pfx))(?:\/|$)/i;
const home = /(?:\b[a-z]:[\\/]+users|\/(?:Users|home))[\\/]+([a-z0-9_.-]+)/gi;
const examples = new Set('x u dev owner alice bob demo test you public john ... john.exe'.split(' '));
const tokens = /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|gh[pousr]_[a-zA-Z0-9]{30,}|github_pat_[a-zA-Z0-9_]{40,}|npm_[a-zA-Z0-9]{36,}|AKIA[A-Z0-9]{16}|sk-(?:proj-)?[A-Za-z0-9_-]{40,}|AIza[A-Za-z0-9_-]{35}/g;
// Only the known synthetic test strings at their original paths are exempt.
const fixtures = new Set([
  "014a6a4512b74c60a27bb695cfacaef9f3d96805655b0bc0f65b5595cdbe6a77",
  "064f9c52691c0402209c3df6f858748c867051e824506607cc7f892787964001",
  "bd7037575d34a6da57e6ac5317a43fd750154d6ca7913bdf80984a4865b2f33f",
  "bfe44f5ecb848b9bde8d0d8423a13c455a70a7c7034c1b86d6d08d9312b127f3",
  "1b18c0316ae69890c9553fc3cc4bad39d1f6d70a606958a4a440ee1acf81bdab",
  "a14d0410294a001ba04bc51466a27822bfdb11404711c7ef3fde289d61a00b54",
  "56f60373e9e54496af730444a98ce544a5d5c905eba7b6233a3a0795b2120610",
  "c49e578b84bc7823f0b12b73680957b2ec4704c6b1d5643dd664da384be7dacf",
  "2e610065aecd912059a5cd418a7c866a57e25ee547527e854b9d91760e9bd971",
  "2903a69d7f050bf99f7230710b38c5d131fbef1c734da55dab8cc4da2f7ef843",
  "f073a06c91d52a3bed49a70cbf937fbcc584cdf9239fc8cdc06742db8482575f",
  "d02e19d99737442657f6c00f0032439657c2f74dd5a7bb79f42795f09e6a26d6",
  "464eca1b2ddaca1644c1c86a8e6a30cb1337c659eb7cda52e7d5dc2d6d15d1d3",
  "32c13601abaabc7b4c014e9c140617201439406fc4b62c1f5abddf12a190d0c1",
  "208291024b4ca7219037b6a5d661804e9cbefe73cdfc2ca1f869d54592f9f9d5",
  "a66a7ce42b816b38ff634704e9f4c2fa8239ea3f7ea619a9fc56cd6b6c46675c",
  "3d3b0e1f96a925e967ec43061d7b64f4b7650c13e702c84de3c4a292645766fb",
  "adbaa7677a4f59ff2de9a20a449e7a65397b545958d2c3e36860ae3a28109bae",
  "af0a0891bfdba09672d7191e084d78d295d747e85c969d362d5c1530c41edd8f"
]);
function contentProblem(name, text) {
  if (text.includes('\0') || text.includes('\ufffd')) return 'unexpected binary';
  for (const match of text.matchAll(home)) {
    const composerHomeRoute = (name === 'src/composer/index.html' || name === 'src/service/composerStatic.js' ||
      name === 'test/unit/serviceControls.test.js' || name === 'test/architecture/privacy.test.js') &&
      match[0] === ['', 'home', 'index.js'].join('/') && text.slice(match.index - 8, match.index) === 'features';
    const composerHomeStyle = (name === 'src/service/composerStyles.js' || name === 'test/unit/composerStyles.test.js') &&
      (match[1] === 'style.css' || match[1] === 'overview.css') &&
      text.slice(match.index - 9, match.index + match[0].length + 1) === ["'features", 'home', match[1] + "'"].join('/');
    if (composerHomeRoute || composerHomeStyle) continue;
    if (!examples.has(match[1].toLowerCase()) && !/^\d+$/.test(match[1])) return 'personal directory';
  }
  const normalized = text.replace(/\\+/g, '/');
  const testPath = /^(test|installer|scripts)\//.test(name);
  for (const match of normalized.matchAll(/\b[a-z]:\/([\w. -]+)\//gi)) {
    if (/^(?:ProgramData|Program Files|Windows|Users)$/i.test(match[1])) continue;
    if (name === 'src/cloak-core/agentCatalog.js' && match[1] === 'GLM') continue;
    if (name === 'src/service/appIcons.js' && match[1] === '...') continue;
    if (testPath && /^(?:docs|elsewhere|private|stale|uwp|[abxy]|\.\.\.|cloak-update-test|cloak|other|tools|vendor|first|next|glm|sample workspace|app|repos)$/i.test(match[1])) continue;
    return 'absolute workspace path';
  }
  if (/^(?:export\s+)?(?:[\w-]+_)?(?:API_KEY|ACCESS_TOKEN|PASSWORD|PRIVATE_KEY)\s*=\s*["']?[^\s"'<$]{12,}/im.test(text)) return 'credential assignment';
  for (const match of text.matchAll(tokens)) {
    const fingerprint = createHash('sha256').update(name + '\0' + match[0]).digest('hex');
    if (!fixtures.has(fingerprint)) return 'possible credential';
  }
}

const checked = new Set();
// These snapshots predate the installer icon change. Never accept the old icon in new commits.
const oldIconRevisions = new Set([
  '9a2401d02d30aa6d6f828fe183c6e2274bacad28',
  '1d9f6e6e5e604310c4cef96f086d45afbcfd383c',
  'c3daf767878c0979430e8ff93a0512af249a91c9',
  '819029614751f318eec8d23b36012fdb9f02e83b',
  '1d7267e2377fcff3febd51b45cab2f97205a8a3f'
]);
function inspect(revision) {
  const todo = [];
  for (const [name, entry] of tracked(cwd, revision)) {
    const key = name + ':' + entry.oid;
    if (!regular(entry)) throw Error('symlink or submodule');
    if (name === 'assets/cloak-shield.ico' && entry.oid === 'd6547532d3797b2d5cfc2ed59d3889997fb97832' &&
        oldIconRevisions.has(revision)) continue;
    // This merge retains the exact public guide from 1d7f4d2 before it was split.
    if (revision === '2582a6fb74839c66556252f51bbf25a6ad23357e' && name === 'ECOSYSTEM.md' &&
        entry.oid === 'c5c743251c83fbf90d1629bf7474ac8832bec889') continue;
    if (checked.has(key)) continue;
    checked.add(key);
    if (images.has(name) && images.get(name) === entry.oid) continue;
    // npm 0.2.30 reads these two paths from main.
    if ((name === 'assets/dashboard.png' || name === 'assets/playground.gif') &&
        images.get(name.replace('assets/', 'assets/credloop/')) === entry.oid) continue;
    const localBenchmark = /^(?:scripts\/benchmark(?:-quick-scan)?\.cjs$|test\/performance\/|test\/unit\/benchmark\.test\.js$)/i;
    if (localBenchmark.test(name) || privateName.test(name) || /[\\:\x00-\x1f]/.test(name) ||
        (!files.has(name) && !paths.some(re => re.test(name)))) throw Error('path requires review: ' + JSON.stringify(name));
    todo.push([name, entry.oid]);
  }
  const blobs = readBlobs(cwd, [...new Set(todo.map(([, oid]) => oid))]);
  for (const [name, oid] of todo) {
    const problem = contentProblem(name, blobs.get(oid).toString('utf8'));
    if (problem) throw Error(problem + ' in ' + name);
  }
}
const sha = /^[0-9a-f]{40}$/;
function range(base, tip) {
  if (!sha.test(base) || !sha.test(tip)) throw Error('invalid revision');
  git('merge-base', '--is-ancestor', base, tip);
  // Validate all parent chains back to published history, including both sides of merges.
  const verified = new Set([base]);
  const revisions = git('rev-list', '--parents', '--reverse', '--topo-order', base + '..' + tip);
  for (const row of revisions.split('\n').filter(Boolean)) {
    const [id, ...parents] = row.split(' ');
    if (!parents.length) throw Error('unrelated or incomplete history');
    for (const parent of parents) {
      if (!verified.has(parent)) git('merge-base', '--is-ancestor', parent, base);
    }
    if (contentProblem('', git('show', '-s', '--format=%B', id))) throw Error('commit message');
    inspect(id);
    verified.add(id);
  }
}
function push(remote, url) {
  if (remote !== 'origin' || !/^(?:https:\/\/github\.com\/|git@github\.com:)kentnguyen02\/credloop(?:\.git)?$/i.test(url)) throw Error('unexpected destination');
  const lines = fs.readFileSync(0, 'utf8').trim().split(/\r?\n/).filter(Boolean);
  for (const line of lines) {
    const [, tip, ref, old] = line.split(' ');
    if (!sha.test(tip) || !sha.test(old) || /^0+$/.test(tip)) throw Error('invalid push');
    if (!/^refs\/heads\//.test(ref) && !/^refs\/tags\//.test(ref)) throw Error('unexpected ref');
    const anchor = /^0+$/.test(old) ? git('rev-parse', '--verify', 'refs/remotes/origin/main') : old;
    const commit = git('rev-parse', '--verify', tip + '^{commit}');
    if (tip !== commit && contentProblem('', git('cat-file', '-p', tip))) throw Error('tag message');
    range(anchor, commit);
    inspect(commit);
  }
}
process.env.GIT_NO_REPLACE_OBJECTS = '1';
const [flag, a, b] = process.argv.slice(2);
try {
  if (flag === '--pre-push') push(a, b);
  else if (flag === '--base') range(a, git('rev-parse', 'HEAD'));
  else if (!flag || flag === '--staged') inspect();
  else throw Error('invalid options');
  console.log('Privacy checks passed');
} catch (error) {
  const reason = error.status !== undefined ? 'Git history or fast-forward check' : error.message;
  console.error('Publication blocked: ' + reason);
  process.exitCode = 1;
}

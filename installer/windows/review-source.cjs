'use strict';
// Local review only. This never creates a Git repository or publishes files.
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const root = path.resolve(__dirname, '../..');
const git = (...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8' }).trim();
const out = fs.mkdtempSync(path.join(root, 'dist/windows-preview/review-'));
const names = git('ls-files', '-z', '--', 'bin', 'src', 'skills/cloak-agent', 'skills/cloak-setup', 'scripts', 'test', 'test-doubles',
  'assets/cloak-shield.ico', '.github', '.gitignore', 'package.json', 'package-lock.json',
  'LICENSE', 'README.md', 'CHANGELOG.md', 'CODE_OF_CONDUCT.md', 'CONTRIBUTING.md',
  'PRIVACY.md', 'ROADMAP.md', 'SECURITY.md', 'SUPPORT.md').split('\0').filter(Boolean);
for (const file of ['build.ps1','verify-build.ps1','check-node.ps1','cloak.iss','lifecycle.ps1','acceptance.ps1','fixture.cjs','test-update.ps1','README.md','review-source.cjs']) {
  names.push('installer/windows/' + file);
}
const rules = {
  privateKey: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
  token: /(?:sk-|gh[pousr]_|github_pat_|AIza|xox[baprs]-)[\w-]{20,}/,
  profile: /[a-z]:[\\/]+Users[\\/]+[^\\/\s]+/i,
  email: /[\w.+-]+@[\w.-]+\.[a-z]{2,}/i,
  binary: /\0/,
};
names.push('.github/workflows/windows-preview.yml');
const manifest = [];
for (const name of [...new Set(names)].sort()) {
  const source = path.join(root, name);
  if (!fs.lstatSync(source).isFile() || fs.realpathSync(source) !== source ||
      /(^|\/)(\.env|registry\.(json|enc)|.*\.(?:bak|log|tmp|enc|zip|exe|pem|pfx)$)/i.test(name)) {
    throw Error('Unexpected path ' + name);
  }
  let data = fs.readFileSync(source);
  if (name.startsWith('test/') && name.endsWith('.js')) {
    let text = data.toString();
    const home = process.env.USERPROFILE && path.basename(process.env.USERPROFILE);
    const parent = path.basename(path.dirname(root));
    if (home && /^[A-Z]{4,}$/.test(home)) {
      text = text.replaceAll('Users/' + home + '/', 'Users/Demo/')
        .replaceAll('Users\\\\' + home + '\\\\', 'Users\\\\Demo\\\\')
        .replaceAll("'" + home + "'", "'Demo'");
    }
    if (parent.includes(' ')) text = text.replaceAll('D:\\\\' + parent + '\\\\', 'D:\\\\sample workspace\\\\');
    data = Buffer.from(text);
  }
  const flags = Object.keys(rules).filter(k => rules[k].test(data.toString()));
  const dest = path.join(out, 'source', name);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, data, {flag: 'wx'});
  if (!fs.readFileSync(dest).equals(data)) throw Error('Copy failed');
  manifest.push({ name, sha256: createHash('sha256').update(data).digest('hex'), flags });
}
const marker = Buffer.from('public snapshot\n');
fs.writeFileSync(path.join(out, 'source', '.cloak-public-snapshot'), marker);
manifest.push({ name: '.cloak-public-snapshot', sha256: createHash('sha256').update(marker).digest('hex'), flags: ['generated'] });
fs.writeFileSync(path.join(out, 'review.json'), JSON.stringify({ base: git('rev-parse','HEAD'), manifest }, null, 2));
console.log(out, manifest.length);
for (const key of Object.keys(rules)) console.log(key, manifest.filter(x => x.flags.includes(key)).length);

'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const checker = path.resolve(__dirname, '../../scripts/check-architecture.js');
function run(cwd, cmd, args) {
  const result = spawnSync(cmd, args, { cwd, encoding: 'utf8', windowsHide: true });
  if (result.error) throw result.error;
  return { status: result.status, output: result.stdout + result.stderr };
}
function fixture(t) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cloak-architecture-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const write = (name, text) => {
    const file = path.join(dir, name);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text);
  };
  const git = (...args) => {
    const result = run(dir, 'git', args);
    if (result.status !== 0) throw new Error(result.output);
    return result;
  };
  git('init', '-q');
  write('package.json', JSON.stringify({ name: 'fixture', version: '1.0.0', files: ['bin/', 'src/'] }));
  write('package-lock.json', JSON.stringify({ name: 'fixture', version: '1.0.0', lockfileVersion: 3, packages: { '': { name: 'fixture', version: '1.0.0' } } }));
  for (const name of ['cloak-core', 'service', 'composer', 'shield', 'mcp']) write(`src/${name}/index.js`, "'use strict';\n");
  write('src/shield/helperProcess.js', "const path = require('node:path');\npath.join(__dirname, 'helper.ps1');\n");
  write('src/shield/helper.ps1', '# fixture\n');
  write('scripts/architecture/baseline.json', JSON.stringify({ legacyEdges: [], cycles: [], missingAssets: [] }, null, 2) + '\n');
  git('add', '.');
  git('-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm', 'baseline');
  return { dir, write, git, check: (...args) => run(dir, process.execPath, [checker, ...args]) };
}
module.exports = { fixture };

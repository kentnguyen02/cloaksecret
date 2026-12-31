'use strict';

const { readdirSync } = require('node:fs');
const { spawnSync } = require('node:child_process');

function discover(dir) {
  return readdirSync(`test/${dir}`).filter(n => n.endsWith('.test.js')).sort().map(n => `test/${dir}/${n}`);
}

// Balance by Windows duration, not case count. New files default to the first group.
const unit = discover('unit');
const integration = discover('integration');
const groups = {
  core: [],
  binding: ['bindingPilot', 'bindingRotate', 'vault', 'proxy-core', 'ops-cli', 'consumerOverride', 'serviceResume', 'proxy-query-scrub'],
  transport: ['proxy-llm', 'provider-probes', 'auth-scope', 'shield', 'alarm', 'auth-core', 'dns', 'vaultDamaged'],
  install: ['protocolInstall', 'distributionPilot', 'security-red', 'scan', 'update-pipeline', 'surface'],
};
const remaining = new Set(integration);
for (const [name, subjects] of Object.entries(groups)) {
  groups[name] = subjects.map(subject => {
    const file = `test/integration/${subject}.test.js`;
    if (!remaining.delete(file)) throw new Error(`Missing or duplicate file: ${file}`);
    return file;
  });
}
groups.core = [...remaining, ...unit];
const slow = new Set(['apps', 'customProvidersCache', 'integrationPlan', 'misc', 'ops', 'proxy', 'registry', 'scan', 'setupRecovery', 'vault']);
const lanes = {
  ...groups,
  quick: unit.filter(f => !slow.has(f.slice('test/unit/'.length, -'.test.js'.length))),
  standard: [...unit, 'test/integration/dns.test.js', 'test/integration/proxy-core.test.js', 'test/integration/security-audit.test.js'],
};
const [, , lane, option] = process.argv;
if (!Object.hasOwn(lanes, lane) || !lanes[lane].length) throw new Error('Unknown or empty test lane');
if (option === '--list') {
  console.log(JSON.stringify(lanes[lane]));
} else {
  const result = spawnSync(process.execPath, [
    '--test', '--test-reporter=tap', '--test-concurrency=1', '--test-timeout=90000', ...lanes[lane],
  ], { stdio: 'inherit' });
  if (result.error) throw result.error;
  process.exitCode = result.status ?? 1;
}

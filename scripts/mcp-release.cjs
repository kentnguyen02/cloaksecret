'use strict';

function render(pkg, template, tag) {
  const [entry] = template.packages;
  if (tag !== 'v' + pkg.version || !pkg.version || !pkg.mcpName || pkg.mcpName !== template.name ||
      template.packages.length !== 1 || entry.registryType !== 'npm' || entry.identifier !== pkg.name) {
    throw new Error('MCP release must match the tagged npm package');
  }
  return { ...template, version: pkg.version, packages: [{ ...entry, version: pkg.version }] };
}

if (require.main === module) {
  const manifest = render(require('../package.json'), require('../src/mcp/server.json'), process.env.GITHUB_REF_NAME);
  process.stdout.write(JSON.stringify(manifest, null, 2) + '\n');
}
module.exports = render;

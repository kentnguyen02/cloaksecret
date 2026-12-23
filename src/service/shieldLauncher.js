'use strict';

function shieldWrapperFileContent(nodePath, cloakJsPath) {
  const runTarget = `"${nodePath}" "${cloakJsPath}" shield`;
  const literal = '"' + runTarget.replace(/"/g, '""') + '"';
  return `CreateObject("WScript.Shell").Run ${literal}, 0, False\r\n`;
}

function ownerNodeFromStartupVbs(text) {
  const raw = String(text ?? '').replace(/^\uFEFF/, '');
  const runLine = raw.split(/\r?\n/).find((line) => /\bRun\b/i.test(line));
  if (!runLine) return null;
  const match = /"([^"]+)"/.exec(runLine.replace(/""/g, '"'));
  if (!match) return null;
  const nodePath = match[1].trim();
  return /[\\/]node(\.exe)?$/i.test(nodePath) ? nodePath : null;
}

module.exports = { shieldWrapperFileContent, ownerNodeFromStartupVbs };

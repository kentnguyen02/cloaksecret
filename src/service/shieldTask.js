'use strict';

const fs = require('node:fs');
const path = require('node:path');

// one registration shape for the toggle, setup-isolation.ps1 and cloak-setup.
const SHIELD_TASK_NAME = 'CloakShield';
function shieldTaskRegistrationArgs(cmd, taskName = SHIELD_TASK_NAME) {
  return ['/Create', '/F', '/SC', 'ONLOGON', '/TN', taskName, '/TR', cmd, '/IT', '/RL', 'LIMITED'];
}

// BUGFIX (2026-11-08): a console node.exe cannot be started windowless by task scheduler, so /TR
// points at the .vbs launcher (Run(cmd, 0, False)). the xml declares the owner SID, InteractiveToken,
// LeastPrivilege and PT0S so the scheduler never kills the detached launch.

function shieldTaskXml({ ownerSid, command, commandArguments }) {
  const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  // schema order matters: Triggers, Principals (the plural wrapper, a bare <Principal> is
  // rejected), Settings, Actions. UserId is the SID: a name can fail to map from SYSTEM.
  return [
    '<?xml version="1.0" encoding="UTF-16"?>',
    '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">',
    '  <Triggers>',
    '    <LogonTrigger/>',
    '  </Triggers>',
    '  <Principals>',
    '    <Principal id="Author">',
    `      <UserId>${esc(ownerSid)}</UserId>`,
    '      <LogonType>InteractiveToken</LogonType>',
    '      <RunLevel>LeastPrivilege</RunLevel>',
    '    </Principal>',
    '  </Principals>',
    '  <Settings>',
    '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>',
    '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>',
    '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>',
    '    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>',
    '  </Settings>',
    '  <Actions Context="Author">',
    '    <Exec>',
    `      <Command>${esc(command)}</Command>`,
    ...(commandArguments != null ? [`      <Arguments>${esc(commandArguments)}</Arguments>`] : []),
    '    </Exec>',
    '  </Actions>',
    '</Task>',
    '',
  ].join('\r\n');
}

function shieldXmlCreateArgs(xmlPath, taskName = SHIELD_TASK_NAME) {
  return ['/Create', '/F', '/TN', taskName, '/XML', xmlPath];
}

// parse reg ProfileList output: the SID whose ProfileImagePath matches the owner profile.
// reg prints REG_EXPAND_SZ, so expand %systemroot% before comparing.
function ownerSidFromProfileList(out, ownerProfile) {
  const profile = ownerProfile ? path.resolve(ownerProfile).toLowerCase() : null;
  if (!profile) return null;
  for (const block of out.split(/HKEY_LOCAL_MACHINE/)) {
    const key = block.match(/ProfileList\\(S-1-5-21-[\d-]+)/);
    const img = block.match(/ProfileImagePath\s+REG_(?:SZ|EXPAND_SZ)\s+(\S[^\r\n]*)/);
    if (!key || !img) continue;
    const raw = img[1].trim()
      .replace(/%systemroot%/ig, (process.env.SystemRoot || 'C:\\Windows'))
      .replace(/%systemdrive%/ig, (process.env.SystemDrive || 'C:'));
    if (path.resolve(raw).toLowerCase() === profile) return key[1];
  }
  return null;
}

/** owner SID from ProfileList: authoritative, since a name can fail to map from the SYSTEM
 *  context (2026-11-08). a SID in <UserId> needs no mapping. */
function resolveOwnerSid(options, ownerContext) {
  if (typeof options.resolveOwnerSid === 'function') return options.resolveOwnerSid(ownerContext.ownerProfile);
  // keyed by profile: a shared cache would leak one service's SID into another.
  const cacheKey = ownerContext.ownerProfile ? path.resolve(ownerContext.ownerProfile).toLowerCase() : null;
  if (cacheKey !== null && resolveOwnerSid.cache && resolveOwnerSid.cache.key === cacheKey) {
    return resolveOwnerSid.cache.sid;
  }
  let sid = null;
  try {
    const profile = cacheKey;
    if (profile) {
      const { execFileSync } = require('node:child_process');
      const out = execFileSync('reg.exe', ['query', 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList', '/s', '/v', 'ProfileImagePath'], { windowsHide: true, timeout: 10000 }).toString();
      sid = ownerSidFromProfileList(out, profile);
    }
  } catch { sid = null; }
  // P2-4 (2026-11-08): cache only a success, a transient reg.exe null used to stick for the process life.
  if (sid && cacheKey !== null) resolveOwnerSid.cache = { key: cacheKey, sid };
  return sid;
}

/** write the xml to dataDir (no spaces, so /XML has no quoting trap) as UTF-16LE with BOM to
 *  match the declaration. null when the SID cannot be resolved, never guess a principal. */
function writeShieldTaskXml(deps) {
  const sid = deps.resolveOwnerSid();
  if (!sid) return null;
  fs.mkdirSync(deps.shieldStateDir, { recursive: true });
  const xml = Buffer.from('\uFEFF' + shieldTaskXml({ ownerSid: sid, command: deps.shieldXmlCommand, commandArguments: deps.shieldXmlArguments }), 'utf16le');
  fs.writeFileSync(deps.shieldTaskXmlPath, xml);
  return deps.shieldTaskXmlPath;
}

function defaultShieldTaskRunner(shieldWrapperPath) {
  const { execFile } = require('node:child_process');
  const run = (file, args) => new Promise((resolve) => {
    execFile(file, args, { windowsHide: true, timeout: 15000 }, (err, stdout, stderr) => {
      resolve({ ok: !err, output: (String(stdout || '') + String(stderr || '')).trim() });
    });
  });
  return {
    query: () => run('schtasks', ['/Query', '/TN', SHIELD_TASK_NAME]),
    exists: () => run('schtasks', ['/Query', '/TN', SHIELD_TASK_NAME]),
    queryXml: () => run('schtasks', ['/Query', '/TN', SHIELD_TASK_NAME, '/XML']),
    createXml: (xmlPath) => run('schtasks', shieldXmlCreateArgs(xmlPath)),
    create: () => run('schtasks', shieldTaskRegistrationArgs(shieldWrapperPath)),
    start: () => run('schtasks', ['/Run', '/TN', SHIELD_TASK_NAME]),
    end: () => run('schtasks', ['/End', '/TN', SHIELD_TASK_NAME]),
    // taskkill /T: the tray host is a child of node and lingers 10 s, a pid kill leaves a false icon.
    killPid: (pid) => run('taskkill', ['/PID', String(pid), '/T', '/F']),
  };
}

module.exports = {
  SHIELD_TASK_NAME,
  shieldTaskRegistrationArgs,
  resolveOwnerSid,
  writeShieldTaskXml,
  defaultShieldTaskRunner,
};

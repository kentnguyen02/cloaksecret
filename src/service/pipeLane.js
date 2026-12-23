'use strict';

// the secret pipe: a windows named-pipe
// listener parallel to the TCP service. node creates pipes with a permissive DACL (everyone,
// anonymous), so it is tightened at boot to SYSTEM + Administrators + the owner sid. a failed
// tighten closes the lane permanently.

const net = require('node:net');

const MAX_PIPE_LINE_BYTES = 1024 * 1024;
const PIPE_LINE_IDLE_MS = 15000;

const TIGHTEN_PS = `
$ErrorActionPreference = 'Stop'
$full = "\\\\.\\pipe\\__PIPE__"
$sddl = '__SDDL__'
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class CloakPipeAcl {
  [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
  public static extern IntPtr CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);
  [DllImport("advapi32.dll", SetLastError = true)]
  public static extern uint GetSecurityInfo(IntPtr handle, int ObjectType, uint SecurityInfo, IntPtr pSidOwner, IntPtr pSidGroup, IntPtr pDacl, IntPtr pSacl, out IntPtr pSecurityDescriptor);
  [DllImport("advapi32.dll", SetLastError = true)]
  public static extern uint SetKernelObjectSecurity(IntPtr handle, uint SecurityInformation, IntPtr pSecurityDescriptor);
  [DllImport("advapi32.dll", SetLastError = true)]
  public static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr pSecurityDescriptor, uint RequestedStringRevision, uint SecurityInformation, out IntPtr pStringSecurityDescriptor, out uint pStringSDLen);
  [DllImport("kernel32.dll")] public static extern IntPtr LocalFree(IntPtr hMem);
  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr hObject);
}
"@
$SE_KERNEL_OBJECT = 6
$DACL_INFO = 4
$rsd = New-Object System.Security.AccessControl.RawSecurityDescriptor($sddl)
$bin = New-Object byte[] $rsd.BinaryLength
$rsd.GetBinaryForm($bin, 0)
$pNew = [Runtime.InteropServices.Marshal]::AllocHGlobal($bin.Length)
[Runtime.InteropServices.Marshal]::Copy($bin, 0, $pNew, $bin.Length)
$handle = [CloakPipeAcl]::CreateFileW($full, [uint32]'0x80000000' -bor [uint32]'0x40000000' -bor [uint32]'0x00040000' -bor [uint32]'0x00020000', 3, [IntPtr]::Zero, 3, [uint32]'0x40000000', [IntPtr]::Zero)
if ($handle -eq [IntPtr](-1) -or $handle -eq [IntPtr]::Zero) { Write-Output 'open-failed'; exit 1 }
$rc = [CloakPipeAcl]::SetKernelObjectSecurity($handle, $DACL_INFO, $pNew)
$pCheck = [IntPtr]::Zero
$rc2 = [CloakPipeAcl]::GetSecurityInfo($handle, $SE_KERNEL_OBJECT, $DACL_INFO, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [ref]$pCheck)
$str = [IntPtr]::Zero; $len = 0
$sddlOut = 'unreadable'
if ($rc2 -eq 0) {
  $ok = [CloakPipeAcl]::ConvertSecurityDescriptorToStringSecurityDescriptorW($pCheck, 1, $DACL_INFO, [ref]$str, [ref]$len)
  if ($ok) {
    $sddlOut = [Runtime.InteropServices.Marshal]::PtrToStringUni($str)
    [CloakPipeAcl]::LocalFree($str) | Out-Null
    # Windows can abbreviate the local Administrator SID as LA.
    if ($sddlOut.Contains(';;;LA)')) {
      $actual = New-Object System.Security.AccessControl.RawSecurityDescriptor($sddlOut)
      $owner = @($rsd.DiscretionaryAcl | Where-Object { $_.SecurityIdentifier.Value -match '^S-1-5-21-' })
      $localAdmin = @($actual.DiscretionaryAcl | Where-Object { $_.SecurityIdentifier.Value -match '^S-1-5-21-.+-500$' })
      if ($owner.Count -eq 1 -and $localAdmin.Count -eq 1 -and $localAdmin[0].SecurityIdentifier.Equals($owner[0].SecurityIdentifier)) {
        $sddlOut = $sddlOut.Replace(';;;LA)', (';;;' + $owner[0].SecurityIdentifier.Value + ')'))
      }
    }
  }
}
[CloakPipeAcl]::CloseHandle($handle) | Out-Null
[Runtime.InteropServices.Marshal]::FreeHGlobal($pNew) | Out-Null
Write-Output ("set-rc:$rc sddl:$sddlOut")
`;

// rights field is a mnemonic or a hex mask like 0x1f01ff; [A-Z]{2} alone misses hex ACEs (2026-11-20).
const SDDL_RIGHTS = '(?:0[xX][0-9A-Fa-f]+|[A-Za-z]{2})';
const WORLD_ACE_RE = new RegExp(`\\(A;;${SDDL_RIGHTS};;;(?:WD|AN)\\)`, 'i');
const SYS_ACE_RE = new RegExp(`\\(A;;${SDDL_RIGHTS};;;SY\\)`, 'i');
const OWNER_ACE_RE = new RegExp(`\\(A;;${SDDL_RIGHTS};;;S-1-5-21-`, 'i');
const TIGHTEN_OUTPUT_RE = /set-rc:(\d+)\s+sddl:(.+)$/;

const OWNER_SDDL = 'D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;<OWNER_SID>)';
// system attest lane: SYSTEM and nothing else. a same-user process cannot open it even with the token.
const SYSTEM_SDDL = 'D:P(A;;GA;;;SY)';

// judge the tightener's output (`set-rc:<n> sddl:<sddl>`). fail-closed: unparseable output or a
// zero SetKernelObjectSecurity return leaves the lane unverified. no everyone/anonymous ACE may remain.
function tightenSddl(tightenOutput, strict = false) {
  if (typeof tightenOutput !== 'string' || !tightenOutput.trim()) return false;
  const m = TIGHTEN_OUTPUT_RE.exec(tightenOutput);
  if (!m) return false;
  if (m[1] === '0') return false;
  const sddl = m[2];
  const sysAce = SYS_ACE_RE.test(sddl);
  if (strict) {
    // every allow ACE must name SYSTEM: the SID spellings (world, admins, anonymous) reopen it.
    const aces = sddl.match(/\(A;[^;]*;[^;]*;[^;]*;[^;]*;[^)]*\)/gi) || [];
    const sysAnyFlags = new RegExp(`\\(A;[^;]*;${SDDL_RIGHTS};[^;]*;[^;]*;SY\\)`, 'i');
    return aces.length > 0 && aces.every((ace) => sysAnyFlags.test(ace));
  }
  const ownerAce = OWNER_ACE_RE.test(sddl);
  // audit 2026-11-23: every allow ACE is judged by its trustee. SYSTEM, administrators and one
  // owner SID pass; an extra trustee fails closed.
  const aces = sddl.match(/\(A;[^;]*;[^;]*;[^;]*;[^;]*;[^)]*\)/gi) || [];
  if (!aces.length) return false;
  const trusteeOf = (ace) => {
    const parts = ace.slice(1, -1).split(';');
    return String(parts[5] || '').trim();
  };
  const okTrustee = (t) => t === 'SY' || t === 'BA' || /^S-1-5-21-/.test(t);
  return (sysAce || ownerAce) && !WORLD_ACE_RE.test(sddl) && aces.every((ace) => okTrustee(trusteeOf(ace)));
}

// create the tightened listener. opts: pipeName, ownerSid, aclMode, auth(token, hello),
// onCall(msg), psExe, log. resolves once the DACL verdict is in; ready is false on a failed tighten.
async function createPipeLane(opts) {
  const { pipeName, ownerSid, auth, onCall, psExe, log } = opts;
  const strict = opts.aclMode === 'system';
  const full = `\\\\.\\pipe\\${pipeName}`;
  const wantedSddl = strict
    ? SYSTEM_SDDL
    : OWNER_SDDL.replace('<OWNER_SID>', ownerSid || '');
  const script = TIGHTEN_PS.replace('__PIPE__', pipeName).replace('__SDDL__', wantedSddl);
  const psArgs = Array.isArray(opts.psArgs) ? opts.psArgs : ['-NoProfile', '-NonInteractive', '-Command', script];
  const lineIdleMs = Number(opts.lineIdleMs) > 0 ? Number(opts.lineIdleMs) : PIPE_LINE_IDLE_MS;
  // dispatch gate (fail-closed): nothing reaches onCall until the tightened SDDL verifies. the
  // listen-to-tighten window is permissive, a call answered there serves secrets to everyone.
  const gate = { ready: false, dead: false };

  const server = net.createServer((socket) => {
    let authed = false;
    let parts = [];   // Buffers: a multi-byte UTF-8 char may straddle a TCP segment
    let bufLen = 0;
    let lineTimer = null;
    let authTimer = null;
    const clearLineTimer = () => { if (lineTimer) { clearTimeout(lineTimer); lineTimer = null; } };
    const disarmAuthTimer = () => { if (authTimer) { clearTimeout(authTimer); authTimer = null; } };
    const armLineTimer = () => {
      clearLineTimer();
      lineTimer = setTimeout(() => {
        lineTimer = null;
        parts = [];
        bufLen = 0;
        try { socket.write(JSON.stringify({ error: 'line_timeout' }) + '\n'); } catch {}
        socket.end();
      }, lineIdleMs);
      lineTimer.unref?.();
    };
    // pre-auth idle window (audit 2026-11-20): a peer could otherwise hold an unauthenticated socket forever.
    authTimer = setTimeout(() => {
      authTimer = null;
      try { socket.write(JSON.stringify({ error: 'auth_timeout' }) + '\n'); } catch {}
      socket.end();
    }, lineIdleMs);
    authTimer.unref?.();
    socket.on('data', async (d) => {
      if (bufLen + d.length > MAX_PIPE_LINE_BYTES) {
        clearLineTimer();
        parts = [];
        bufLen = 0;
        try { socket.write(JSON.stringify({ error: 'line_too_large' }) + '\n'); } catch {}
        socket.end();
        return;
      }
      parts.push(d);
      bufLen += d.length;
      let data = parts.length === 1 ? parts[0] : Buffer.concat(parts, bufLen);
      parts = [];
      const msgs = [];
      let idx;
      while ((idx = data.indexOf(0x0a)) >= 0) {
        // bytes up to \n are complete: a continuation byte is >= 0x80, so no sequence straddles it.
        const line = data.slice(0, idx).toString('utf8');
        data = data.slice(idx + 1);
        if (!line.trim()) continue;
        let msg;
        try { msg = JSON.parse(line); } catch { socket.write(JSON.stringify({ error: 'bad_json' }) + '\n'); continue; }
        msgs.push(msg);
      }
      bufLen = data.length;
      if (bufLen) { parts.push(data); armLineTimer(); } else clearLineTimer();

      for (const msg of msgs) {
        if (!authed) {
          // the whole hello rides to auth: F06-1 needs the client's pid + port claim beside the token.
          const verdict = msg.hello ? await auth(msg.hello.token, msg.hello) : false;
          const ok = verdict === true || (verdict && verdict.ok === true);
          if (ok) {
            authed = true;
            disarmAuthTimer();
            socket.write(JSON.stringify({ ready: true }) + '\n');
          } else {
            disarmAuthTimer();
            socket.write(JSON.stringify({ error: 'unauthorized', reason: (verdict && verdict.reason) || 'token' }) + '\n');
            socket.end();
          }
          continue;
        }
        if (!gate.ready) {
          // fail-closed boot window or dead lane: authenticated, but never dispatched.
          socket.write(JSON.stringify({ id: msg.id || null, error: gate.dead ? 'lane_closed' : 'lane_not_ready' }) + '\n');
          continue;
        }
        try {
          const result = await onCall(msg);
          socket.write(JSON.stringify({ id: msg.id || null, result }) + '\n');
        } catch (e) {
          socket.write(JSON.stringify({ id: msg.id || null, error: String(e && e.message || e).slice(0, 200) }) + '\n');
        }
      }
    });
    socket.on('end', () => { clearLineTimer(); disarmAuthTimer(); });
    socket.on('close', () => { clearLineTimer(); disarmAuthTimer(); });
    socket.on('error', () => { clearLineTimer(); disarmAuthTimer(); });
  });

  await new Promise((resolve, reject) => {
    server.on('error', reject);
    server.listen(full, resolve);
  });

  // Tighten immediately after listen (the boot window is permissive until this lands).
  const { spawn } = require('node:child_process');
  const tighten = await new Promise((resolve) => {
    const child = spawn(psExe, psArgs, { windowsHide: true });
    let out = '';
    child.stdout.on('data', (d) => { out += String(d); });
    let settled = false;
    const deadline = setTimeout(() => settle(out.trim() || 'tighten-timeout'), 15000);
    const settle = (v) => { if (!settled) { settled = true; clearTimeout(deadline); child.kill(); resolve(v); } };
    child.on('close', () => settle(out.trim()));
    child.on('error', () => settle('spawn-failed'));
  });
  const sddlMatch = TIGHTEN_OUTPUT_RE.exec(tighten);
  const tightenedSddl = sddlMatch ? sddlMatch[2] : tighten;
  const verified = tightenSddl(tighten, strict);
  gate.ready = verified;
  gate.dead = !verified;
  if (log) {
    log.security(verified ? 'pipe-lane-tightened' : 'pipe-lane-tighten-unverified', { pipeName, sddl: tightenedSddl.slice(0, 160) });
    if (!verified) {
      // loud: the lane stays up for diagnostics but refuses every secret call.
      log.security('pipe-lane-closed-refusing-calls', { pipeName, output: tighten.slice(0, 200) });
    }
  }

  return {
    server,
    pipeName: full,
    sddl: tightenedSddl,
    verified,
    close() { server.close(); },
  };
}

module.exports = { createPipeLane, tightenSddl };

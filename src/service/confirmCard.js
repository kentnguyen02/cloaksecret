'use strict';

// SYSTEM confirm card launcher (isolation boundary, 2026-11-22). the isolated service runs as
// SYSTEM in session 0, so a card launched by the owner process is not a human gate. this one runs
// as SYSTEM in the active console session, holds no key, answers over the SYSTEM-only pipe.

const { spawn } = require('node:child_process');

const LAUNCH_PS = `
$ErrorActionPreference = 'Stop'
$src = @'
using System;
using System.Runtime.InteropServices;
public static class CloakCardLauncher {
  [DllImport("kernel32.dll")] public static extern uint WTSGetActiveConsoleSessionId();
  [DllImport("kernel32.dll")] public static extern IntPtr GetCurrentProcess();
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool OpenProcessToken(IntPtr h, uint d, out IntPtr t);
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool DuplicateTokenEx(IntPtr h, uint d, IntPtr sa, int lvl, int type, out IntPtr n);
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool SetTokenInformation(IntPtr t, int cls, IntPtr info, int len);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool CreateProcessAsUser(IntPtr t, string app, string cmd, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string dir, ref STARTUPINFO si, out PROCESS_INFORMATION pi);
  [DllImport("kernel32.dll")] public static extern void CloseHandle(IntPtr h);
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool LookupPrivilegeValue(string sys, string name, out LUID luid);
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool AdjustTokenPrivileges(IntPtr t, bool disableAll, ref TOKEN_PRIVILEGES tp, int len, IntPtr prev, out int ret);
  [StructLayout(LayoutKind.Sequential)] public struct LUID { public uint Low; public int High; }
  [StructLayout(LayoutKind.Sequential)] public struct TOKEN_PRIVILEGES { public int Count; public LUID Luid; public int Attributes; }
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] public struct STARTUPINFO {
    public int cb; public string lpReserved; public string lpDesktop; public string lpTitle;
    public int dwX; public int dwY; public int dwXSize; public int dwYSize;
    public int dwXCountChars; public int dwYCountChars; public int dwFillAttribute;
    public int dwFlags; public short wShowWindow; public short cbReserved2;
    public IntPtr lpReserved2; public IntPtr hStdInput; public IntPtr hStdOutput; public IntPtr hStdError;
  }
  [StructLayout(LayoutKind.Sequential)] public struct PROCESS_INFORMATION {
    public IntPtr hProcess; public IntPtr hThread; public int ProcessId; public int ThreadId;
  }
  public static bool Enable(IntPtr tok, string name) {
    LUID l; if (!LookupPrivilegeValue(null, name, out l)) return false;
    TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES(); tp.Count = 1; tp.Luid = l; tp.Attributes = 2;
    int ret; return AdjustTokenPrivileges(tok, false, ref tp, Marshal.SizeOf(typeof(TOKEN_PRIVILEGES)), IntPtr.Zero, out ret);
  }
}
'@
Add-Type -TypeDefinition $src -ErrorAction Stop
$session = [CloakCardLauncher]::WTSGetActiveConsoleSessionId()
$who = [Security.Principal.WindowsIdentity]::GetCurrent().Name
if ($session -eq [uint32]::4294967295) { throw 'no active console session' }
$proc = [CloakCardLauncher]::GetCurrentProcess()
$tok = [IntPtr]::Zero
if (-not [CloakCardLauncher]::OpenProcessToken($proc, 0xF01FF, [ref]$tok)) { throw "OpenProcessToken failed $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
foreach ($p in @('SeTcbPrivilege','SeIncreaseQuotaPrivilege','SeAssignPrimaryTokenPrivilege')) {
  if (-not [CloakCardLauncher]::Enable($tok, $p)) { throw "could not enable $p" }
}
$dup = [IntPtr]::Zero
if (-not [CloakCardLauncher]::DuplicateTokenEx($tok, 0xF01FF, [IntPtr]::Zero, 2, 1, [ref]$dup)) { throw "DuplicateTokenEx failed $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
$sidPtr = [Runtime.InteropServices.Marshal]::AllocHGlobal(4)
[Runtime.InteropServices.Marshal]::WriteInt32($sidPtr, [int]$session)
$setOk = [CloakCardLauncher]::SetTokenInformation($dup, 12, $sidPtr, 4)
$setErr = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
# 183 = ERROR_ALREADY_EXISTS: the session id was already this value. Harmless.
if (-not $setOk -and $setErr -ne 183) { throw "SetTokenInformation(TokenSessionId) failed $setErr" }
$si = New-Object CloakCardLauncher+STARTUPINFO
$si.cb = [Runtime.InteropServices.Marshal]::SizeOf([type]'CloakCardLauncher+STARTUPINFO')
$si.lpDesktop = 'winsta0\\default'
$pi = New-Object CloakCardLauncher+PROCESS_INFORMATION
$card = $env:CLOAK_CARD_SCRIPT
$exe = $env:CLOAK_CARD_PS
if (-not (Test-Path -LiteralPath $card)) { throw "card script missing: $card" }
if (-not (Test-Path -LiteralPath $exe)) { throw "powershell missing: $exe" }
$secret = $env:CLOAK_CARD_SECRET
$credId = $env:CLOAK_CARD_CREDID
$pipe = $env:CLOAK_CARD_ATTESTPIPE
$theme = $env:CLOAK_CARD_THEME
if ($secret -notmatch '^[0-9a-f]{32}$' -or $credId -notmatch '^cred_[0-9a-f]{24}$' -or $pipe -notmatch '^\\\\\\\\\.\\\\pipe\\\\') { throw 'invalid card arguments' }
$cmd = '"' + $exe + '" -NoProfile -STA -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + $card + '" -SystemCard -CardSecret ' + $secret + ' -CardCredId ' + $credId + ' -AttestPipe "' + $pipe + '" -CardTheme ' + $theme
$ok = [CloakCardLauncher]::CreateProcessAsUser($dup, $exe, $cmd, [IntPtr]::Zero, [IntPtr]::Zero, $false, 0, [IntPtr]::Zero, (Split-Path -Parent $card), [ref]$si, [ref]$pi)
if (-not $ok) { throw "CreateProcessAsUser failed $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
[Runtime.InteropServices.Marshal]::FreeHGlobal($sidPtr)
[CloakCardLauncher]::CloseHandle($pi.hProcess)
[CloakCardLauncher]::CloseHandle($pi.hThread)
[CloakCardLauncher]::CloseHandle($dup)
[CloakCardLauncher]::CloseHandle($tok)
Write-Output ("CARDLAUNCH pid={0} session={1} launcher={2} setSession={3}/{4}" -f $pi.ProcessId, $session, $who, $setOk, $setErr)
`;

// duplicate our own SYSTEM token, enable TCB/quota/assign-primary-token, move it to the active
// console session id, then CreateProcessAsUser on winsta0\default. no UAC prompt, we are SYSTEM.
// a SetTokenInformation 183 means the session id was already set.
//
// launch one card in the owner's interactive session; resolves once the process exists. opts:
// psExe, cardScript, secret (32 hex), credId, attestPipe, theme. the answer rides the attest pipe.
function launchConfirmCard({ psExe, cardScript, secret, credId, attestPipe, theme = 'dark' }) {
  const env = {
    ...process.env,
    CLOAK_CARD_SCRIPT: String(cardScript || ''),
    CLOAK_CARD_PS: String(psExe || ''),
    CLOAK_CARD_SECRET: String(secret || ''),
    CLOAK_CARD_CREDID: String(credId || ''),
    CLOAK_CARD_ATTESTPIPE: String(attestPipe || ''),
    CLOAK_CARD_THEME: theme === 'light' ? 'light' : 'dark',
  };
  return new Promise((resolve, reject) => {
    const child = spawn(psExe, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', LAUNCH_PS],
      { env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '';
    let err = '';
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d) => { out = (out + String(d)).slice(-4000); });
    child.stderr.on('data', (d) => { err = (err + String(d)).slice(-4000); });
    child.on('error', (e) => reject(new Error('card-launch-spawn-failed: ' + e.message)));
    child.on('close', (code) => {
      if (code === 0 && /CARDLAUNCH pid=\d+/.test(out)) return resolve({ launched: true, output: out.trim() });
      reject(new Error('card-launch-failed: ' + (err.trim() || out.trim() || 'exit ' + code).slice(0, 300)));
    });
  });
}

module.exports = { launchConfirmCard };

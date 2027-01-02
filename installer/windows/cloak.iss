#ifndef Payload
  #error Pass the staged payload directory with /DPayload
#endif
#ifndef Version
  #error Pass the app version with /DVersion
#endif

[Setup]
AppId=Cloak.LocalDashboard
AppName=CredLoop
SetupIconFile={#Payload}\assets\cloak-shield.ico
AppVersion={#Version}
DefaultDirName={autopf}\Cloak
DisableDirPage=yes
UsePreviousAppDir=no
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
CloseApplications=no
RestartApplications=no
OutputBaseFilename=CredLoop-Setup-x64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Files]
Source: "{#Payload}\installer\check-node.ps1"; Flags: dontcopy
Source: "{#Payload}\*"; DestDir: "{app}\{#BuildId}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{commonprograms}\CredLoop"; Filename: "http://127.0.0.1:8787/"

[Code]
var
  SetupFailed: Boolean;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Code: Integer;
begin
  Result := '';
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{autopf}\Cloak')) <> 0 then
  begin
    Result := 'Install CredLoop in the default protected Program Files directory.';
    exit;
  end;
  ExtractTemporaryFile('check-node.ps1');
  if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
     '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' +
     ExpandConstant('{tmp}\check-node.ps1') + '"', '', SW_HIDE, ewWaitUntilTerminated, Code)
    or (Code <> 0) then
    Result := 'Install the Windows x64 version of Node.js 22 or later from nodejs.org in Program Files, then try again.';
end;

function RunLifecycle(Mode: String): Boolean;
var
  Code: Integer;
  App: String;
begin
  App := ExpandConstant('{app}\{#BuildId}');
  if Mode = 'Remove' then begin
    Result := False;
    if not RegQueryStringValue(HKLM64, 'Software\Cloak\Installer', 'Active', App) then exit;
    if CompareText(ExtractFileDir(App), ExpandConstant('{app}')) <> 0 then exit;
    if Length(ExtractFileName(App)) <> 64 then exit;
  end;
  Result := Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'),
    '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' +
    App + '\installer\lifecycle.ps1" -Action ' + Mode, App,
    SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0);
end;

procedure CurStepChanged(Step: TSetupStep);
begin
  if Step <> ssPostInstall then exit;
  SetupFailed := True;
  if RunLifecycle('Install') then
    SetupFailed := False
  else begin
    Log('CredLoop lifecycle failed. Setup exit code 10.');
    SuppressibleMsgBox('CredLoop setup did not complete. Check the original Windows account, port and existing CredLoop installation before retrying.', mbError, MB_OK, IDOK);
  end;
end;

procedure CurPageChanged(PageID: Integer);
begin
  if (PageID = wpFinished) and SetupFailed then begin
    WizardForm.FinishedHeadingLabel.Caption := 'CredLoop setup did not complete';
    WizardForm.FinishedLabel.Caption := 'Check the original Windows account, port and existing CredLoop installation before retrying.';
  end;
end;

function GetCustomSetupExitCode: Integer;
begin
  if SetupFailed then Result := 10 else Result := 0;
end;

function InitializeUninstall(): Boolean;
begin
  Result := not UninstallSilent and
    (MsgBox('Restore the real keys and provider endpoints in connected apps before removing CredLoop? ' +
      'Some apps store restored keys as plain text. Your Vault will be kept.',
      mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES);
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
begin
  if (Step = usUninstall) and not RunLifecycle('Remove') then begin
    MsgBox('Removal stopped. Check the CredLoop service and connected apps before retrying.',
      mbError, MB_OK);
    Abort;
  end;
end;

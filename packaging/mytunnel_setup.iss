; MyTunnel Windows Installer — Inno Setup 6 Dual-Directory Architecture
; Installs:
;   - Desktop GUI (--onedir, replaceable LGPL-3.0 Qt/PySide6): {autopf}\MyTunnel Desktop
;   - Protected elevated helper (strict ACLs): {commonpf64}\MyTunnel (via install_protected_helper.ps1)
;   - Transient staging (hardened ACLs, deleted in finally): {commonpf64}\MyTunnel_Staging
;
; Fails closed if invoked directly without all required build-time /D defines.

#ifndef MyAppVersion
  #error MyAppVersion define is required (invoke via scripts\build_installer_inno.ps1).
#endif
#ifndef MyAppVersionNumeric
  #error MyAppVersionNumeric define is required.
#endif
#ifndef GuiDistDir
  #error GuiDistDir define is required.
#endif
#ifndef InstallerScriptPath
  #error InstallerScriptPath define is required.
#endif
#ifndef HelperPyPath
  #error HelperPyPath define is required.
#endif
#ifndef LauncherExePath
  #error LauncherExePath define is required.
#endif
#ifndef PythonEmbedZipPath
  #error PythonEmbedZipPath define is required.
#endif
#ifndef CPythonLicensePath
  #error CPythonLicensePath define is required.
#endif
#ifndef ExpectedInstallerSha256
  #error ExpectedInstallerSha256 define is required.
#endif
#ifndef ExpectedHelperSha256
  #error ExpectedHelperSha256 define is required.
#endif
#ifndef ExpectedLauncherSha256
  #error ExpectedLauncherSha256 define is required.
#endif
#ifndef ExpectedPythonZipSha256
  #error ExpectedPythonZipSha256 define is required.
#endif
#ifndef OutputDir
  #error OutputDir define is required.
#endif
#ifndef OutputBaseFilename
  #error OutputBaseFilename define is required.
#endif

[Setup]
AppId={{8C4F3E7A-91B2-4D6E-A5C1-2E7B8F4019D3}
AppName=MyTunnel
AppVersion={#MyAppVersion}
AppVerName=MyTunnel {#MyAppVersion}
AppPublisher=Netro (Sub1r/MyTunnel)
AppPublisherURL=https://github.com/Sub1r/MyTunnel
AppSupportURL=https://github.com/Sub1r/MyTunnel/issues
VersionInfoVersion={#MyAppVersionNumeric}
VersionInfoProductName=MyTunnel
VersionInfoProductTextVersion={#MyAppVersion}
VersionInfoDescription=MyTunnel Personal WireGuard VPN Desktop Client Installer
DefaultDirName={autopf}\MyTunnel Desktop
DisableDirPage=yes
DefaultGroupName=MyTunnel
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.22000
CloseApplications=yes
CloseApplicationsFilter=*.exe,*.dll
RestartApplications=no
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName=MyTunnel {#MyAppVersion}
UninstallDisplayIcon={app}\MyTunnel.exe
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseFilename}

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
; Standard-user desktop GUI (--onedir with loose, replaceable LGPL-3.0 Qt/PySide6 DLLs)
Source: "{#GuiDistDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#CPythonLicensePath}"; DestDir: "{app}\licenses"; DestName: "CPython-LICENSE.txt"; Flags: ignoreversion

; Protected helper staging inputs — strictly inside Program Files, NEVER {tmp}
Source: "{#InstallerScriptPath}"; DestDir: "{commonpf64}\MyTunnel_Staging"; DestName: "install_protected_helper.ps1"; Flags: ignoreversion uninsneveruninstall
Source: "{#HelperPyPath}"; DestDir: "{commonpf64}\MyTunnel_Staging"; DestName: "elevated_helper.py"; Flags: ignoreversion uninsneveruninstall
Source: "{#LauncherExePath}"; DestDir: "{commonpf64}\MyTunnel_Staging"; DestName: "mytunnel_launcher.exe"; Flags: ignoreversion uninsneveruninstall
Source: "{#PythonEmbedZipPath}"; DestDir: "{commonpf64}\MyTunnel_Staging"; DestName: "python-3.13.17-embed-amd64.zip"; Flags: ignoreversion uninsneveruninstall

[Icons]
Name: "{group}\MyTunnel"; Filename: "{app}\MyTunnel.exe"
Name: "{group}\Uninstall MyTunnel"; Filename: "{uninstallexe}"
Name: "{autodesktop}\MyTunnel"; Filename: "{app}\MyTunnel.exe"; Tasks: desktopicon

; Intentionally NO [Run] section launching MyTunnel.exe so the GUI is never started elevated.

[Code]
const
  INVALID_FILE_ATTRIBUTES = $FFFFFFFF;
  FILE_ATTRIBUTE_REPARSE_POINT = $0400;
  MIN_SUPPORTED_WIN11_BUILD = 26200;
  VC_RUNTIME_REG_KEY = 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64';
  VC_REDIST_URL = 'https://aka.ms/vs/17/release/vc_redist.x64.exe';

var
  StagingPrepared: Boolean;

function GetFileAttributesW(lpFileName: string): Cardinal;
  external 'GetFileAttributesW@kernel32.dll stdcall';

function IsReparsePoint(const Path: string): Boolean;
var
  Attrs: Cardinal;
begin
  Attrs := GetFileAttributesW(Path);
  if Attrs = INVALID_FILE_ATTRIBUTES then
    RaiseException('Unable to inspect attributes for path: ' + Path);
  Result := (Attrs and FILE_ATTRIBUTE_REPARSE_POINT) <> 0;
end;

procedure AssertNotReparsePoint(const Path, LabelText: string);
begin
  if IsReparsePoint(Path) then
    RaiseException(LabelText + ' must not be a symlink, junction, or reparse point: ' + Path);
end;

procedure AssertNotReparsePointIfExists(const Path, LabelText: string);
var
  Attrs: Cardinal;
begin
  Attrs := GetFileAttributesW(Path);
  if Attrs <> INVALID_FILE_ATTRIBUTES then
  begin
    if (Attrs and FILE_ATTRIBUTE_REPARSE_POINT) <> 0 then
      RaiseException(LabelText + ' must not be a symlink, junction, or reparse point: ' + Path);
  end;
end;

procedure SafeRemoveProtectedDir(const TargetDir: string);
begin
  AssertNotReparsePoint(ExpandConstant('{commonpf64}'), 'Program Files directory');
  AssertNotReparsePointIfExists(TargetDir, 'Protected directory');
  if DirExists(TargetDir) then
  begin
    if not DelTree(TargetDir, True, True, True) then
      Log('WARNING: Failed to completely remove protected directory: ' + TargetDir);
  end;
end;

procedure RunIcaclsOrRaise(const Args, StepLabel: string);
var
  IcaclsExe: string;
  ResultCode: Integer;
begin
  IcaclsExe := ExpandConstant('{sys}\icacls.exe');
  if not Exec(IcaclsExe, Args, '', SW_HIDE, ewWaitUntilTerminated, ResultCode) then
    RaiseException('Failed to execute icacls.exe during ' + StepLabel);
  if ResultCode <> 0 then
    RaiseException('icacls.exe failed during ' + StepLabel + ' (exit code ' + IntToStr(ResultCode) + ').');
end;

procedure PrepareHardenedStagingDir(const StagingDir: string);
begin
  AssertNotReparsePoint(ExpandConstant('{commonpf64}'), 'Program Files directory');
  if FileExists(StagingDir) then
    RaiseException('Staging path exists as a regular file instead of a directory: ' + StagingDir);
  AssertNotReparsePointIfExists(StagingDir, 'Staging directory');

  if DirExists(StagingDir) then
  begin
    if not DelTree(StagingDir, True, True, True) then
      RaiseException('Failed to clean pre-existing staging directory: ' + StagingDir);
  end;

  if not ForceDirectories(StagingDir) then
    RaiseException('Failed to create protected staging directory: ' + StagingDir);
  AssertNotReparsePoint(StagingDir, 'Staging directory');

  RunIcaclsOrRaise('"' + StagingDir + '" /reset', 'staging ACL reset');
  RunIcaclsOrRaise('"' + StagingDir + '" /setowner *S-1-5-32-544', 'staging owner assignment');
  RunIcaclsOrRaise(
    '"' + StagingDir + '" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F"',
    'staging ACL hardening'
  );
end;

function HasSufficientVcRuntime(): Boolean;
var
  Installed, Major, Minor, Bld: Cardinal;
begin
  Result := False;
  if not RegQueryDWordValue(HKLM64, VC_RUNTIME_REG_KEY, 'Installed', Installed) then
    Exit;
  if Installed <> 1 then
    Exit;
  if not RegQueryDWordValue(HKLM64, VC_RUNTIME_REG_KEY, 'Major', Major) then
    Exit;
  if not RegQueryDWordValue(HKLM64, VC_RUNTIME_REG_KEY, 'Minor', Minor) then
    Exit;
  if not RegQueryDWordValue(HKLM64, VC_RUNTIME_REG_KEY, 'Bld', Bld) then
    Exit;
  Result := (Major > 14) or ((Major = 14) and ((Minor > 44) or ((Minor = 44) and (Bld >= 35211))));
end;

function InitializeSetup(): Boolean;
var
  Ver: TWindowsVersion;
  ErrCode: Integer;
begin
  StagingPrepared := False;
  Result := True;
  GetWindowsVersionEx(Ver);
  if (Ver.Build < MIN_SUPPORTED_WIN11_BUILD) and (not WizardSilent) then
  begin
    if MsgBox(
      'MyTunnel targets Windows 11 x64 25H2/26H2 (build 26200+).' + #13#10 +
      'Detected Windows build: ' + IntToStr(Ver.Build) + '.' + #13#10#13#10 +
      'Continue for testing/evaluation anyway?',
      mbConfirmation,
      MB_YESNO
    ) <> IDYES then
    begin
      Result := False;
      Exit;
    end;
  end;

  if (not HasSufficientVcRuntime()) and (not WizardSilent) then
  begin
    if MsgBox(
      'PySide6-Essentials requires Microsoft Visual C++ 2015-2022 Redistributable (x64) >= 14.44.35211.' + #13#10 +
      'The centrally installed runtime was not detected or is older than required.' + #13#10#13#10 +
      'Open Microsoft''s official download link in your browser now?' + #13#10 +
      VC_REDIST_URL,
      mbConfirmation,
      MB_YESNO
    ) = IDYES then
    begin
      ShellExecAsOriginalUser('open', VC_REDIST_URL, '', '', SW_SHOWNORMAL, ewNoWait, ErrCode);
    end;
  end;
end;

function UpdateReadyMemo(
  Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo,
  MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String
): String;
var
  WireGuardStatus: string;
begin
  if FileExists(ExpandConstant('{commonpf64}\WireGuard\wireguard.exe')) then
    WireGuardStatus := 'Detected'
  else
    WireGuardStatus := 'Not detected (install separately from wireguard.com)';

  Result :=
    'System changes performed by this installer:' + NewLine +
    Space + '- Desktop GUI directory: ' + ExpandConstant('{app}') + NewLine +
    Space + '- Protected elevated helper directory: ' + ExpandConstant('{commonpf64}\MyTunnel') + ' (strict ACLs via install_protected_helper.ps1)' + NewLine +
    Space + '- Transient staging directory: ' + ExpandConstant('{commonpf64}\MyTunnel_Staging') + ' (deleted immediately after setup)' + NewLine +
    Space + '- Background services installed by MyTunnel: None' + NewLine +
    Space + '- User VPN profiles preserved at: %LOCALAPPDATA%\MyTunnel\profiles' + NewLine +
    Space + '- WireGuard for Windows status: ' + WireGuardStatus + NewLine +
    NewLine +
    MemoDirInfo + NewLine +
    MemoGroupInfo + NewLine +
    MemoTasksInfo;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  StagingDir: string;
  InstallRoot: string;
  PsExe: string;
  PsArgs: string;
  ExecOk: Boolean;
  ResultCode: Integer;
begin
  StagingDir := ExpandConstant('{commonpf64}\MyTunnel_Staging');
  InstallRoot := ExpandConstant('{commonpf64}\MyTunnel');

  if CurStep = ssInstall then
  begin
    AssertNotReparsePoint(ExpandConstant('{commonpf64}'), 'Program Files directory');
    AssertNotReparsePointIfExists(InstallRoot, 'Protected install directory');
    StagingPrepared := True;
    PrepareHardenedStagingDir(StagingDir);
  end
  else if CurStep = ssPostInstall then
  begin
    PsExe := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
    PsArgs :=
      '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + StagingDir + '\install_protected_helper.ps1"' +
      ' -StagedHelperPath "' + StagingDir + '\elevated_helper.py"' +
      ' -ExpectedHelperSha256 "{#ExpectedHelperSha256}"' +
      ' -StagedLauncherPath "' + StagingDir + '\mytunnel_launcher.exe"' +
      ' -ExpectedLauncherSha256 "{#ExpectedLauncherSha256}"' +
      ' -ExpectedInstallerSha256 "{#ExpectedInstallerSha256}"' +
      ' -PythonEmbedZipPath "' + StagingDir + '\python-3.13.17-embed-amd64.zip"' +
      ' -ExpectedPythonZipSha256 "{#ExpectedPythonZipSha256}"' +
      ' -InstallRoot "' + InstallRoot + '"' +
      ' -StagingRoot "' + StagingDir + '"';

    ExecOk := False;
    ResultCode := -1;
    try
      ExecOk := Exec(PsExe, PsArgs, StagingDir, SW_HIDE, ewWaitUntilTerminated, ResultCode);
    finally
      SafeRemoveProtectedDir(StagingDir);
      if not DirExists(StagingDir) then
        StagingPrepared := False;
    end;

    if (not ExecOk) or (ResultCode <> 0) then
      RaiseException('Protected helper installation failed (ExecOk=' + IntToStr(Ord(ExecOk)) + ', exit code ' + IntToStr(ResultCode) + ').');
  end;
end;

procedure DeinitializeSetup();
begin
  if StagingPrepared then
  begin
    try
      SafeRemoveProtectedDir(ExpandConstant('{commonpf64}\MyTunnel_Staging'));
    except
      Log('WARNING: DeinitializeSetup staging cleanup error: ' + GetExceptionMessage);
    end;
  end;
end;

function InitializeUninstall(): Boolean;
begin
  Result := True;
  if not UninstallSilent then
  begin
    if MsgBox(
      'Before uninstalling MyTunnel, disconnect any active WireGuard tunnel and close all MyTunnel windows.' + #13#10#13#10 +
      'Saved VPN profiles in %LOCALAPPDATA%\MyTunnel\profiles will be preserved.' + #13#10#13#10 +
      'Proceed with uninstallation?',
      mbConfirmation,
      MB_YESNO
    ) <> IDYES then
      Result := False;
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
  begin
    SafeRemoveProtectedDir(ExpandConstant('{commonpf64}\MyTunnel'));
    SafeRemoveProtectedDir(ExpandConstant('{commonpf64}\MyTunnel_Staging'));
    if DirExists(ExpandConstant('{commonpf64}\MyTunnel')) and (not UninstallSilent) then
    begin
      MsgBox(
        'Some files in C:\Program Files\MyTunnel remained locked and could not be removed.' + #13#10 +
        'Disconnect any active tunnel, close related processes, or reboot, then remove any remaining files in C:\Program Files\MyTunnel.',
        mbError,
        MB_OK
      );
    end;
  end;
end;

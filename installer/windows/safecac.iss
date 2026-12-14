; The SafeCAC installer for Windows: the bridge, the PKCS #11 module and the
; CNG key storage provider, which it registers. The bridge runs in the
; background (safecac-bridge.exe), from the end of the install and each time
; anyone signs in (docs/bridge.md). Built by the Release workflow:
;   iscc /DAppVersion=0.1.7 /DSourceDir=dist\windows /DOutputDir=dist installer\windows\safecac.iss
; With /DSign "/Ssafecac=$p" it signs Setup and its uninstaller through
; scripts\windows\sign.ps1 (docs/releasing.md).

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\..\target\release"
#endif
#ifndef OutputDir
  #define OutputDir "..\..\dist"
#endif

[Setup]
AppId={{6F0C9B52-6A43-4C8E-9C1E-5AFE0CAC0001}
AppName=SafeCAC
AppVersion={#AppVersion}
AppPublisher=SafeCAC
AppPublisherURL=https://safecac.com
DefaultDirName={autopf}\SafeCAC
DefaultGroupName=SafeCAC
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
ChangesEnvironment=yes
OutputDir={#OutputDir}
OutputBaseFilename=SafeCAC-Setup-windows-x64
LicenseFile=..\..\LICENSE
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayName=SafeCAC
; The app icon (assets/brand), on the installer, its shortcuts and in Apps.
SetupIconFile=..\..\assets\brand\safecac.ico
UninstallDisplayIcon={app}\safecac.ico
#ifdef Sign
SignTool=safecac pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $q{#AddBackslash(SourcePath)}..\..\scripts\windows\sign.ps1$q $f
SignedUninstaller=yes
#endif

[Files]
Source: "{#SourceDir}\pqbridge.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\safecac-bridge.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\pqpki.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\pqpkcs11.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\pqksp.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\pqksp-setup.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\assets\brand\safecac.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\THIRD-PARTY-LICENSES.md"; DestDir: "{app}"; Flags: ignoreversion

[InstallDelete]
; The console launcher of earlier versions, replaced by safecac-bridge.exe.
Type: files; Name: "{app}\safecac-bridge.cmd"

[Registry]
; The install folder on the system PATH, so pqbridge and pqksp-setup run from any prompt.
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; \
  ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Check: NeedsPath('{app}')
; The bridge starts in the background each time anyone signs in.
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; \
  ValueName: "SafeCAC Bridge"; ValueData: """{app}\safecac-bridge.exe"""; Flags: uninsdeletevalue

[Icons]
Name: "{group}\SafeCAC Bridge"; Filename: "{app}\safecac-bridge.exe"; WorkingDir: "{app}"; IconFilename: "{app}\safecac.ico"; Comment: "Start the SafeCAC bridge, if it is not running"
Name: "{group}\SafeCAC Bridge log"; Filename: "{app}\pqbridge.exe"; Parameters: "logs follow"; WorkingDir: "{app}"; IconFilename: "{app}\safecac.ico"; Comment: "Turn on the SafeCAC bridge's log and show it as it is written"
Name: "{group}\Uninstall SafeCAC"; Filename: "{uninstallexe}"
Name: "{autodesktop}\SafeCAC Bridge"; Filename: "{app}\safecac-bridge.exe"; WorkingDir: "{app}"; IconFilename: "{app}\safecac.ico"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "A desktop shortcut for the SafeCAC Bridge"; Flags: unchecked

[Run]
; The key storage provider: copied into System32 and registered with CNG.
Filename: "{app}\pqksp-setup.exe"; Parameters: "register"; StatusMsg: "Registering the SafeCAC key storage provider..."; Flags: runhidden waituntilterminated
; The bridge, for the user installing, without waiting for the next sign-in.
Filename: "{app}\safecac-bridge.exe"; StatusMsg: "Starting the SafeCAC bridge..."; Flags: nowait runasoriginaluser skipifsilent

[UninstallRun]
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM safecac-bridge.exe"; Flags: runhidden waituntilterminated; RunOnceId: "StopBridge"
Filename: "{app}\pqksp-setup.exe"; Parameters: "unregister"; Flags: runhidden waituntilterminated; RunOnceId: "UnregisterKsp"

[Code]
// A running bridge holds its program open: stop every user's before the
// files are replaced. It starts again at the end of the install.
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM safecac-bridge.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;

function NeedsPath(Dir: string): Boolean;
var
  Path: string;
begin
  if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Path) then
    Result := True
  else
    Result := Pos(';' + Uppercase(ExpandConstant(Dir)) + ';', ';' + Uppercase(Path) + ';') = 0;
end;

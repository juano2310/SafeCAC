; The SafeCAC installer for Windows: the bridge, the PKCS #11 module and the
; CNG key storage provider, which it registers. Built by the Release workflow:
;   iscc /DAppVersion=0.1.7 /DSourceDir=dist\windows /DOutputDir=dist installer\windows\safecac.iss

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

[Files]
Source: "{#SourceDir}\pqbridge.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\pqpki.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\pqpkcs11.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\pqksp.dll"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SourceDir}\pqksp-setup.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "safecac-bridge.cmd"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\assets\brand\safecac.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\THIRD-PARTY-LICENSES.md"; DestDir: "{app}"; Flags: ignoreversion

[Registry]
; The install folder on the system PATH, so pqbridge and pqksp-setup run from any prompt.
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; \
  ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; Check: NeedsPath('{app}')

[Icons]
Name: "{group}\SafeCAC Bridge"; Filename: "{app}\safecac-bridge.cmd"; WorkingDir: "{app}"; IconFilename: "{app}\safecac.ico"; Comment: "Connect your card reader to try.safecac.com"
Name: "{group}\Uninstall SafeCAC"; Filename: "{uninstallexe}"
Name: "{autodesktop}\SafeCAC Bridge"; Filename: "{app}\safecac-bridge.cmd"; WorkingDir: "{app}"; IconFilename: "{app}\safecac.ico"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "A desktop shortcut for the SafeCAC Bridge"; Flags: unchecked

[Run]
; The key storage provider: copied into System32 and registered with CNG.
Filename: "{app}\pqksp-setup.exe"; Parameters: "register"; StatusMsg: "Registering the SafeCAC key storage provider..."; Flags: runhidden waituntilterminated
Filename: "{app}\safecac-bridge.cmd"; Description: "Start the SafeCAC Bridge now"; Flags: postinstall nowait skipifsilent shellexec runasoriginaluser

[UninstallRun]
Filename: "{app}\pqksp-setup.exe"; Parameters: "unregister"; Flags: runhidden waituntilterminated; RunOnceId: "UnregisterKsp"

[Code]
function NeedsPath(Dir: string): Boolean;
var
  Path: string;
begin
  if not RegQueryStringValue(HKLM, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', Path) then
    Result := True
  else
    Result := Pos(';' + Uppercase(ExpandConstant(Dir)) + ';', ';' + Uppercase(Path) + ';') = 0;
end;

; Ferric Inno Setup Script
#define MyAppName "Ferric (FIPS)"
#ifndef MyAppVersion
#define MyAppVersion "3.0.0"
#endif
#define MyAppPublisher "Ferric"
#define MyAppURL "https://github.com/Orrae-Labs/ferron"
#define MyAppSupportURL "https://github.com/Orrae-Labs/ferron"
#define MyAppExeName "ferric.exe"

#if "x86_64-pc-windows-msvc" == MyAppTargetTriple
#define MyAppSetupArchitecture "x64"
#define MyAppArchitecturesAllowed "x64compatible"
#define MyAppInstallIn64BitMode "x64compatible"
#elif "aarch64-pc-windows-msvc" == MyAppTargetTriple
#define MyAppSetupArchitecture "x64"
#define MyAppArchitecturesAllowed "arm64"
#define MyAppInstallIn64BitMode "arm64"
#else
#define MyAppSetupArchitecture "x86"
#define MyAppArchitecturesAllowed "x86compatible"
#define MyAppInstallIn64BitMode ""
#endif

[Setup]
AppId={{6D170421-4B10-423E-8745-652314CE0938}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppSupportURL}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
DisableWelcomePage=no
LicenseFile=..\..\LICENSE
OutputDir=..\..\dist
OutputBaseFilename=ferric+fips-{#MyAppVersion}-{#MyAppTargetTriple}-setup
Compression=lzma
SolidCompression=yes
WizardStyle=modern dynamic
SetupIconFile=icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
UninstallDisplayName={#MyAppName} {#MyAppVersion}
WizardSmallImageFile=smallimage.png
WizardImageFile=image.png
;SetupArchitecture={#MyAppSetupArchitecture}
ArchitecturesAllowed={#MyAppArchitecturesAllowed}
ArchitecturesInstallIn64BitMode={#MyAppInstallIn64BitMode}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "path"; Description: "Add Ferric to the system PATH"; GroupDescription: "Additional tasks:"
Name: "service"; Description: "Install Ferric as a Windows service"; GroupDescription: "Additional tasks:"

[Files]
Source: "staging\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "staging\ferric-fmt.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "staging\ferric-kdl2ferric.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "staging\ferric-passwd.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "staging\ferric-precompress.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "staging\ferric-serve.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "staging\wwwroot\*"; DestDir: "{app}\wwwroot"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "staging\ferric.conf"; DestDir: "{commonappdata}\Ferric"; Flags: ignoreversion onlyifdoesntexist

[Dirs]
Name: "{commonappdata}\Ferric"; Permissions: users-modify

[Run]
; Install the service if requested
Filename: "{app}\{#MyAppExeName}"; Parameters: "winservice install -c ""{commonappdata}\Ferric\ferric.conf"""; StatusMsg: "Installing Windows Service..."; Tasks: service; Flags: runhidden

[UninstallRun]
; Stop and uninstall the service
Filename: "{app}\{#MyAppExeName}"; Parameters: "winservice uninstall"; RunOnceId: "UninstallService"; Flags: runhidden

[Registry]
; Add to PATH
Root: HKLM; Subkey: "SYSTEM\CurrentControlSet\Control\Session Manager\Environment"; \
    ValueType: expandsz; ValueName: "Path"; ValueData: "{olddata};{app}"; \
    Check: NeedsAddPath; Tasks: path

[Code]
function NeedsAddPath(): Boolean;
var
  OldPath: String;
begin
  if not RegQueryStringValue(HKEY_LOCAL_MACHINE, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', 'Path', OldPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + UpperCase(ExpandConstant('{app}')) + ';', ';' + UpperCase(OldPath) + ';') = 0;
end;

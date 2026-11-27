; NETWATCH per-user Windows installer.
; Installer metadata starts at 1.0.0; the application has no separate version constant yet.

#define AppName "NETWATCH"
#define AppVersion "1.0.0"
#define AppPublisher "NETWATCH"
#define AppExeName "NETWATCH.exe"

[Setup]
AppId={{2F214B43-670B-4F7D-8D27-8BB52F97DA28}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={localappdata}\Programs\NETWATCH
DefaultGroupName=NETWATCH
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
SetupIconFile=..\packaging\windows\netwatch.ico
UninstallDisplayIcon={app}\{#AppExeName}
UninstallDisplayName=NETWATCH
OutputDir=..\dist\installer
OutputBaseFilename=NETWATCH-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
CloseApplicationsFilter=NETWATCH.exe
RestartApplications=no
Uninstallable=yes

[Tasks]
Name: "desktopicon"; Description: "Create a Desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "..\dist\NETWATCH\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\NETWATCH"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"
Name: "{autodesktop}\NETWATCH"; Filename: "{app}\{#AppExeName}"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "Launch NETWATCH"; Flags: postinstall nowait skipifsilent

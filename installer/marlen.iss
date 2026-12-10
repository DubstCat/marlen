#define AppName "MARLEN"
#define AppVersion "0.4.0"
#define AppPublisher "DubstCat"
#define AppExeName "marlen.exe"
#define Launcher "Launch-Marlen.ps1"

[Setup]
AppId={{B9B8E22A-8A3A-4C73-9F51-65E8DDF6E2A1}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
DefaultDirName={localappdata}\Programs\MARLEN
DefaultGroupName=MARLEN
AllowNoIcons=yes
OutputDir=..\dist
OutputBaseFilename=MARLENSetup
SetupIconFile=marlen.ico
UninstallDisplayIcon={app}\marlen.exe
Compression=lzma2
SolidCompression=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
DisableDirPage=no
DisableProgramGroupPage=no
VersionInfoVersion={#AppVersion}
VersionInfoCompany={#AppPublisher}
VersionInfoDescription={#AppName} Installer

[Files]
Source: "..\dist\marlen-windows-amd64\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\MARLEN"; Filename: "powershell.exe"; Parameters: "-NoLogo -NoProfile -ExecutionPolicy Bypass -File ""{app}\{#Launcher}"""; WorkingDir: "{app}"; IconFilename: "{app}\marlen.ico"
Name: "{autodesktop}\MARLEN"; Filename: "powershell.exe"; Parameters: "-NoLogo -NoProfile -ExecutionPolicy Bypass -File ""{app}\{#Launcher}"""; WorkingDir: "{app}"; IconFilename: "{app}\marlen.ico"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Run]
Filename: "powershell.exe"; Parameters: "-NoLogo -NoProfile -ExecutionPolicy Bypass -File ""{app}\{#Launcher}"""; WorkingDir: "{app}"; Description: "Launch MARLEN"; Flags: postinstall nowait skipifsilent


#define MyAppName "GCP-Auditor"
#define MyAppVersion "1.0.0-beta.1"
#define MyAppExeName "GCP-Auditor.exe"
#define MyAppPublisher "GCP-Auditor"

[Setup]
AppId={{7B2D9F41-8C63-4A25-AE71-6F3C2B9D804E}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppVerName={#MyAppName} {#MyAppVersion}

DefaultDirName={localappdata}\Programs\GCP-Auditor
DefaultGroupName=GCP-Auditor
DisableProgramGroupPage=yes
PrivilegesRequired=lowest

ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible

UninstallDisplayName=GCP-Auditor
UninstallDisplayIcon={app}\GCP-Auditor.ico

SetupIconFile=assets\GCP-Auditor.ico

OutputDir=instalador
OutputBaseFilename=GCP-Auditor-Setup-1.0.0-beta.1

Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"

[Tasks]
Name: "desktopicon"; Description: "Crear acceso directo en el escritorio"; GroupDescription: "Accesos directos:"; Flags: unchecked

[Files]
Source: "dist\GCP-Auditor\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "assets\GCP-Auditor.ico"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\GCP-Auditor"; Filename: "{app}\GCP-Auditor.exe"; IconFilename: "{app}\GCP-Auditor.ico"
Name: "{autodesktop}\GCP-Auditor"; Filename: "{app}\GCP-Auditor.exe"; IconFilename: "{app}\GCP-Auditor.ico"; Tasks: desktopicon

[Run]
Filename: "{app}\GCP-Auditor.exe"; Description: "Iniciar GCP-Auditor"; Flags: postinstall nowait skipifsilent

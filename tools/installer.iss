; Inno Setup script: turns dist\UnifiedEvidenceAnalyzer into one setup .exe.
;
; Build (after tools\build_exe.ps1):
;   iscc /DAppVersion=0.1.0 tools\installer.iss
; Output: dist\UnifiedEvidenceAnalyzer-<version>-setup.exe
;
; Installs for the current user only, so no administrator password is needed.
; Cases and reports go to Documents\Unified Evidence Analyzer, never into the program folder.

#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#define AppName "Unified Evidence Analyzer"
#define AppExe "UnifiedEvidenceAnalyzer.exe"
#define WorkDir "{userdocs}\Unified Evidence Analyzer"

[Setup]
AppId={{6F1E2B7C-3D7A-4C59-9E0B-5A1D2C8E4F31}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=Air University Multan, DF project team
DefaultDirName={localappdata}\Programs\UnifiedEvidenceAnalyzer
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=UnifiedEvidenceAnalyzer-{#AppVersion}-setup
Compression=lzma2/max
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
UninstallDisplayIcon={app}\{#AppExe}

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"

[Files]
Source: "..\dist\UnifiedEvidenceAnalyzer\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Dirs]
Name: "{#WorkDir}\cases"
Name: "{#WorkDir}\reports_out"

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExe}"; WorkingDir: "{#WorkDir}"
Name: "{group}\{#AppName} (sample case)"; Filename: "{app}\{#AppExe}"; Parameters: "--sample"; WorkingDir: "{#WorkDir}"
; A command prompt where "uea new-case ...", "uea parse ...", "uea triage ..." work straight away.
Name: "{group}\{#AppName} command prompt"; Filename: "{cmd}"; Parameters: "/k ""set PATH={app};%PATH% && uea --version && echo Type uea commands to list the commands."""; WorkingDir: "{#WorkDir}"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; WorkingDir: "{#WorkDir}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "Open {#AppName} now"; WorkingDir: "{#WorkDir}"; Flags: nowait postinstall skipifsilent

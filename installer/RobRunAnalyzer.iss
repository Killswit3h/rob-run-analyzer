; Inno Setup script. Build with:  ISCC.exe /DAppVersion=1.0.0 installer\RobRunAnalyzer.iss
; Expects the published application (with its tools folder) in ..\publish\app
#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

[Setup]
AppId={{B6E4F1C2-7A3D-4E5B-9C21-5D8E0F3A7B14}
AppName=Rob Run Analyzer
AppVersion={#AppVersion}
AppVerName=Rob Run Analyzer {#AppVersion}
DefaultDirName={autopf}\RobRunAnalyzer
DefaultGroupName=Rob Run Analyzer
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.19041
OutputDir=..\dist
OutputBaseFilename=RobRunAnalyzer-Setup
Compression=lzma2/normal
SolidCompression=no
WizardStyle=modern
UninstallDisplayName=Rob Run Analyzer
UninstallDisplayIcon={app}\RobRunAnalyzer.exe
InfoBeforeFile=before-install.txt
; Force-close anything holding files we replace (Restart Manager), so the old
; "DeleteFile failed; code 32 ... being used by another process" dialog stops appearing.
CloseApplications=force

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Shortcuts:"; Flags: unchecked

[Files]
Source: "..\publish\app\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "Run-Rob-Run-Analyzer-Auto.cmd"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\Rob Run Analyzer"; Filename: "{app}\RobRunAnalyzer.exe"
Name: "{group}\Rob Run Analyzer - auto-run"; Filename: "{app}\Run-Rob-Run-Analyzer-Auto.cmd"
Name: "{group}\Uninstall Rob Run Analyzer"; Filename: "{uninstallexe}"
Name: "{autodesktop}\Rob Run Analyzer"; Filename: "{app}\RobRunAnalyzer.exe"; Tasks: desktopicon
Name: "{autodesktop}\Rob Run Analyzer - auto-run"; Filename: "{app}\Run-Rob-Run-Analyzer-Auto.cmd"; Tasks: desktopicon

[Run]
Filename: "{app}\RobRunAnalyzer.exe"; Description: "Start Rob Run Analyzer"; Flags: nowait postinstall skipifsilent
Filename: "{app}\Run-Rob-Run-Analyzer-Auto.cmd"; Description: "Run Rob Run Analyzer (auto-run)"; WorkingDir: "{app}"; Flags: nowait postinstall skipifsilent runascurrentuser

[Code]
{ Ghidra's analyzeHeadless runs under java.exe. If one survives the analyzer
  (e.g. force-killed app, or an elevated leftover a non-elevated installer
  can't taskkill), it holds tools\ghidra\...\Public_Release.jar open and the
  file replace fails with error 32. Kill our own java.exe before files are
  touched - best effort, path-filtered so unrelated java apps survive. }
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  Result := '';
  NeedsRestart := False;
  Exec(ExpandConstant('{cmd}'),
    '/c powershell -NoProfile -Command "Get-Process java -ErrorAction SilentlyContinue | Where-Object Path -like *RobRunAnalyzer* | Stop-Process -Force"',
    ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ResultCode);
end;

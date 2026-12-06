# Building Rob Run Analyzer

## Layout

| Path | Contents |
| --- | --- |
| `src/RobRunAnalyzer.Core` | Discovery, classification, inventory, PE analysis, source recovery, reports, storage (`net10.0`, no Windows dependency) |
| `src/RobRunAnalyzer.Windows` | Windows collectors: processes, modules, windows, signatures, installed applications, run-time monitor |
| `src/RobRunAnalyzer.App` | WPF application (MVVM), produces `RobRunAnalyzer.exe` |
| `tests/RobRunAnalyzer.Fixtures` | Synthetic test programs and the synthetic machine |
| `tests/RobRunAnalyzer.Core.Tests` | Tests that run on any operating system |
| `tests/RobRunAnalyzer.Windows.Tests` | Tests against a real Windows machine and the bundled tools |
| `tools/SampleReport` | Generates the sample report from synthetic data |
| `tools/ghidra_scripts` | The Ghidra export script |
| `build/fetch-tools.ps1` | Downloads Ghidra, the Temurin JDK and Detect It Easy |
| `installer/RobRunAnalyzer.iss` | Inno Setup script for `RobRunAnalyzer-Setup.exe` |
| `.github/workflows/build.yml` | The complete build, test and packaging pipeline |

## Automated build (recommended)

Every push to `main` runs `.github/workflows/build.yml` on a Windows runner. It builds, runs both
test suites, generates the sample report, downloads and verifies the tools, publishes the
application, runs its self-check and window check, builds the installer, installs it silently,
self-checks the installed copy, and attaches `RobRunAnalyzer-Setup.exe` to a release.

## Building on Windows by hand

Requirements: Windows 10/11 x64, the .NET 10 SDK, Inno Setup 6, PowerShell 7.

```powershell
dotnet build RobRunAnalyzer.slnx -c Release
dotnet test tests/RobRunAnalyzer.Core.Tests -c Release

./build/fetch-tools.ps1 -Destination tools/bundle
$env:ROBRUN_TOOLS_DIR = (Resolve-Path tools/bundle).Path
dotnet test tests/RobRunAnalyzer.Windows.Tests -c Release

dotnet publish src/RobRunAnalyzer.App -c Release -r win-x64 --self-contained true -o publish/app
Copy-Item -Recurse tools/bundle publish/app/tools
Copy-Item README.md, LICENSES.md publish/app/

& "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" /DAppVersion=1.0.0 installer\RobRunAnalyzer.iss
# -> dist\RobRunAnalyzer-Setup.exe
```

`publish/app/RobRunAnalyzer.exe` runs without installation.

## Working on another operating system

The core library and its tests run anywhere the .NET SDK runs:

```sh
dotnet test tests/RobRunAnalyzer.Core.Tests
dotnet run --project tools/SampleReport -- samples/sample-report
```

The Windows projects compile on macOS and Linux (`EnableWindowsTargeting`) but can only run on
Windows.

## Checks built into the application

| Command | Purpose |
| --- | --- |
| `RobRunAnalyzer.exe --smoke-test <folder>` | Real discovery on this machine and a report, without a window. Exit code 0 on success; `smoke-test-result.txt` explains the result. |
| `RobRunAnalyzer.exe --ui-smoke` | Opens the window, visits all eight pages, closes. Exit code 0 on success. |

`ROBRUN_REQUIRE_TOOLS=1` makes the self-check fail when Ghidra or Detect It Easy is missing.
`ROBRUN_TOOLS_DIR` points the application at a tools folder other than `tools\` beside the exe.

## Tools folder

```
tools\
  ghidra_<version>_PUBLIC\support\analyzeHeadless.bat
  jdk-<version>\bin\java.exe
  die\diec.exe
  ghidra_scripts\ExportRobRunAnalysis.java
  TOOLS-VERSIONS.txt        versions, download addresses and SHA-256 of each download
```

If a tool is missing the application still works and reports that tool's results as
*Data unavailable*.

## Code signing

The installer and executable are not signed. To sign them, add a signing step after the publish
step and after the installer step in the workflow, using your own certificate.

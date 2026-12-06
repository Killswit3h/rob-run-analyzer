# Licences

## Rob Run Analyzer

No licence has been chosen for this project's own source code. Until its owner chooses one,
it is not licensed for redistribution.

## Components shipped inside the application

| Component | Used for | Licence |
| --- | --- | --- |
| .NET runtime and WPF (Microsoft) | Application runtime | MIT |
| CommunityToolkit.Mvvm (.NET Foundation) | MVVM support | MIT |
| ICSharpCode.Decompiler (the ILSpy engine) | Reconstructing .NET code | MIT |
| System.Reflection.Metadata (Microsoft) | Reading executable files | MIT |
| Microsoft.Data.Sqlite (Microsoft) | Local database | MIT |
| SQLitePCLRaw (Eric Sink) | SQLite bindings | Apache-2.0 |
| SQLite | Local database engine | Public domain |
| System.Management (Microsoft) | Process information | MIT |
| Microsoft.Diagnostics.Tracing.TraceEvent (Microsoft) | Windows event tracing | MIT |

## Tools bundled by the installer (unmodified, in the `tools` folder)

| Tool | Used for | Licence | Source |
| --- | --- | --- | --- |
| Ghidra (National Security Agency) | Native code analysis and pseudocode | Apache-2.0; its own third-party notices are in its `licenses` folder | https://github.com/NationalSecurityAgency/ghidra |
| Eclipse Temurin JDK (Eclipse Adoptium) | Java runtime required by Ghidra | GPL-2.0 with the Classpath Exception; notices are in its `legal` folder | https://adoptium.net |
| Detect It Easy (horsicq) | File type, compiler and packer identification | MIT | https://github.com/horsicq/DIE-engine |

Ghidra's help files, and the JDK's `jmods` folder and `lib\src.zip`, are left out to reduce
size; nothing else in these tools is changed. `tools\TOOLS-VERSIONS.txt` records the exact
version, download address and SHA-256 of each one.

## Used only to build and test (not shipped)

| Component | Licence |
| --- | --- |
| xUnit.net | Apache-2.0 |
| Microsoft.NET.Test.Sdk | MIT |
| Microsoft.CodeAnalysis (Roslyn), used to generate synthetic test programs | MIT |
| Inno Setup (Jordan Russell), builds the installer | Inno Setup License |

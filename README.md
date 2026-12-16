# Rob Run Analyzer

A Windows 11 desktop application that finds the game **Rob Run** on a computer, finds other
applications that may be related to it, and documents how those applications are built.
It is a read-only diagnostic and analysis tool for the owner of the computer.

## What it does

1. **Discovery** – lists running processes (name, PID, parent, path, command line, start time,
   architecture, size, SHA-256, signature, publisher, versions, loaded modules), Windows' installed
   applications and Start Menu shortcuts.
2. **Game identification** – confirms the game from several independent indicators (Unity runtime
   files and modules, the Unity window class, version information, `app.info`, window title,
   install records). The file name alone is never enough. If the game cannot be confirmed you can
   select its process and confirm it yourself.
3. **Classification** – every application is one of *Confirmed game*, *Potentially related
   application*, *Unrelated application* or *Unknown*, with *High / Medium / Low / Unknown*
   confidence and a written explanation listing each piece of evidence.
   Nothing is ever labelled a cheat. A suspicious name, running at the same time, graphics
   libraries, an overlay window or ordinary Windows APIs are never enough on their own.
4. **Your decision** – you *Approve*, *Reject* or *Leave Unclassified*. Only approved
   applications are analysed further.
5. **Analysis of approved applications**
   - file inventory with hashes, signatures and versions (originals are never modified);
   - binary analysis: format, architecture, compiler, runtime, imports, exports, debug data,
     resources, packing indicators (built-in PE parser plus Detect It Easy);
   - source recovery, honestly classified from 1 (original source files present) to
     5 (insufficient information). .NET code is reconstructed with the ILSpy engine, native code
     gets Ghidra pseudocode. All of it is labelled as reconstructed output, not original source;
   - a read-only memory check of one program, `hardwareui.exe`, if it is running and you approved it: it looks for the
     setting names listed in `hwui_cheat_toggles.json` and reports each one it finds. A match shows
     only that the text is in that program's memory, not that a feature was switched on or used.
     If the program is not running or not approved, or its memory cannot be fully read, the report says so instead
     of "nothing found";
   - read-only run-time diagnostics for a set time: process starts and exits, module loads,
     file and registry changes, network connection metadata and DNS names. This runs at
     the same time as the memory check.
6. **Report** – a folder `Documents\RobRunAnalyzer\Reports\YYYY-MM-DD_HH-MM-SS\` with
   `summary.html`, JSON and CSV data files, and optionally a ZIP of the folder.

## What it never does

It does not inject code, read or change game memory, change any program's memory, dump protected
processes, install drivers,
bypass anti-cheat, DRM or software protection, unpack protected programs, capture passwords or
tokens, read the contents of network traffic, run the programs it discovers, or search unrelated
personal folders. It makes no network connections; everything stays on the computer.
It does not implement ESP, aiming, input automation or anti-cheat evasion; the report only
documents architectural indicators and marks every hypothesis as a hypothesis.

## Installing

Run `RobRunAnalyzer-Setup.exe`. It installs the application and the tools it needs (Ghidra, the
Java runtime Ghidra requires, Detect It Easy). There is nothing to configure. Start
**Rob Run Analyzer** from the Start Menu.

The installer is not code-signed, so Windows SmartScreen may show "Windows protected your PC";
choose *More info → Run anyway*. The SHA-256 of the installer is published next to it.

## Using it

1. On first start, confirm that you own the computer or are authorised to analyse it.
2. Start Rob Run, then click **Start Discovery**.
3. Open **Application Inventory**, select an application, read its evidence, and click
   **Approve**, **Reject** or **Leave Unclassified**.
4. Click **Start Analysis**. **Stop Analysis** stops at any time; finished stages are kept.
5. Click **Export Report** (or **Export Report as ZIP**).

Administrator rights are optional. Without them discovery, inventory, binary analysis and source
recovery all work, and run-time diagnostics use polling. With them (Dashboard → *Restart as
administrator*) run-time diagnostics use Windows event tracing, which adds DNS names and
per-process file and registry activity, and processes of other accounts become readable.

If the application is closed or the computer loses power during an analysis, the next start
offers to resume from the last finished stage.

## Reading the results honestly

Every collected item carries one of five statuses: *Collection successful*, *No data found*,
*Data unavailable*, *Access denied*, *Collection failed*. The report's last section lists every
limitation. A missing tool or a refused permission is reported as such, never as an empty success.

`samples/sample-report/` contains a report produced from **synthetic** test programs and a scripted
process list. It is marked as synthetic on every page and shows the layout only.

## Where things are stored

| What | Where |
| --- | --- |
| Reports | `Documents\RobRunAnalyzer\Reports` (changeable in Settings) |
| Settings, decisions, audit log, sessions | `%LOCALAPPDATA%\RobRunAnalyzer\analyzer.db` |
| Log files | `%LOCALAPPDATA%\RobRunAnalyzer\Logs` |
| Reconstructed code | `%LOCALAPPDATA%\RobRunAnalyzer\Recovered` (copied into each report) |

See [BUILD.md](BUILD.md) to build from source and [LICENSES.md](LICENSES.md) for third-party licences.

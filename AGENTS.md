# Rob Run Analyzer

Windows 11 desktop app (C#, WPF, .NET 10) that finds the game Rob Run and related programs on the owner's PC and
reports how they are built. It is a read-only diagnostic tool. `README.md` says what it does; `BUILD.md` has the full
build, packaging and layout details. Read the one you need, not both every time.

## Where things are

- `src/RobRunAnalyzer.Core`: discovery, classification, PE analysis, reports, storage. No Windows dependency.
- `src/RobRunAnalyzer.Windows`: Windows collectors and run-time monitors.
- `src/RobRunAnalyzer.App`: the WPF app (MVVM). `AutoRunner.cs` is the headless `--auto` run.
- `tests/`: Core tests (any OS), Windows tests (Windows only), Fixtures (synthetic programs).
- `publish/`, `dist/`, `bin/`, `obj/`: build output. Never edit or search these.

## Build and test on this Mac

```sh
dotnet build RobRunAnalyzer.slnx -c Release
dotnet test tests/RobRunAnalyzer.Core.Tests -c Release
```

Baseline 12/16/26: build has 0 warnings and 0 errors, Core tests 110 of 110 pass. Run both after every change and show
the result. The app, the Windows tests and the installer only run on Windows: say "not tested on Windows" instead of
claiming they work.

If restore or build fails with `NU1301` ("Unable to load the service index") the Mac's broken keychain is to blame:
.NET's TLS cannot reach nuget.org until the machine is restarted. Restore from the local package cache and build
without restoring:

```sh
dotnet restore RobRunAnalyzer.slnx -p:RestoreSources="$HOME/.nuget/packages" --force
dotnet build RobRunAnalyzer.slnx -c Release --no-restore
```

The floating versions resolve to the same packages that are already cached. A plain restore usually survives anyway
via NuGet's http-cache fallback; the two lines above are for when that cache runs dry.

## Rules

1. Keep it read-only. Never write to another process's memory, inject code, install drivers, bypass anti-cheat, DRM or
   protection, or add aiming, ESP or input automation.
2. Never label a program a cheat from its name alone. Every finding needs evidence and a confidence level.
3. Report missing data as missing (`DataUnavailable`, `AccessDenied`, `Failed`). Never as an empty success.
4. Put logic in Core with a Core test when it does not need Windows.
5. Never push without Pedro's OK. A push to `main` starts the GitHub build and publishes a release.
6. If a change makes `README.md` or `BUILD.md` wrong, update it in the same change.

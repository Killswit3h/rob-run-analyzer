using RobRunAnalyzer.Core.Analysis;
using RobRunAnalyzer.Core.Discovery;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Fixtures;

public sealed class FakeProcessSource(List<ProcessRecord> processes, List<Limitation>? limitations = null) : IProcessSource
{
    public ProcessSnapshot Capture(CancellationToken ct) => new(processes, limitations ?? []);
}

public sealed class FakeInstalledAppSource(Collected<List<InstalledApp>> apps) : IInstalledAppSource
{
    public Collected<List<InstalledApp>> Capture(CancellationToken ct) => apps;
}

/// <summary>Plays back a fixed list of events. Used only for the synthetic sample report and tests.</summary>
public sealed class ScriptedRuntimeMonitor(Func<RuntimeTargets, List<RuntimeEvent>> script, TimeSpan? delay = null) : IRuntimeMonitor
{
    public async Task<RuntimeCapture> RunAsync(RuntimeTargets targets, TimeSpan duration, bool preferEtw, IProgress<RuntimeEvent>? live, CancellationToken stop)
    {
        DateTime started = DateTime.UtcNow;
        try { await Task.Delay(delay ?? TimeSpan.Zero, stop); } catch (OperationCanceledException) { }
        List<RuntimeEvent> events = script(targets);
        foreach (RuntimeEvent e in events) live?.Report(e);
        return new RuntimeCapture
        {
            StartedUtc = started, FinishedUtc = DateTime.UtcNow, Mode = "Synthetic playback",
            Status = events.Count == 0 ? CollectionStatus.NoDataFound : CollectionStatus.Success,
            Detail = "Events were played back from a synthetic test script, not observed on a real system.",
            Events = events, StoppedEarly = stop.IsCancellationRequested,
        };
    }
}

/// <summary>
/// A complete synthetic computer: a Unity-style game, a helper program that refers to it, the game's own crash
/// handler and two unrelated programs. Files are real (so hashing, parsing and decompiling are real); the process
/// list is scripted.
/// </summary>
public sealed class SyntheticScenario
{
    public required string Root { get; init; }
    public required string GameExe { get; init; }
    public required string GameDirectory { get; init; }
    public required string HelperExe { get; init; }
    public required string HelperDirectory { get; init; }
    public required string CrashHandlerExe { get; init; }
    public required string NotePalExe { get; init; }
    public required string SuspiciousNameExe { get; init; }
    public required string ShellExe { get; init; }
    public required List<ProcessRecord> Processes { get; init; }
    public required List<InstalledApp> Installed { get; init; }

    public const int ShellPid = 1000, GamePid = 2000, CrashPid = 2100, HelperPid = 3000, NotePalPid = 4000, SuspiciousPid = 5000;

    public static SyntheticScenario Create(string root)
    {
        Directory.CreateDirectory(root);
        string game = Directory.CreateDirectory(Path.Combine(root, "Games", "RobRun")).FullName;
        string helper = Directory.CreateDirectory(Path.Combine(root, "Apps", "OverlayHelper")).FullName;
        string notePal = Directory.CreateDirectory(Path.Combine(root, "Apps", "NotePal")).FullName;
        string suspicious = Directory.CreateDirectory(Path.Combine(root, "Apps", "CheatSheetNotes")).FullName;
        string system = Directory.CreateDirectory(Path.Combine(root, "System")).FullName;

        var crt = new SyntheticBinaries.Import("VCRUNTIME140.dll", "memcpy", "__C_specific_handler");
        var kernel = new SyntheticBinaries.Import("KERNEL32.dll", "GetModuleHandleW", "ExitProcess", "Sleep");

        // --- The game: deliberately not named after the game, to prove nothing depends on the file name.
        string gameExe = Path.Combine(game, "rr_client.exe");
        File.WriteAllBytes(gameExe, SyntheticBinaries.NativePe([crt, kernel, new("UnityPlayer.dll", "UnityMain")]));
        File.WriteAllBytes(Path.Combine(game, "UnityPlayer.dll"), SyntheticBinaries.NativePe([crt, kernel, new("d3d11.dll", "D3D11CreateDevice")], dll: true));
        File.WriteAllBytes(Path.Combine(game, "GameAssembly.dll"), SyntheticBinaries.NativePe([crt, kernel], dll: true));
        string crash = Path.Combine(game, "UnityCrashHandler64.exe");
        File.WriteAllBytes(crash, SyntheticBinaries.NativePe([crt, kernel], gui: false));
        string data = Directory.CreateDirectory(Path.Combine(game, "rr_client_Data")).FullName;
        File.WriteAllText(Path.Combine(data, "app.info"), "Synthetic Studio\nRob Run\n");
        Directory.CreateDirectory(Path.Combine(data, "il2cpp_data", "Metadata"));
        File.WriteAllBytes(Path.Combine(data, "il2cpp_data", "Metadata", "global-metadata.dat"), [0xAF, 0x1B, 0xB1, 0xFA, 0, 0, 0, 0]);

        // --- A separate helper program that refers to the game.
        string helperExe = Path.Combine(helper, "OverlayHelper.exe");
        File.WriteAllBytes(helperExe, SyntheticBinaries.ManagedAssembly("OverlayHelper", SyntheticBinaries.OverlayHelperSource));
        File.WriteAllBytes(Path.Combine(helper, "render_core.dll"), SyntheticBinaries.NativePe(
            [crt, kernel, new("d3d11.dll", "D3D11CreateDeviceAndSwapChain"), new("USER32.dll", "CreateWindowExW", "SetLayeredWindowAttributes", "SendInput", "GetAsyncKeyState"), new("dwmapi.dll", "DwmExtendFrameIntoClientArea")],
            markers: ["Dear ImGui 1.90", "imgui.ini"], dll: true));
        File.WriteAllText(Path.Combine(helper, "settings.json"), """
            {
              "overlay": { "enabled": true, "espBoxes": false, "drawDistance": 250 },
              "aim": { "fov": 5, "smoothing": 3, "hotkey": "F2" },
              "licenseKey": "SYNTHETIC-VALUE-NOT-TO-BE-COPIED"
            }
            """);
        File.WriteAllText(Path.Combine(helper, "readme.txt"), "Synthetic fixture file.\n");
        File.Copy(Path.Combine(helper, "readme.txt"), Path.Combine(helper, "readme-copy.txt"), overwrite: true);

        // --- Unrelated programs. One has a suspicious-sounding name and nothing else.
        string notePalExe = Path.Combine(notePal, "NotePal.exe");
        File.WriteAllBytes(notePalExe, SyntheticBinaries.NativePe([crt, kernel, new("USER32.dll", "CreateWindowExW", "GetMessageW")]));
        string suspiciousExe = Path.Combine(suspicious, "CheatSheetNotes.exe");
        File.WriteAllBytes(suspiciousExe, SyntheticBinaries.NativePe([crt, kernel, new("gdiplus.dll", "GdiplusStartup")], markers: ["study notes"]));
        string shellExe = Path.Combine(system, "shell_host.exe");
        File.WriteAllBytes(shellExe, SyntheticBinaries.NativePe([crt, kernel]));

        DateTime t0 = new(2026, 1, 15, 18, 0, 0, DateTimeKind.Utc);
        var gameWindow = new WindowRecord { Handle = 0x10A0, Pid = GamePid, Title = "Rob Run", ClassName = "UnityWndClass", Rect = new(0, 0, 1920, 1080), Visible = true, Style = 0x14CF0000, ExStyle = 0x00000100 };
        var processes = new List<ProcessRecord>
        {
            Process(ShellPid, 4, "shell_host.exe", shellExe, $"\"{shellExe}\"", t0.AddHours(-3)),
            Process(GamePid, ShellPid, "rr_client.exe", gameExe, $"\"{gameExe}\" -screen-fullscreen 0", t0,
                modules: [new("rr_client.exe", gameExe), new("UnityPlayer.dll", Path.Combine(game, "UnityPlayer.dll")), new("GameAssembly.dll", Path.Combine(game, "GameAssembly.dll"))],
                windows: [gameWindow]),
            Process(CrashPid, GamePid, "UnityCrashHandler64.exe", crash, $"\"{crash}\" --attach {GamePid}", t0.AddSeconds(2)),
            Process(HelperPid, ShellPid, "OverlayHelper.exe", helperExe, $"\"{helperExe}\" --target rr_client.exe", t0.AddSeconds(20),
                modules: [new("OverlayHelper.exe", helperExe), new("render_core.dll", Path.Combine(helper, "render_core.dll"))],
                windows: [new WindowRecord { Handle = 0x20B0, Pid = HelperPid, Title = "", ClassName = "OverlayHelperWnd", Rect = new(0, 0, 1920, 1080), Visible = true, TopMost = true, Layered = true, ClickThrough = true, ToolWindow = true, Style = 0x94000000, ExStyle = 0x080800A8 }]),
            Process(NotePalPid, ShellPid, "NotePal.exe", notePalExe, $"\"{notePalExe}\"", t0.AddHours(-2),
                windows: [new WindowRecord { Handle = 0x30C0, Pid = NotePalPid, Title = "NotePal", ClassName = "NotePalMain", Rect = new(100, 100, 900, 700), Visible = true, Style = 0x14CF0000 }]),
            Process(SuspiciousPid, ShellPid, "CheatSheetNotes.exe", suspiciousExe, $"\"{suspiciousExe}\"", t0.AddHours(-1)),
            new() { Pid = 6000, ParentPid = 4, Name = "protected_service.exe", ExecutablePath = Collected<string>.Denied("Windows denied access to this process (synthetic)."), CommandLine = Collected<string>.Denied("Not exposed (synthetic)."), Modules = Collected<List<ModuleRecord>>.Denied("Not exposed (synthetic)."), StartTimeUtc = t0.AddHours(-5), Architecture = "x64" },
        };

        var installed = new List<InstalledApp>
        {
            new() { Source = "UninstallRegistry", DisplayName = "Rob Run", Publisher = "Synthetic Studio", InstallLocation = game, Version = "1.0.0", Key = @"HKLM\...\Uninstall\RobRun (synthetic)" },
            new() { Source = "StartMenu", DisplayName = "NotePal", TargetPath = notePalExe, InstallLocation = notePal, Key = "NotePal.lnk (synthetic)" },
        };

        return new SyntheticScenario
        {
            Root = root, GameExe = gameExe, GameDirectory = game, HelperExe = helperExe, HelperDirectory = helper,
            CrashHandlerExe = crash, NotePalExe = notePalExe, SuspiciousNameExe = suspiciousExe, ShellExe = shellExe,
            Processes = processes, Installed = installed,
        };
    }

    public static ProcessRecord Process(int pid, int parent, string name, string? path, string? commandLine, DateTime? start, List<ModuleRecord>? modules = null, List<WindowRecord>? windows = null) => new()
    {
        Pid = pid,
        ParentPid = parent,
        Name = name,
        ExecutablePath = path is null ? Collected<string>.None() : Collected<string>.Ok(path),
        CommandLine = commandLine is null ? Collected<string>.None() : Collected<string>.Ok(commandLine),
        StartTimeUtc = start,
        Architecture = "x64",
        Modules = modules is null ? Collected<List<ModuleRecord>>.None("No modules in the synthetic record.") : Collected<List<ModuleRecord>>.Ok(modules),
        Windows = windows ?? [],
    };

    public DiscoveryEngine Engine(IAppLog? log = null, List<ProcessRecord>? processes = null, Collected<List<InstalledApp>>? installed = null) => new(
        new FakeProcessSource(processes ?? Processes),
        new FakeInstalledAppSource(installed ?? Collected<List<InstalledApp>>.Ok(Installed)),
        new BasicSystemInfoSource(),
        new FileIdentityReader(new NoSignatureVerifier()),
        new RealFileProbe(),
        new ExecutableReferenceScanner(),
        log ?? NullLog.Instance);

    public List<RuntimeEvent> ScriptedEvents(RuntimeTargets targets)
    {
        DateTime t = DateTime.UtcNow;
        return
        [
            new() { TimeUtc = t, Kind = RuntimeEventKind.ModuleLoad, Pid = HelperPid, ProcessName = "OverlayHelper.exe", Subject = Path.Combine(HelperDirectory, "render_core.dll"), Source = "Synthetic" },
            new() { TimeUtc = t.AddSeconds(1), Kind = RuntimeEventKind.FileModify, Pid = HelperPid, ProcessName = "OverlayHelper.exe", Subject = Path.Combine(HelperDirectory, "settings.json"), Detail = "Write.", Source = "Synthetic" },
            new() { TimeUtc = t.AddSeconds(2), Kind = RuntimeEventKind.DnsQuery, Pid = HelperPid, ProcessName = "OverlayHelper.exe", Subject = "updates.example.invalid", Detail = "DNS name looked up (name only).", Source = "Synthetic" },
            new() { TimeUtc = t.AddSeconds(2.2), Kind = RuntimeEventKind.NetworkConnection, Pid = HelperPid, ProcessName = "OverlayHelper.exe", Subject = "192.0.2.10:443", Detail = "TCP outbound connection. Metadata only; no content captured.", Source = "Synthetic" },
            new() { TimeUtc = t.AddSeconds(3), Kind = RuntimeEventKind.RegistryChange, Pid = HelperPid, ProcessName = "OverlayHelper.exe", Subject = @"HKCU\Software\OverlayHelper\LastRun", Detail = "Value set.", Source = "Synthetic" },
            new() { TimeUtc = t.AddSeconds(5), Kind = RuntimeEventKind.ProcessExit, Pid = CrashPid, ProcessName = "UnityCrashHandler64.exe", Subject = "UnityCrashHandler64.exe", Detail = "Exit code 0.", Source = "Synthetic" },
        ];
    }
}

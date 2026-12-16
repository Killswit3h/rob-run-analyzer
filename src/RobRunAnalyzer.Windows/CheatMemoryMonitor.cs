using System.Collections.Concurrent;
using System.ComponentModel;
using RobRunAnalyzer.Core.Analysis;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;
using System.Text.Json;
using System.Runtime.InteropServices;
using System.Text;

namespace RobRunAnalyzer.Windows;

/// <summary>
/// Cross-process memory monitor that scans hardwareui.exe for known cheat-toggle strings
/// and reports each discovery as a <see cref="RuntimeEvent"/> with <see cref="RuntimeEventKind.CheatMemoryOperation"/>.
/// It never modifies the target process — only reads, and only when the owner approved that executable.
/// </summary>
public sealed class CheatMemoryMonitor(IAppLog log) : IRuntimeMonitor
{
    private const string CheatProcessName = "hardwareui.exe";
    private const string CheatTogglesPath = "hwui_cheat_toggles.json";

    private sealed class Sink(IProgress<RuntimeEvent>? live)
    {
        private readonly ConcurrentQueue<RuntimeEvent> _events = new();
        private int _count;
        public bool Capped { get; private set; }
        public const int MaxEvents = 10_000;

        public void Add(string toggleName, int pid, int bytesRead)
        {
            if (Interlocked.Increment(ref _count) > MaxEvents) { Capped = true; return; }
            var e = new RuntimeEvent
            {
                TimeUtc = DateTime.UtcNow,
                Kind = RuntimeEventKind.CheatMemoryOperation,
                Pid = pid,
                ProcessName = CheatProcessName,
                Subject = toggleName,
                Detail = $"Read {bytesRead} byte(s) from target process memory.",
                Source = "CheatMemoryMonitor",
                CheatToggle = toggleName,
                BytesRead = bytesRead,
            };
            _events.Enqueue(e);
            live?.Report(e);
        }

        public List<RuntimeEvent> ToList() => _events.OrderBy(e => e.TimeUtc).ToList();
    }

    private sealed class CheatToggleEntry
    {
        public string Name { get; init; } = "";
        public string Category { get; init; } = "";
        public string Function { get; init; } = "";
    }

    public async Task<RuntimeCapture> RunAsync(RuntimeTargets targets, TimeSpan duration, bool preferEtw, IProgress<RuntimeEvent>? live, CancellationToken stop)
    {
        DateTime started = DateTime.UtcNow;
        var sink = new Sink(live);
        var limitations = new List<Limitation>();
        var cheatToggles = await LoadTogglesAsync().ConfigureAwait(false);

        using var timer = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timer.CancelAfter(duration);

        (CollectionStatus status, string detail) = cheatToggles.Count == 0
            ? (CollectionStatus.DataUnavailable, $"The list of setting names ({CheatTogglesPath}) is missing or could not be read, so nothing was checked.")
            : await Task.Run(() => Scan(targets, cheatToggles, sink, limitations, timer.Token), CancellationToken.None).ConfigureAwait(false);
        if (sink.Capped)
            limitations.Add(new Limitation("Memory check events", CollectionStatus.DataUnavailable, $"More than {Sink.MaxEvents} matches were found; matches after that number were not kept."));

        return new RuntimeCapture
        {
            StartedUtc = started,
            FinishedUtc = DateTime.UtcNow,
            Mode = "Memory scan",
            Status = status,
            Detail = detail,
            Events = sink.ToList(),
            Limitations = limitations,
            StoppedEarly = stop.IsCancellationRequested,
        };
    }

    // ---------------------------------------------------- Toggle loading

    private async Task<List<CheatToggleEntry>> LoadTogglesAsync()
    {
        try
        {
            // Resolve next to the executable first, then fall back to the working directory.
            // In-app "Restart as administrator" (runas) launches with CWD = C:\Windows\System32,
            // which would break a pure-relative path.
            string path = Path.IsPathRooted(CheatTogglesPath) ? CheatTogglesPath
                : Path.Combine(AppContext.BaseDirectory, CheatTogglesPath);
            if (!File.Exists(path) && File.Exists(CheatTogglesPath))
                path = CheatTogglesPath;
            if (!File.Exists(path)) return [];
            var raw = await File.ReadAllTextAsync(path).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(raw);
            var toggles = doc.RootElement
                .GetProperty("cheat_toggles")
                .GetProperty("toggles")
                .EnumerateArray()
                .Select(t => new CheatToggleEntry
                {
                    Name = t.GetProperty("name").GetString() ?? "",
                    Category = t.GetProperty("category").GetString() ?? "",
                    Function = t.GetProperty("function").GetString() ?? "",
                })
                .Where(t => !string.IsNullOrEmpty(t.Name))
                .ToList();
            log.Info("cheat-monitor", $"Loaded {toggles.Count} cheat toggles from {path}", null);
            return toggles;
        }
        catch (Exception ex)
        {
            log.Warn("cheat-monitor", "Failed to load cheat toggles JSON", null, ex);
            return [];
        }
    }

    // ---------------------------------------------------- Core scan

    private (CollectionStatus Status, string Detail) Scan(RuntimeTargets targets, List<CheatToggleEntry> cheatToggles, Sink sink, List<Limitation> limitations, CancellationToken until)
    {
        try
        {
            List<int> running = FindCheatProcesses();
            if (running.Count == 0)
                return (CollectionStatus.DataUnavailable, $"{CheatProcessName} was not running when the check started, so nothing was checked.");

            // Owner approval covers this check too: without it the program's memory is never opened.
            List<int> approved = running.Where(p => targets.IsApprovedExecutable(ExecutablePath(p))).ToList();
            if (approved.Count == 0)
                return (CollectionStatus.DataUnavailable, $"{CheatProcessName} is running, but it is not an application you approved (or its location could not be read), so its memory was not checked.");
            int pid = approved[0];
            if (approved.Count > 1)
                limitations.Add(new Limitation("Memory check", CollectionStatus.DataUnavailable, $"{approved.Count} approved copies of {CheatProcessName} were running; only PID {pid} was checked."));

            using var reader = new WindowsProcessMemoryReader(pid);
            int matches = 0;
            MemoryScanResult result = MemoryTextScanner.Scan(reader, cheatToggles.Select(t => t.Name).ToList(),
                (name, bytes) => { matches++; sink.Add(name, pid, bytes); }, until);
            (CollectionStatus status, string detail) = result.Describe(matches);
            log.Info("cheat-monitor", $"Scan of {CheatProcessName} (PID {pid}) ended: {status}. {detail}", null);
            return (status, $"{CheatProcessName} (PID {pid}): {detail}");
        }
        catch (Win32Exception ex)
        {
            log.Warn("cheat-monitor", $"Could not inspect {CheatProcessName}", null, ex);
            const int accessDenied = 5;
            return (ex.NativeErrorCode == accessDenied ? CollectionStatus.AccessDenied : CollectionStatus.Failed,
                $"Windows did not allow {CheatProcessName} to be checked (error {ex.NativeErrorCode}: {ex.Message}), so nothing was checked.");
        }
        catch (Exception ex)
        {
            log.Error("cheat-monitor", "Cheat memory scan failed", ex);
            return (CollectionStatus.Failed, "The check failed: " + ex.Message);
        }
    }

    private static string? ExecutablePath(int pid)
    {
        IntPtr handle = Native.OpenProcess(Native.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (handle == IntPtr.Zero) return null;
        try
        {
            var buffer = new StringBuilder(32_768);
            uint size = (uint)buffer.Capacity;
            return Native.QueryFullProcessImageNameW(handle, 0, buffer, ref size) ? buffer.ToString(0, (int)size) : null;
        }
        finally { Native.CloseHandle(handle); }
    }

    private List<int> FindCheatProcesses()
    {
        var found = new List<int>();
        IntPtr snapshot = Native.CreateToolhelp32Snapshot(Native.TH32CS_SNAPPROCESS, 0);
        if (snapshot == Native.INVALID_HANDLE_VALUE) throw new Win32Exception(Marshal.GetLastWin32Error());

        try
        {
            var entry = new Native.PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<Native.PROCESSENTRY32W>() };
            if (Native.Process32FirstW(snapshot, ref entry) == false) throw new Win32Exception(Marshal.GetLastWin32Error());

            do
            {
                if (string.Equals(entry.szExeFile, CheatProcessName, StringComparison.OrdinalIgnoreCase))
                {
                    int pid = (int)entry.th32ProcessID;
                    log.Info("cheat-monitor", $"Found {CheatProcessName} at PID {pid}", null);
                    found.Add(pid);
                }
            } while (Native.Process32NextW(snapshot, ref entry));
        }
        finally
        {
            Native.CloseHandle(snapshot);
        }
        return found;
    }
}

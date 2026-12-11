using System.Collections.Concurrent;
using System.Text;
using RobRunAnalyzer.Core.Analysis;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;
using System.Text.Json;
using System.Runtime.InteropServices;

namespace RobRunAnalyzer.Windows;

/// <summary>
/// Cross-process memory monitor that scans hardwareui.exe for known cheat-toggle strings
/// and reports each discovery as a <see cref="RuntimeEvent"/> with <see cref="RuntimeEventKind.CheatMemoryOperation"/>.
/// It never modifies the target process — only reads.
/// </summary>
public sealed class CheatMemoryMonitor(IAppLog log) : IRuntimeMonitor
{
    private const string CheatProcessName = "hardwareui.exe";
    private const string CheatTogglesPath = "/tmp/hwui_cheat_toggles.json";
    private const int PageScanChunk = 256; // bytes per ReadProcessMemory call per page

    private sealed class Sink(IProgress<RuntimeEvent>? live)
    {
        private readonly ConcurrentQueue<RuntimeEvent> _events = new();
        private int _count;
        public bool Capped { get; private set; }
        private const int MaxEvents = 10_000;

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
        if (cheatToggles.Count == 0)
        {
            limitations.Add(new Limitation("Cheat toggle data", CollectionStatus.DataUnavailable,
                $"No cheat toggles found at {CheatTogglesPath}."));
        }

        using var timer = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timer.CancelAfter(duration);

        int cheatPid = 0;
        CollectionStatus status = CollectionStatus.Success;
        string detail = "";

        try
        {
            cheatPid = await Task.Run(() => ScanForToggles(cheatToggles, sink, timer.Token), CancellationToken.None).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            // Normal stop — the scan has already reported what it found.
        }
        catch (Exception ex)
        {
            log.Error("cheat-monitor", "Cheat memory scan failed", ex);
            status = CollectionStatus.Failed;
            detail = "Scan failed: " + ex.Message;
        }

        List<RuntimeEvent> events = sink.ToList();
        if (status == CollectionStatus.Success && events.Count == 0)
        {
            status = CollectionStatus.NoDataFound;
            detail = "No cheat toggle strings were found in hardwareui.exe memory during the monitoring window.";
        }
        if (cheatPid == 0)
            limitations.Add(new Limitation("Target process", CollectionStatus.DataUnavailable,
                $"Process '{CheatProcessName}' was not found on the system."));

        return new RuntimeCapture
        {
            StartedUtc = started,
            FinishedUtc = DateTime.UtcNow,
            Mode = "Memory scan",
            Status = status,
            Detail = detail,
            Events = events,
            Limitations = limitations,
            StoppedEarly = stop.IsCancellationRequested,
        };
    }

    // ---------------------------------------------------- Toggle loading

    private async Task<List<CheatToggleEntry>> LoadTogglesAsync()
    {
        try
        {
            if (!File.Exists(CheatTogglesPath)) return [];
            var raw = await File.ReadAllTextAsync(CheatTogglesPath).ConfigureAwait(false);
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
            log.Info("cheat-monitor", $"Loaded {toggles.Count} cheat toggles from {CheatTogglesPath}", null);
            return toggles;
        }
        catch (Exception ex)
        {
            log.Warn("cheat-monitor", "Failed to load cheat toggles JSON", null, ex);
            return [];
        }
    }

    // ---------------------------------------------------- Core scan

    private int ScanForToggles(List<CheatToggleEntry> cheatToggles, Sink sink, CancellationToken until)
    {
        int cheatPid = FindCheatProcess();
        if (cheatPid == 0) return 0;

        IntPtr processHandle = Native.OpenProcess(
            Native.PROCESS_VM_READ | Native.PROCESS_VM_OPERATION,
            false,
            cheatPid);
        if (processHandle == Native.INVALID_HANDLE_VALUE || processHandle == IntPtr.Zero)
        {
            log.Warn("cheat-monitor", $"Could not open {CheatProcessName} (PID {cheatPid}). Error: {Marshal.GetLastWin32Error()}", null);
            return 0;
        }

        try
        {
            ScanProcessMemory(processHandle, cheatPid, cheatToggles, sink, until);
        }
        finally
        {
            Native.CloseHandle(processHandle);
        }

        return cheatPid;
    }

    private void ScanProcessMemory(IntPtr processHandle, int cheatPid, List<CheatToggleEntry> cheatToggles, Sink sink, CancellationToken until)
    {
        // Enumerate all committed memory regions
        IntPtr address = IntPtr.Zero;
        while (!until.IsCancellationRequested)
        {
            if (Native.VirtualQueryEx(processHandle, address, out Native.MEMORY_BASIC_INFORMATION mbi, (uint)Marshal.SizeOf<Native.MEMORY_BASIC_INFORMATION>()) == false)
                break;

            // Only scan committed, non-free regions that are readable or read-write
            bool scanned = false;
            if (mbi.State == Native.MEM_COMMIT && mbi.Type_ != Native.MEM_FREE)
            {
                uint protect = mbi.Protect;
                bool readable = (protect & Native.PAGE_READONLY) != 0
                     || (protect & Native.PAGE_READWRITE) != 0
                     || (protect & Native.PAGE_EXECUTE_READ) != 0
                     || (protect & Native.PAGE_EXECUTE_READWRITE) != 0;
                if (readable)
                {
                    scanned = ScanRegion(processHandle, mbi.BaseAddress, mbi.RegionSize, cheatToggles, sink, cheatPid);
                }
            }

            // Advance to next region
            ulong regionSize = (ulong)mbi.RegionSize;
            ulong nextAddress = (ulong)mbi.BaseAddress + regionSize;
            if (nextAddress <= (ulong)mbi.BaseAddress) break; // overflow
            address = (IntPtr)(long)nextAddress;
        }

        if (until.IsCancellationRequested) return;
        log.Info("cheat-monitor", $"Scan complete for {CheatProcessName} (PID {cheatPid}). Reported {sink.ToList().Count} toggle(s).", null);
    }

    /// <summary>
    /// Scans a single memory region in one pass — reads each chunk once,
    /// then checks all 33 toggle strings against that chunk before reading the next.
    /// </summary>
    private bool ScanRegion(IntPtr processHandle, IntPtr baseAddress, IntPtr regionSize, List<CheatToggleEntry> cheatToggles, Sink sink, int cheatPid)
    {
        long regionLength = (long)regionSize;
        if (regionLength <= 0) return false;

        // Quick check: skip if not readable (avoids ReadProcessMemory syscall for unreadable pages)
        uint protect = 0;
        if (Native.VirtualQueryEx(processHandle, baseAddress, out Native.MEMORY_BASIC_INFORMATION mbi, (uint)Marshal.SizeOf<Native.MEMORY_BASIC_INFORMATION>()))
        {
            protect = mbi.Protect;
        }
        if (mbi.State != Native.MEM_COMMIT || protect == 0) return false;

        bool hasRead = (protect & Native.PAGE_READONLY) != 0
            || (protect & Native.PAGE_READWRITE) != 0
            || (protect & Native.PAGE_EXECUTE_READ) != 0
            || (protect & Native.PAGE_EXECUTE_READWRITE) != 0;
        if (!hasRead) return false;

        var patterns = new byte[cheatToggles.Count][];
        for (int i = 0; i < cheatToggles.Count; i++)
        {
            patterns[i] = Encoding.ASCII.GetBytes(cheatToggles[i].Name);
        }

        // Window + lookahead buffer to catch matches spanning chunk boundaries
        var window = new byte[PageScanChunk + 28];
        long offset = 0;
        int windowRead = 0;

        while (offset < regionLength)
        {
            long toRead = Math.Min(PageScanChunk, regionLength - offset);
            int bytesRead;
            if (Native.ReadProcessMemory(processHandle, IntPtr.Add(baseAddress, (int)offset), window, (int)toRead, out bytesRead) == false)
                break; // e.g. process gone

            // --- Scan the new data (indices windowRead - 28 .. windowRead - 1) ---
            int startCheck = windowRead - 28;
            if (startCheck < 0) startCheck = 0;

            for (int p = 0; p < cheatToggles.Count; p++)
            {
                int plen = patterns[p].Length;
                if (plen == 0) continue;

                int scanStart = startCheck;
                int scanEnd = windowRead - plen + 1;
                if (scanEnd <= scanStart) continue;

                for (int i = scanStart; i < scanEnd; i++)
                {
                    bool match = true;
                    for (int j = 0; j < plen; j++)
                    {
                        if (window[i + j] != patterns[p][j]) { match = false; break; }
                    }
                    if (match)
                    {
                        sink.Add(cheatToggles[p].Name, cheatPid, (int)toRead);
                        goto NextRegion; // skip to next memory region
                    }
                }
            }

            // Shift: keep last 28 bytes, copy in the new chunk
            if (windowRead + (int)toRead > PageScanChunk + 28)
            {
                int shift = windowRead - 28;
                Array.Copy(window, shift, window, 0, 28);
                Array.Copy(window, 0, window, 28, (int)toRead);
                windowRead = 28 + (int)toRead;
            }
            else
            {
                Array.Copy(window, 0, window, windowRead, (int)toRead);
                windowRead += (int)toRead;
            }

            offset += toRead;
        }

        NextRegion:
        return true;
    }

    private int FindCheatProcess()
    {
        IntPtr snapshot = Native.CreateToolhelp32Snapshot(Native.TH32CS_SNAPPROCESS, 0);
        if (snapshot == Native.INVALID_HANDLE_VALUE) return 0;

        try
        {
            var entry = new Native.PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<Native.PROCESSENTRY32W>() };
            if (Native.Process32FirstW(snapshot, ref entry) == false) return 0;

            do
            {
                if (string.Equals(entry.szExeFile, CheatProcessName, StringComparison.OrdinalIgnoreCase))
                {
                    int pid = (int)entry.th32ProcessID;
                    log.Info("cheat-monitor", $"Found {CheatProcessName} at PID {pid}", null);
                    return pid;
                }
            } while (Native.Process32NextW(snapshot, ref entry));
        }
        finally
        {
            Native.CloseHandle(snapshot);
        }
        return 0;
    }
}

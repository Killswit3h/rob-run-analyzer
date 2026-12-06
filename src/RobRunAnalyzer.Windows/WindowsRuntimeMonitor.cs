using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Parsers.Kernel;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Win32;
using RobRunAnalyzer.Core.Analysis;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Windows;

/// <summary>
/// Read-only run-time observation of the approved applications and the game.
/// With administrator rights it listens to Windows' own event tracing (ETW); without them it polls
/// documented APIs. It never injects code, hooks, or reads another process's memory.
/// </summary>
public sealed class WindowsRuntimeMonitor(IAppLog log) : IRuntimeMonitor
{
    private const int MaxEvents = 150_000;

    private sealed class Sink(IProgress<RuntimeEvent>? live)
    {
        private readonly ConcurrentQueue<RuntimeEvent> _events = new();
        private readonly ConcurrentDictionary<string, DateTime> _recent = new();
        private int _count;
        public bool Capped { get; private set; }

        public void Add(RuntimeEventKind kind, int pid, string process, string subject, string detail, string source, TimeSpan? dedupe = null)
        {
            if (dedupe is { } window)
            {
                string key = $"{kind}|{pid}|{subject}";
                DateTime now = DateTime.UtcNow;
                if (_recent.TryGetValue(key, out DateTime last) && now - last < window) return;
                _recent[key] = now;
            }
            if (Interlocked.Increment(ref _count) > MaxEvents) { Capped = true; return; }
            var e = new RuntimeEvent { TimeUtc = DateTime.UtcNow, Kind = kind, Pid = pid, ProcessName = process, Subject = subject, Detail = detail, Source = source };
            _events.Enqueue(e);
            live?.Report(e);
        }

        public List<RuntimeEvent> ToList() => _events.OrderBy(e => e.TimeUtc).ToList();
    }

    public async Task<RuntimeCapture> RunAsync(RuntimeTargets targets, TimeSpan duration, bool preferEtw, IProgress<RuntimeEvent>? live, CancellationToken stop)
    {
        DateTime started = DateTime.UtcNow;
        var sink = new Sink(live);
        var limitations = new List<Limitation>();
        var tracked = new ConcurrentDictionary<int, string>(targets.ProcessNames);
        foreach (int pid in targets.Pids) tracked.TryAdd(pid, "pid " + pid);
        bool elevated = Elevation.IsElevated();
        string mode;
        string detail;
        CollectionStatus status = CollectionStatus.Success;

        using var timer = CancellationTokenSource.CreateLinkedTokenSource(stop);
        timer.CancelAfter(duration);

        bool etwRan = false;
        if (preferEtw && elevated)
        {
            try
            {
                await Task.Run(() => RunEtw(targets, tracked, sink, timer.Token), CancellationToken.None).ConfigureAwait(false);
                etwRan = true;
            }
            catch (Exception ex)
            {
                log.Warn("runtime", "ETW session failed; falling back to polling", null, ex);
                limitations.Add(new Limitation("Windows event tracing (ETW)", Collect.Classify(ex).Status, "The ETW session could not be used (" + ex.Message + "). Polling was used instead."));
            }
        }

        if (etwRan)
        {
            mode = "ETW";
            detail = "Windows event tracing (kernel process, image-load, file, registry and TCP/IP events, and the DNS client provider), filtered to the watched processes.";
        }
        else
        {
            mode = "Polling";
            detail = "Polling of documented Windows APIs once per second: process list, module lists, TCP connection table, folder change notifications and registry change notifications.";
            if (!elevated)
                limitations.Add(new Limitation("Run-time detail", CollectionStatus.DataUnavailable,
                    "Without administrator rights, DNS queries, UDP endpoints, per-process file activity and registry value names are not available. Restart as administrator for event tracing."));
            else if (!preferEtw)
                limitations.Add(new Limitation("Run-time detail", CollectionStatus.DataUnavailable, "Event tracing is turned off in Settings; polling was used."));
            try
            {
                await RunPolling(targets, tracked, sink, limitations, timer.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                log.Error("runtime", "Polling monitor failed", ex);
                status = CollectionStatus.Failed;
                detail = "Polling failed: " + ex.Message;
            }
        }

        if (sink.Capped)
            limitations.Add(new Limitation("Run-time events", CollectionStatus.DataUnavailable, $"More than {MaxEvents} events occurred; events after that number were not kept."));
        List<RuntimeEvent> events = sink.ToList();
        if (status == CollectionStatus.Success && events.Count == 0)
        {
            status = CollectionStatus.NoDataFound;
            detail += " No events were observed for the watched processes in the monitoring window.";
        }
        return new RuntimeCapture
        {
            StartedUtc = started,
            FinishedUtc = DateTime.UtcNow,
            Mode = mode,
            Status = status,
            Detail = detail,
            Events = events,
            Limitations = limitations,
            StoppedEarly = stop.IsCancellationRequested,
        };
    }

    // ------------------------------------------------------------------ ETW

    private static void RunEtw(RuntimeTargets targets, ConcurrentDictionary<int, string> tracked, Sink sink, CancellationToken until)
    {
        const string source = "ETW";
        var executableNames = targets.ExecutablePaths.Select(TextUtil.FileName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        using var session = new TraceEventSession("RobRunAnalyzer-" + Environment.ProcessId) { StopOnDispose = true };
        session.EnableKernelProvider(
            KernelTraceEventParser.Keywords.Process | KernelTraceEventParser.Keywords.ImageLoad |
            KernelTraceEventParser.Keywords.FileIOInit | KernelTraceEventParser.Keywords.Registry |
            KernelTraceEventParser.Keywords.NetworkTCPIP);
        try { session.EnableProvider("Microsoft-Windows-DNS-Client"); }
        catch (Exception) { /* DNS provider not available on this system; reported by absence of DnsQuery events */ }

        string Name(int pid) => tracked.TryGetValue(pid, out string? n) ? n : "";
        KernelTraceEventParser kernel = session.Source.Kernel;

        kernel.ProcessStart += d =>
        {
            bool child = tracked.ContainsKey(d.ParentID);
            bool named = executableNames.Contains(d.ImageFileName ?? "");
            if (!child && !named) return;
            tracked[d.ProcessID] = d.ImageFileName ?? "";
            sink.Add(RuntimeEventKind.ProcessStart, d.ProcessID, d.ImageFileName ?? "", d.ImageFileName ?? "",
                child ? $"Started by {Name(d.ParentID)} (PID {d.ParentID})." : "A watched application started.", source);
        };
        kernel.ProcessStop += d =>
        {
            if (!tracked.ContainsKey(d.ProcessID)) return;
            sink.Add(RuntimeEventKind.ProcessExit, d.ProcessID, Name(d.ProcessID), d.ImageFileName ?? "", $"Exit code {d.ExitStatus}.", source);
        };
        kernel.ImageLoad += d =>
        {
            if (!tracked.ContainsKey(d.ProcessID)) return;
            sink.Add(RuntimeEventKind.ModuleLoad, d.ProcessID, Name(d.ProcessID), d.FileName ?? "", "", source);
        };
        kernel.FileIOCreate += d =>
        {
            if (!tracked.ContainsKey(d.ProcessID) || string.IsNullOrEmpty(d.FileName)) return;
            string disposition = (d.PayloadByName("CreateDisposition") ?? d.PayloadByName("CreateDispostion"))?.ToString() ?? "";
            bool creates = disposition.Contains("CREATE", StringComparison.OrdinalIgnoreCase) || disposition.Contains("SUPERSEDE", StringComparison.OrdinalIgnoreCase) || disposition.Contains("OVERWRITE", StringComparison.OrdinalIgnoreCase);
            if (!creates) return; // plain opens for reading are not file changes
            sink.Add(RuntimeEventKind.FileCreate, d.ProcessID, Name(d.ProcessID), d.FileName, "Create disposition: " + disposition, source, TimeSpan.FromSeconds(5));
        };
        kernel.FileIOWrite += d =>
        {
            if (!tracked.ContainsKey(d.ProcessID) || string.IsNullOrEmpty(d.FileName)) return;
            sink.Add(RuntimeEventKind.FileModify, d.ProcessID, Name(d.ProcessID), d.FileName, "Write.", source, TimeSpan.FromSeconds(10));
        };
        kernel.FileIODelete += d =>
        {
            if (!tracked.ContainsKey(d.ProcessID) || string.IsNullOrEmpty(d.FileName)) return;
            sink.Add(RuntimeEventKind.FileDelete, d.ProcessID, Name(d.ProcessID), d.FileName, "", source);
        };
        kernel.FileIORename += d =>
        {
            if (!tracked.ContainsKey(d.ProcessID) || string.IsNullOrEmpty(d.FileName)) return;
            sink.Add(RuntimeEventKind.FileRename, d.ProcessID, Name(d.ProcessID), d.FileName, "", source);
        };

        void Registry(RegistryTraceData d, string what)
        {
            if (!tracked.ContainsKey(d.ProcessID)) return;
            string subject = string.IsNullOrEmpty(d.ValueName) ? d.KeyName ?? "" : $"{d.KeyName}\\{d.ValueName}";
            // Key and value names only; value data is not recorded.
            sink.Add(RuntimeEventKind.RegistryChange, d.ProcessID, Name(d.ProcessID), subject, what, source, TimeSpan.FromSeconds(5));
        }
        kernel.RegistrySetValue += d => Registry(d, "Value set.");
        kernel.RegistryCreate += d => Registry(d, "Key created or opened for creation.");
        kernel.RegistryDeleteValue += d => Registry(d, "Value deleted.");
        kernel.RegistryDelete += d => Registry(d, "Key deleted.");

        void Network(int pid, IPAddress address, int port, string protocol, string direction)
        {
            if (!tracked.ContainsKey(pid)) return;
            sink.Add(RuntimeEventKind.NetworkConnection, pid, Name(pid), $"{address}:{port}", $"{protocol} {direction}. Metadata only; no content captured.", source, TimeSpan.FromSeconds(30));
        }
        kernel.TcpIpConnect += d => Network(d.ProcessID, d.daddr, d.dport, "TCP", "outbound connection");
        kernel.TcpIpConnectIPV6 += d => Network(d.ProcessID, d.daddr, d.dport, "TCP (IPv6)", "outbound connection");
        kernel.TcpIpAccept += d => Network(d.ProcessID, d.daddr, d.dport, "TCP", "accepted inbound connection");
        kernel.TcpIpAcceptIPV6 += d => Network(d.ProcessID, d.daddr, d.dport, "TCP (IPv6)", "accepted inbound connection");
        kernel.UdpIpSend += d => Network(d.ProcessID, d.daddr, d.dport, "UDP", "datagram sent");
        kernel.UdpIpSendIPV6 += d => Network(d.ProcessID, d.daddr, d.dport, "UDP (IPv6)", "datagram sent");

        session.Source.Dynamic.All += e =>
        {
            if (e.ProviderName != "Microsoft-Windows-DNS-Client" || (int)e.ID != 3008) return;
            if (!tracked.ContainsKey(e.ProcessID)) return;
            string? query = e.PayloadByName("QueryName")?.ToString();
            if (string.IsNullOrEmpty(query)) return;
            sink.Add(RuntimeEventKind.DnsQuery, e.ProcessID, Name(e.ProcessID), query, "DNS name looked up (name only).", source, TimeSpan.FromSeconds(30));
        };

        using CancellationTokenRegistration registration = until.Register(() => { try { session.Stop(); } catch { /* already stopped */ } });
        session.Source.Process(); // returns when the session is stopped
    }

    // -------------------------------------------------------------- Polling

    private async Task RunPolling(RuntimeTargets targets, ConcurrentDictionary<int, string> tracked, Sink sink, List<Limitation> limitations, CancellationToken until)
    {
        const string source = "Polling";
        var executableNames = targets.ExecutablePaths.Select(TextUtil.FileName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var known = WindowsProcessSource.ToolhelpSnapshot().ToDictionary(p => p.Pid, p => p);
        var modules = new Dictionary<int, HashSet<string>>();
        var connections = new HashSet<string>();
        var moduleDenied = new HashSet<int>();

        foreach (int pid in tracked.Keys)
        {
            Collected<List<ModuleRecord>> initial = WindowsProcessSource.ReadModules(pid);
            modules[pid] = initial.Value?.Select(m => m.Path).ToHashSet(StringComparer.OrdinalIgnoreCase) ?? [];
            if (initial.Status == CollectionStatus.AccessDenied) moduleDenied.Add(pid);
        }
        foreach (var (pid, endpoint, _) in TcpConnections()) if (tracked.ContainsKey(pid)) connections.Add(pid + "|" + endpoint);

        // Folder change notifications for the approved applications' own folders.
        var watchers = new List<FileSystemWatcher>();
        foreach (string directory in targets.Directories.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                if (!Directory.Exists(directory)) continue;
                var watcher = new FileSystemWatcher(directory) { IncludeSubdirectories = true, InternalBufferSize = 64 * 1024, NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.DirectoryName | NotifyFilters.Size };
                const string unknown = "(folder watch: process not known)";
                watcher.Created += (_, e) => sink.Add(RuntimeEventKind.FileCreate, 0, unknown, e.FullPath, "", source);
                watcher.Changed += (_, e) => sink.Add(RuntimeEventKind.FileModify, 0, unknown, e.FullPath, "", source, TimeSpan.FromSeconds(10));
                watcher.Deleted += (_, e) => sink.Add(RuntimeEventKind.FileDelete, 0, unknown, e.FullPath, "", source);
                watcher.Renamed += (_, e) => sink.Add(RuntimeEventKind.FileRename, 0, unknown, e.FullPath, "Renamed from " + e.OldFullPath, source);
                watcher.Error += (_, e) => sink.Add(RuntimeEventKind.MonitorNote, 0, "", directory, "Some folder change notifications were lost: " + e.GetException().Message, source);
                watcher.EnableRaisingEvents = true;
                watchers.Add(watcher);
            }
            catch (Exception ex)
            {
                limitations.Add(new Limitation("Folder watch", Collect.Classify(ex).Status, $"{directory}: {ex.Message}"));
            }
        }
        if (watchers.Count > 0)
            limitations.Add(new Limitation("File events", CollectionStatus.DataUnavailable, "In polling mode file changes are observed per folder, so the process that made each change is not known."));

        // Registry change notifications on the applications' own keys under HKCU\Software.
        var registryWatches = new List<(RegistryKey Key, AutoResetEvent Event, string Name)>();
        foreach (string name in targets.RegistryNames.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                RegistryKey? key = Registry.CurrentUser.OpenSubKey(@"Software\" + name, writable: false);
                if (key is null) continue;
                var evt = new AutoResetEvent(false);
                if (Native.RegNotifyChangeKeyValue(key.Handle, true, Native.REG_NOTIFY_CHANGE_NAME | Native.REG_NOTIFY_CHANGE_LAST_SET, evt.SafeWaitHandle, true) == 0)
                    registryWatches.Add((key, evt, @"HKCU\Software\" + name));
                else { key.Dispose(); evt.Dispose(); }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException or ArgumentException) { }
        }
        if (registryWatches.Count == 0)
            limitations.Add(new Limitation("Registry changes", CollectionStatus.NoDataFound, "No registry key named after the approved applications exists under HKCU\\Software, so there was nothing to watch in polling mode."));

        try
        {
            int tick = 0;
            while (!until.IsCancellationRequested)
            {
                try { await Task.Delay(1000, until).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
                tick++;

                // Processes: children of watched processes, restarts of watched executables, exits.
                var now = WindowsProcessSource.ToolhelpSnapshot().ToDictionary(p => p.Pid, p => p);
                foreach (var p in now.Values)
                {
                    if (known.ContainsKey(p.Pid)) continue;
                    bool child = tracked.ContainsKey(p.ParentPid);
                    bool named = executableNames.Contains(p.Name);
                    if (!child && !named) continue;
                    tracked[p.Pid] = p.Name;
                    modules[p.Pid] = [];
                    sink.Add(RuntimeEventKind.ProcessStart, p.Pid, p.Name, p.Name,
                        child ? $"Started by {tracked.GetValueOrDefault(p.ParentPid)} (PID {p.ParentPid})." : "A watched application started.", source);
                }
                foreach (int pid in tracked.Keys)
                {
                    if (now.ContainsKey(pid) || !known.ContainsKey(pid) && !modules.ContainsKey(pid)) continue;
                    if (known.ContainsKey(pid) || modules.ContainsKey(pid))
                    {
                        sink.Add(RuntimeEventKind.ProcessExit, pid, tracked.GetValueOrDefault(pid) ?? "", tracked.GetValueOrDefault(pid) ?? "", "Process no longer present.", source, TimeSpan.FromDays(1));
                        modules.Remove(pid);
                    }
                }
                known = now;

                // Modules, every third second.
                if (tick % 3 == 0)
                {
                    foreach (int pid in tracked.Keys.Where(now.ContainsKey).ToList())
                    {
                        Collected<List<ModuleRecord>> current = WindowsProcessSource.ReadModules(pid);
                        if (current.Status == CollectionStatus.AccessDenied) { moduleDenied.Add(pid); continue; }
                        if (current.Value is null) continue;
                        if (!modules.TryGetValue(pid, out HashSet<string>? seen)) modules[pid] = seen = [];
                        foreach (ModuleRecord m in current.Value)
                            if (seen.Add(m.Path))
                                sink.Add(RuntimeEventKind.ModuleLoad, pid, tracked.GetValueOrDefault(pid) ?? "", m.Path, "", source);
                    }
                }

                // TCP connections owned by watched processes.
                foreach (var (pid, endpoint, protocol) in TcpConnections())
                {
                    if (!tracked.ContainsKey(pid) || !connections.Add(pid + "|" + endpoint)) continue;
                    sink.Add(RuntimeEventKind.NetworkConnection, pid, tracked.GetValueOrDefault(pid) ?? "", endpoint, protocol + " connection. Metadata only; no content captured.", source);
                }

                // Registry notifications.
                foreach (var (key, evt, name) in registryWatches)
                {
                    if (!evt.WaitOne(0)) continue;
                    sink.Add(RuntimeEventKind.RegistryChange, 0, "(registry watch: process not known)", name, "A value or subkey under this key changed. Value data is not recorded.", source);
                    Native.RegNotifyChangeKeyValue(key.Handle, true, Native.REG_NOTIFY_CHANGE_NAME | Native.REG_NOTIFY_CHANGE_LAST_SET, evt.SafeWaitHandle, true);
                }
            }
        }
        finally
        {
            foreach (FileSystemWatcher watcher in watchers) watcher.Dispose();
            foreach (var (key, evt, _) in registryWatches) { key.Dispose(); evt.Dispose(); }
        }

        if (moduleDenied.Count > 0)
            limitations.Add(new Limitation("Module load events", CollectionStatus.AccessDenied,
                $"Windows denied access to the module list of {moduleDenied.Count} watched process(es) (PID {string.Join(", ", moduleDenied)}); module loads for them were not observed."));
    }

    /// <summary>Open TCP connections with owning process, from the IP helper table. Endpoints only.</summary>
    internal static List<(int Pid, string Endpoint, string Protocol)> TcpConnections()
    {
        var list = new List<(int, string, string)>();
        Read(Native.AF_INET, 24, row =>
        {
            uint state = (uint)Marshal.ReadInt32(row, 0);
            var remote = new IPAddress(BitConverter.GetBytes(Marshal.ReadInt32(row, 12)));
            int port = Port(Marshal.ReadInt32(row, 16));
            int pid = Marshal.ReadInt32(row, 20);
            if (state != 2 && port != 0 && !IPAddress.IsLoopback(remote) && !remote.Equals(IPAddress.Any)) list.Add((pid, $"{remote}:{port}", "TCP"));
        });
        Read(Native.AF_INET6, 56, row =>
        {
            byte[] address = new byte[16];
            Marshal.Copy(row + 24, address, 0, 16);
            var remote = new IPAddress(address);
            int port = Port(Marshal.ReadInt32(row, 44));
            uint state = (uint)Marshal.ReadInt32(row, 48);
            int pid = Marshal.ReadInt32(row, 52);
            if (state != 2 && port != 0 && !IPAddress.IsLoopback(remote) && !remote.Equals(IPAddress.IPv6Any)) list.Add((pid, $"[{remote}]:{port}", "TCP (IPv6)"));
        });
        return list;

        static int Port(int raw) => ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);

        static void Read(int family, int rowSize, Action<IntPtr> onRow)
        {
            int size = 0;
            Native.GetExtendedTcpTable(IntPtr.Zero, ref size, false, family, Native.TCP_TABLE_OWNER_PID_ALL, 0);
            if (size <= 0) return;
            IntPtr buffer = Marshal.AllocHGlobal(size + 4096);
            try
            {
                size += 4096;
                if (Native.GetExtendedTcpTable(buffer, ref size, false, family, Native.TCP_TABLE_OWNER_PID_ALL, 0) != 0) return;
                int count = Marshal.ReadInt32(buffer);
                for (int i = 0; i < count; i++) onRow(buffer + 4 + i * rowSize);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
    }
}

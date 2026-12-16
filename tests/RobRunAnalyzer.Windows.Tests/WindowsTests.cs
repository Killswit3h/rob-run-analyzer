using System.Diagnostics;
using RobRunAnalyzer.Core.Analysis;
using RobRunAnalyzer.Core.Binary;
using RobRunAnalyzer.Core.Discovery;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;
using RobRunAnalyzer.Core.Recovery;
using RobRunAnalyzer.Fixtures;
using RobRunAnalyzer.Windows;

namespace RobRunAnalyzer.Windows.Tests;

// These tests run against the real Windows machine they execute on (the build runner). They only read.

public class RealProcessDiscoveryTests
{
    private static readonly string System32 = Environment.GetFolderPath(Environment.SpecialFolder.System);

    [Fact]
    public void Process_list_contains_this_process_with_path_parent_modules_and_hash()
    {
        ProcessSnapshot snapshot = new WindowsProcessSource(NullLog.Instance).Capture(CancellationToken.None);
        Assert.True(snapshot.Processes.Count > 10, $"only {snapshot.Processes.Count} processes");
        ProcessRecord self = snapshot.Processes.Single(p => p.Pid == Environment.ProcessId);

        Assert.Equal(Environment.ProcessPath, self.ExecutablePath.Value, ignoreCase: true);
        Assert.True(self.ParentPid > 0);
        Assert.NotNull(self.StartTimeUtc);
        Assert.Equal("x64", self.Architecture);
        Assert.False(string.IsNullOrEmpty(self.CommandLine.Value));
        Assert.Contains(self.Modules.Value!, m => m.Name.Equals("kernel32.dll", StringComparison.OrdinalIgnoreCase));

        FileIdentity identity = new FileIdentityReader(new WindowsSignatureVerifier()).Read(self.ExecutablePath.Value!);
        Assert.Equal(64, identity.Sha256.Value!.Length);
        Assert.Equal(Hasher.Sha256(Environment.ProcessPath!).Value, identity.Sha256.Value);
    }

    [Fact]
    public void Every_process_has_an_explicit_status_for_what_could_not_be_read()
    {
        ProcessSnapshot snapshot = new WindowsProcessSource(NullLog.Instance).Capture(CancellationToken.None);
        foreach (ProcessRecord p in snapshot.Processes)
        {
            if (p.ExecutablePath.Value is null) Assert.NotEqual(CollectionStatus.Success, p.ExecutablePath.Status);
            if (p.Modules.Value is null) Assert.NotEqual(CollectionStatus.Success, p.Modules.Status);
        }
    }

    [Fact]
    public void Signatures_are_verified_for_windows_files_and_absent_for_an_unsigned_file()
    {
        var verifier = new WindowsSignatureVerifier();
        SignatureInfo kernel = verifier.Verify(Path.Combine(System32, "kernel32.dll"));
        Assert.Equal(SignatureState.Valid, kernel.State);
        Assert.Contains("Microsoft", kernel.Publisher ?? "");
        Assert.Equal(SignatureState.Valid, verifier.Verify(Path.Combine(System32, "notepad.exe")).State); // catalog-signed

        using var temp = new TempFolder();
        string unsigned = Path.Combine(temp.Path, "unsigned.exe");
        File.WriteAllBytes(unsigned, SyntheticBinaries.NativePe());
        Assert.Equal(SignatureState.Unsigned, verifier.Verify(unsigned).State);
    }

    [Fact]
    public void Installed_applications_are_read_or_reported_with_a_status()
    {
        Collected<List<InstalledApp>> apps = new WindowsInstalledAppSource(NullLog.Instance).Capture(CancellationToken.None);
        if (apps.Status == CollectionStatus.Success) Assert.NotEmpty(apps.Value!);
        else Assert.False(string.IsNullOrEmpty(apps.Detail));
    }

    [Fact]
    public void Full_discovery_on_a_machine_without_the_game_confirms_nothing_and_relates_nothing()
    {
        var identity = new FileIdentityReader(new WindowsSignatureVerifier());
        var engine = new DiscoveryEngine(new WindowsProcessSource(NullLog.Instance), new WindowsInstalledAppSource(NullLog.Instance),
            new WindowsSystemInfoSource(), identity, new RealFileProbe(), new ExecutableReferenceScanner(), NullLog.Instance);
        DiscoveryResult result = engine.Run(new DiscoveryOptions(), null, CancellationToken.None);

        Assert.Null(result.Game.Confirmed);
        Assert.DoesNotContain(result.Candidates, c => c.Classification is Classification.ConfirmedGame or Classification.PotentiallyRelated);
        Assert.False(result.SyntheticData);
        Assert.Contains("Windows", result.System.OsDescription);
    }

    [Fact]
    public void A_real_windows_program_is_parsed_as_native_x64()
    {
        BinaryReport report = new PeAnalyzer().Analyze(Path.Combine(System32, "notepad.exe"));
        Assert.Equal(CollectionStatus.Success, report.Status);
        Assert.Equal("x64", report.Architecture);
        Assert.NotEmpty(report.Imports);
        Assert.Null(report.Managed);
    }
}

public class RealRuntimeMonitorTests
{
    private static async Task<RuntimeCapture> Observe(bool preferEtw)
    {
        using var temp = new TempFolder();
        var targets = new RuntimeTargets
        {
            Pids = [Environment.ProcessId],
            ProcessNames = new() { [Environment.ProcessId] = "testhost" },
            Directories = [temp.Path],
        };
        var monitor = new WindowsRuntimeMonitor(NullLog.Instance);
        Task<RuntimeCapture> run = monitor.RunAsync(targets, TimeSpan.FromSeconds(14), preferEtw, null, CancellationToken.None);
        await Task.Delay(5000);
        File.WriteAllText(Path.Combine(temp.Path, "observed-file.txt"), "written by the test");
        using (Process child = Process.Start(new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe"), "/c exit 0") { UseShellExecute = false, CreateNoWindow = true })!)
            child.WaitForExit();
        return await run;
    }

    [Fact]
    public async Task Polling_monitor_sees_a_file_written_in_a_watched_folder_and_a_child_process()
    {
        RuntimeCapture capture = await Observe(preferEtw: false);
        Assert.Equal("Polling", capture.Mode);
        Assert.Equal(CollectionStatus.Success, capture.Status);
        Assert.Contains(capture.Events, e => e.Kind is RuntimeEventKind.FileCreate or RuntimeEventKind.FileModify && e.Subject.Contains("observed-file.txt"));
        Assert.False(capture.StoppedEarly);
    }

    [Fact]
    public async Task Event_tracing_is_used_when_elevated_and_reported_as_a_limitation_when_not()
    {
        RuntimeCapture capture = await Observe(preferEtw: true);
        if (Elevation.IsElevated())
        {
            Assert.True(capture.Mode == "ETW", $"mode {capture.Mode}: {capture.Detail} {string.Join(" | ", capture.Limitations.Select(l => l.Detail))}");
            Assert.Equal(CollectionStatus.Success, capture.Status);
            Assert.Contains(capture.Events, e => e.Kind == RuntimeEventKind.ProcessStart && e.Source == "ETW");
            Assert.Contains(capture.Events, e => e.Subject.Contains("observed-file.txt"));
        }
        else
        {
            Assert.Equal("Polling", capture.Mode);
            Assert.Contains(capture.Limitations, l => l.Area.Contains("ETW"));
        }
    }

    [Fact]
    public async Task Stop_ends_monitoring_early_and_says_so()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        var sw = Stopwatch.StartNew();
        RuntimeCapture capture = await new WindowsRuntimeMonitor(NullLog.Instance)
            .RunAsync(new RuntimeTargets { Pids = [Environment.ProcessId] }, TimeSpan.FromMinutes(5), false, null, cts.Token);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(30));
        Assert.True(capture.StoppedEarly);
    }
}

public class RealMemoryReaderTests
{
    [Fact]
    public void Memory_of_a_process_can_be_listed_and_a_name_in_it_is_found()
    {
        // This test process reads itself, through the same access rights used for other programs.
        string name = "robrun-" + Guid.NewGuid().ToString("N");
        byte[] planted = GC.AllocateArray<byte>(name.Length, pinned: true);
        System.Text.Encoding.ASCII.GetBytes(name).CopyTo(planted, 0);

        using var reader = new WindowsProcessMemoryReader(Environment.ProcessId);
        int matches = 0;
        MemoryScanResult result = MemoryTextScanner.Scan(reader, [name], (_, _) => matches++, CancellationToken.None);
        GC.KeepAlive(planted);

        Assert.True(result.QueryError == 0, $"listing memory failed with error {result.QueryError}");
        Assert.True(result.BytesRead > 0);
        Assert.True(matches > 0, result.Describe(matches).Detail);
    }

    [Fact]
    public async Task Memory_check_says_so_when_the_program_is_not_running()
    {
        if (Process.GetProcessesByName("hardwareui").Length > 0) return;
        RuntimeCapture capture = await new CheatMemoryMonitor(NullLog.Instance)
            .RunAsync(new RuntimeTargets(), TimeSpan.FromSeconds(5), false, null, CancellationToken.None);
        Assert.Equal(CollectionStatus.DataUnavailable, capture.Status);
        Assert.Contains("not running", capture.Detail);
    }

    [Fact]
    public async Task Memory_check_runs_only_for_an_approved_program()
    {
        // A copy of Windows' own command prompt under the watched name. It waits for input and does nothing.
        using var temp = new TempFolder();
        string exe = Path.Combine(temp.Path, "hardwareui.exe");
        File.Copy(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe"), exe);
        using Process program = Process.Start(new ProcessStartInfo(exe, "/q /k") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true })!;
        try
        {
            await Task.Delay(1000);
            Assert.False(program.HasExited);
            Task<RuntimeCapture> Check(RuntimeTargets targets) => new CheatMemoryMonitor(NullLog.Instance)
                .RunAsync(targets, TimeSpan.FromSeconds(30), false, null, CancellationToken.None);

            RuntimeCapture refused = await Check(new RuntimeTargets { Pids = [program.Id] });
            Assert.Equal(CollectionStatus.DataUnavailable, refused.Status);
            Assert.Contains("not an application you approved", refused.Detail);

            // The path comes from discovery, exactly as it does in the app.
            string discovered = new WindowsProcessSource(NullLog.Instance).Capture(CancellationToken.None)
                .Processes.Single(p => p.Pid == program.Id).ExecutablePath.Value!;
            RuntimeCapture allowed = await Check(new RuntimeTargets { ExecutablePaths = [discovered] });
            Assert.Contains($"PID {program.Id}", allowed.Detail);
            Assert.Contains("byte(s) read", allowed.Detail);
            Assert.NotEqual(CollectionStatus.AccessDenied, allowed.Status);
        }
        finally
        {
            program.Kill();
            program.WaitForExit();
        }
    }
}

/// <summary>Runs only where the bundled tools are present (the build pipeline sets ROBRUN_TOOLS_DIR and ROBRUN_REQUIRE_TOOLS).</summary>
public class BundledToolTests
{
    private static ToolLocator? Tools()
    {
        string? dir = Environment.GetEnvironmentVariable("ROBRUN_TOOLS_DIR");
        bool required = Environment.GetEnvironmentVariable("ROBRUN_REQUIRE_TOOLS") == "1";
        if (string.IsNullOrEmpty(dir))
        {
            Assert.False(required, "ROBRUN_REQUIRE_TOOLS is set but ROBRUN_TOOLS_DIR is not.");
            return null;
        }
        return new ToolLocator(dir);
    }

    [Fact]
    public async Task Ghidra_produces_function_list_and_labelled_pseudocode_for_a_native_program()
    {
        ToolLocator? tools = Tools();
        if (tools is null) return;
        Assert.True(tools.GhidraAvailable, tools.GhidraUnavailableReason);

        using var temp = new TempFolder();
        // A small native x64 program that ships with Windows. It is only read, never started.
        string target = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "where.exe");
        GhidraExport export = await new GhidraRunner(tools, NullLog.Instance)
            .RunAsync(target, Path.Combine(temp.Path, "out"), 40, TimeSpan.FromMinutes(20), null, CancellationToken.None);

        Assert.True(export.Status == CollectionStatus.Success, export.Detail);
        Assert.True(export.FunctionCount > 0);
        Assert.True(export.DecompiledCount > 0);
        Assert.True(File.Exists(Path.Combine(temp.Path, "out", "functions.csv")));
        string[] pseudo = Directory.GetFiles(Path.Combine(temp.Path, "out", "pseudocode"), "*.c");
        Assert.NotEmpty(pseudo);
        Assert.Contains("NOT the original source", File.ReadAllText(pseudo[0]));
    }

    [Fact]
    public async Task Detect_it_easy_identifies_a_native_program()
    {
        ToolLocator? tools = Tools();
        if (tools is null) return;
        Assert.NotNull(tools.DieConsole);
        ExternalToolResult result = await new DieRunner(tools, NullLog.Instance)
            .RunAsync(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "where.exe"), CancellationToken.None);
        Assert.True(result.Status == CollectionStatus.Success, result.Detail + " " + result.Output);
        Assert.NotEmpty(DieRunner.Summarize(result.Output));
    }
}

internal sealed class TempFolder : IDisposable
{
    public string Path { get; } = Directory.CreateDirectory(System.IO.Path.Combine(System.IO.Path.GetTempPath(), "rra-wt-" + Guid.NewGuid().ToString("N"))).FullName;
    public void Dispose() { try { Directory.Delete(Path, true); } catch { } }
}

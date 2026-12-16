using System.Text;
using RobRunAnalyzer.Core.Analysis;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;
using RobRunAnalyzer.Core.Reporting;

namespace RobRunAnalyzer.Core.Tests;

public class MemoryTextScannerTests
{
    private const uint ReadOnly = 0x02, ReadWrite = 0x04, ExecuteRead = 0x20, NoAccess = 0x01;
    private const string Name = "keyToggle.sample";

    /// <summary>Regions laid end to end from address 0. Reads touching a bad page fail, as ReadProcessMemory does.</summary>
    private sealed class FakeMemory(params (uint Protect, byte[] Data)[] regions) : IProcessMemoryReader
    {
        public HashSet<ulong> BadPages { get; } = [];
        public int? FailQueryAtRegion { get; init; }
        public int FailureCode { get; init; } = 5;

        public int Query(ulong address, out MemoryRegion region)
        {
            region = default;
            ulong start = 0;
            for (int i = 0; i < regions.Length; i++)
            {
                ulong size = (ulong)regions[i].Data.Length;
                if (address < start + size)
                {
                    if (FailQueryAtRegion == i) return FailureCode;
                    region = new MemoryRegion(start, size, MemoryTextScanner.Commit, regions[i].Protect);
                    return 0;
                }
                start += size;
            }
            return 87;
        }

        public int Read(ulong address, byte[] buffer, int count)
        {
            for (ulong page = address / 4096; page <= (address + (ulong)count - 1) / 4096; page++)
                if (BadPages.Contains(page)) return 299;
            byte[] all = regions.SelectMany(r => r.Data).ToArray();
            Array.Copy(all, (int)address, buffer, 0, count);
            return 0;
        }
    }

    private static byte[] Block(int size, params int[] nameOffsets)
    {
        var data = new byte[size];
        foreach (int offset in nameOffsets) Encoding.ASCII.GetBytes(Name).CopyTo(data, offset);
        return data;
    }

    private static (int Matches, MemoryScanResult Result) Scan(IProcessMemoryReader memory, CancellationToken stop = default)
    {
        int matches = 0;
        MemoryScanResult result = MemoryTextScanner.Scan(memory, [Name], (_, _) => matches++, stop);
        return (matches, result);
    }

    [Fact]
    public void Every_position_is_found_once_including_across_block_boundaries()
    {
        // Start, across the first 64 KB boundary, exactly at the second, and the very end.
        (int matches, MemoryScanResult result) = Scan(new FakeMemory((ReadOnly, Block(200_704, 0, 65_530, 131_072, 200_704 - Name.Length))));
        Assert.Equal(4, matches);
        Assert.Equal(200_704, result.BytesRead);
        Assert.Equal(CollectionStatus.Success, result.Describe(matches).Status);
    }

    [Theory]
    [InlineData(ReadOnly, 1)]
    [InlineData(ReadWrite, 1)]
    [InlineData(ExecuteRead, 1)]
    [InlineData(NoAccess, 0)]
    [InlineData(ReadWrite | MemoryTextScanner.Guard, 0)]
    public void Only_readable_unguarded_memory_is_read(uint protect, int expected)
    {
        (int matches, MemoryScanResult result) = Scan(new FakeMemory((protect, Block(4096, 100))));
        Assert.Equal(expected, matches);
        Assert.Equal(0, result.BytesUnreadable);
    }

    [Fact]
    public void Nothing_found_is_reported_only_after_a_complete_check()
    {
        (int matches, MemoryScanResult result) = Scan(new FakeMemory((ReadOnly, Block(8192))));
        Assert.Equal(CollectionStatus.NoDataFound, result.Describe(matches).Status);
    }

    [Theory]
    [InlineData(5, CollectionStatus.AccessDenied)]
    [InlineData(87, CollectionStatus.Failed)] // the normal end code is a failure when nothing was listed before it
    public void A_refused_memory_listing_is_not_nothing_found(int error, CollectionStatus expected)
    {
        (int matches, MemoryScanResult result) = Scan(new FakeMemory((ReadOnly, Block(4096))) { FailQueryAtRegion = 0, FailureCode = error });
        (CollectionStatus status, string detail) = result.Describe(matches);
        Assert.Equal(expected, status);
        Assert.Contains($"error {error}", detail);
    }

    [Fact]
    public void A_listing_that_stops_halfway_is_not_nothing_found()
    {
        (int matches, MemoryScanResult result) = Scan(new FakeMemory((ReadOnly, Block(4096)), (ReadOnly, Block(4096, 10))) { FailQueryAtRegion = 1, FailureCode = 299 });
        Assert.Equal(0, matches);
        Assert.Equal(CollectionStatus.Failed, result.Describe(matches).Status);
    }

    [Fact]
    public void One_unreadable_page_does_not_hide_the_rest_of_the_region()
    {
        var memory = new FakeMemory((ReadOnly, Block(131_072, 100, 8192, 100_000)));
        memory.BadPages.Add(1);
        (int matches, MemoryScanResult result) = Scan(memory);
        Assert.Equal(3, matches);
        Assert.Equal(4096, result.BytesUnreadable);
        Assert.Contains("incomplete", result.Describe(matches).Detail);
    }

    [Fact]
    public void Memory_that_cannot_be_read_at_all_is_a_failure()
    {
        var memory = new FakeMemory((ReadOnly, Block(131_072, 100)));
        for (ulong page = 0; page < 32; page++) memory.BadPages.Add(page);
        (int matches, MemoryScanResult result) = Scan(memory);
        Assert.Equal(0, matches);
        Assert.Equal(131_072, result.BytesUnreadable);
        Assert.Equal(CollectionStatus.Failed, result.Describe(matches).Status);
    }

    [Fact]
    public void A_check_stopped_early_is_not_nothing_found()
    {
        (int matches, MemoryScanResult result) = Scan(new FakeMemory((ReadOnly, Block(4096))), new CancellationToken(canceled: true));
        Assert.True(result.Interrupted);
        Assert.Equal(CollectionStatus.DataUnavailable, result.Describe(matches).Status);
    }
}

public class ApprovedExecutableTests
{
    private static readonly RuntimeTargets Targets = new() { Pids = [42], ExecutablePaths = [@"C:\Tools\hardwareui.exe"] };

    [Theory]
    [InlineData(@"C:\Tools\hardwareui.exe", true)]
    [InlineData(@"c:\tools\HardwareUI.exe", true)]
    [InlineData(@"C:\Other\hardwareui.exe", false)] // same name, different program
    [InlineData("hardwareui.exe", false)]
    [InlineData(null, false)]
    public void Only_the_approved_path_counts(string? path, bool expected) =>
        Assert.Equal(expected, Targets.IsApprovedExecutable(path));

    [Fact]
    public async Task The_engine_passes_on_approved_executables_but_never_the_game()
    {
        using var h = new Harness();
        RuntimeTargets? seen = null;
        var monitor = new RobRunAnalyzer.Fixtures.ScriptedRuntimeMonitor(t => { seen = t; return []; });
        await h.Engine(monitor).RunAsync(h.ApprovedSession(), h.Options, null, null, CancellationToken.None);
        Assert.True(seen!.IsApprovedExecutable(h.Scenario.HelperExe));
        Assert.False(seen.IsApprovedExecutable(h.Scenario.GameExe));
        Assert.False(seen.IsApprovedExecutable(h.Scenario.NotePalExe));
    }
}

public class CombinedRuntimeMonitorTests
{
    private sealed class FixedMonitor(CollectionStatus status, string mode, params RuntimeEvent[] events) : IRuntimeMonitor
    {
        public Task<RuntimeCapture> RunAsync(RuntimeTargets targets, TimeSpan duration, bool preferEtw, IProgress<RuntimeEvent>? live, CancellationToken stop) =>
            Task.FromResult(new RuntimeCapture { Mode = mode, Status = status, Detail = mode + " detail.", Events = [.. events] });
    }

    private sealed class ThrowingMonitor : IRuntimeMonitor
    {
        public Task<RuntimeCapture> RunAsync(RuntimeTargets targets, TimeSpan duration, bool preferEtw, IProgress<RuntimeEvent>? live, CancellationToken stop) =>
            throw new InvalidOperationException("synthetic failure");
    }

    private static RuntimeEvent Event(int second, RuntimeEventKind kind) => new() { TimeUtc = new DateTime(2026, 1, 1, 0, 0, second, DateTimeKind.Utc), Kind = kind };

    private static CombinedRuntimeMonitor Combine(IRuntimeMonitor general, IRuntimeMonitor memory) =>
        new(NullLog.Instance, ("Run-time diagnostics", general), ("Memory check", memory));

    private static Task<RuntimeCapture> Run(IRuntimeMonitor monitor) =>
        monitor.RunAsync(new RuntimeTargets(), TimeSpan.FromMilliseconds(10), false, null, CancellationToken.None);

    [Fact]
    public async Task Events_of_both_monitors_are_kept_in_time_order()
    {
        RuntimeCapture capture = await Run(Combine(
            new FixedMonitor(CollectionStatus.Success, "Polling", Event(1, RuntimeEventKind.ProcessStart), Event(3, RuntimeEventKind.ProcessExit)),
            new FixedMonitor(CollectionStatus.Success, "Memory scan", Event(2, RuntimeEventKind.CheatMemoryOperation))));
        Assert.Equal([RuntimeEventKind.ProcessStart, RuntimeEventKind.CheatMemoryOperation, RuntimeEventKind.ProcessExit], capture.Events.Select(e => e.Kind));
        Assert.Equal("Polling + Memory scan", capture.Mode);
        Assert.Equal(CollectionStatus.Success, capture.Status);
        Assert.Empty(capture.Limitations);
    }

    [Fact]
    public async Task A_crashing_monitor_does_not_lose_the_other_and_reaches_the_report()
    {
        using var h = new Harness();
        IRuntimeMonitor monitor = Combine(new FixedMonitor(CollectionStatus.Success, "Polling", Event(1, RuntimeEventKind.ProcessStart)), new ThrowingMonitor());
        AnalysisResult result = await h.Engine(monitor).RunAsync(h.ApprovedSession(), h.Options, null, null, CancellationToken.None);
        Assert.Single(result.Runtime!.Events);
        Assert.Contains(ReportWriter.AllLimitations(result), l => l.Area == "Memory check" && l.Status == CollectionStatus.Failed && l.Detail.Contains("synthetic failure"));
    }

    [Theory]
    [InlineData(CollectionStatus.NoDataFound, CollectionStatus.Failed, CollectionStatus.Failed)]
    [InlineData(CollectionStatus.NoDataFound, CollectionStatus.AccessDenied, CollectionStatus.AccessDenied)]
    [InlineData(CollectionStatus.NoDataFound, CollectionStatus.NoDataFound, CollectionStatus.NoDataFound)]
    [InlineData(CollectionStatus.Failed, CollectionStatus.Success, CollectionStatus.Success)]
    public async Task A_failure_is_never_merged_into_nothing_found(CollectionStatus general, CollectionStatus memory, CollectionStatus expected)
    {
        RuntimeCapture capture = await Run(Combine(new FixedMonitor(general, "Polling"), new FixedMonitor(memory, "Memory scan")));
        Assert.Equal(expected, capture.Status);
        Assert.Contains($"Memory check ({memory})", capture.Detail);
    }
}

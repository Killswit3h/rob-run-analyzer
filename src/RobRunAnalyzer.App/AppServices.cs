using System.IO;
using RobRunAnalyzer.Core.Analysis;
using RobRunAnalyzer.Core.Binary;
using RobRunAnalyzer.Core.Discovery;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Inventory;
using RobRunAnalyzer.Core.Models;
using RobRunAnalyzer.Core.Recovery;
using RobRunAnalyzer.Core.Reporting;
using RobRunAnalyzer.Core.Storage;
using RobRunAnalyzer.Windows;

namespace RobRunAnalyzer.App;

/// <summary>Builds and owns the services. Everything is local; nothing here opens a network connection.</summary>
public sealed class AppServices : IDisposable
{
    public JsonLinesLog Log { get; }
    public AnalyzerStore Store { get; }
    public ToolLocator Tools { get; }
    public DiscoveryEngine Discovery { get; }
    public AnalysisEngine Analysis { get; }
    public ReportWriter Reports { get; }
    public InventoryService Inventory { get; }
    public bool IsElevated { get; }

    public AppServices(string? dataRoot = null)
    {
        string root = dataRoot ?? WindowsPaths.DataRoot;
        Log = new JsonLinesLog(Path.Combine(root, "Logs"));
        Store = new AnalyzerStore(Path.Combine(root, "analyzer.db"));
        Tools = new ToolLocator();
        IsElevated = Elevation.IsElevated();

        var identity = new FileIdentityReader(new WindowsSignatureVerifier());
        Discovery = new DiscoveryEngine(
            new WindowsProcessSource(Log), new WindowsInstalledAppSource(Log), new WindowsSystemInfoSource(),
            identity, new RealFileProbe(), new ExecutableReferenceScanner(), Log);
        Inventory = new InventoryService(identity, Log);
        Analysis = new AnalysisEngine(
            Inventory, new PeAnalyzer(), new DieRunner(Tools, Log),
            new SourceRecoveryService(new ManagedDecompiler(Log), new GhidraRunner(Tools, Log), Log),
            new CombinedRuntimeMonitor(Log,
                ("Run-time diagnostics", new WindowsRuntimeMonitor(Log)),
                ("Memory check", new CheatMemoryMonitor(Log))),
            Store, Log);
        Reports = new ReportWriter(Log);
        Log.Info("app", "Services started", new { elevated = IsElevated, tools = Tools.ToolsDirectory, ghidra = Tools.GhidraAvailable, die = Tools.DieConsole is not null });
    }

    public static DiscoveryOptions DiscoveryOptions(AppSettings settings, string? ownerConfirmedGamePath) => new()
    {
        GameNameHints = settings.GameNameHints.Where(h => !string.IsNullOrWhiteSpace(h)).ToList(),
        ReferenceScan = settings.ReferenceScan,
        OwnerConfirmedGamePath = ownerConfirmedGamePath,
        AnalyzerDirectory = AppContext.BaseDirectory,
    };

    public static AnalysisOptions AnalysisOptions(AppSettings settings) => new()
    {
        Inventory = new InventoryOptions { SharedFolders = WindowsPaths.SharedFolders(), AppDataRoots = WindowsPaths.AppDataRoots() },
        Recovery = new RecoveryOptions
        {
            RunNativeReconstruction = settings.RunNativeReconstruction,
            MaxNativeBinaries = settings.MaxNativeBinaries,
            MaxDecompiledFunctions = settings.MaxDecompiledFunctions,
            GhidraTimeoutMinutes = settings.GhidraTimeoutMinutes,
        },
        MonitoringDuration = TimeSpan.FromSeconds(Math.Clamp(settings.MonitoringSeconds, 10, 3600)),
        PreferEtw = settings.UseEtwWhenElevated,
        RunDetectItEasy = settings.RunDetectItEasy,
        RecoveryOutputRoot = WindowsPaths.Recovered,
    };

    public static string ReportsDirectory(AppSettings settings) =>
        string.IsNullOrWhiteSpace(settings.ReportsDirectory) ? WindowsPaths.DefaultReports : settings.ReportsDirectory;

    /// <summary>
    /// Headless self-check used by the build pipeline: runs real discovery on this machine and writes a report.
    /// Returns 0 only when processes were found, this process was hashed, and every report file exists.
    /// </summary>
    public int RunSmokeTest(string outputDirectory)
    {
        var settings = new AppSettings();
        Store.Record("smoke-test", "Headless discovery self-check started.");
        DiscoveryResult discovery = Discovery.Run(DiscoveryOptions(settings, null), null, CancellationToken.None);
        ProcessRecord? self = discovery.Processes.FirstOrDefault(p => p.Pid == Environment.ProcessId);
        ReportOutput report = Reports.Write(AnalysisEngine.NewSession(discovery), outputDirectory, Store.ReadAudit());
        var problems = new List<string>();
        if (discovery.Processes.Count < 5) problems.Add($"only {discovery.Processes.Count} processes found");
        if (self is null) problems.Add("this process was not in the process list");
        else
        {
            if (self.File?.Sha256.Value is null) problems.Add("this process's executable was not hashed");
            if (self.Modules.Value is not { Count: > 0 }) problems.Add("this process's modules were not read");
            if (self.ParentPid == 0) problems.Add("this process has no parent PID");
        }
        if (!discovery.Processes.Any(p => p.File?.Signature.State == SignatureState.Valid)) problems.Add("no process had a valid signature (signature verification is not working)");
        if (discovery.Candidates.Any(c => c.Classification is Classification.PotentiallyRelated or Classification.ConfirmedGame && discovery.Game.Confirmed is null))
            problems.Add("an application was classified as related although no game was identified");
        if (Environment.GetEnvironmentVariable("ROBRUN_REQUIRE_TOOLS") == "1")
        {
            if (!Tools.GhidraAvailable) problems.Add("Ghidra is not available: " + Tools.GhidraUnavailableReason);
            if (Tools.DieConsole is null) problems.Add("Detect It Easy was not found in " + Tools.ToolsDirectory);
        }
        foreach (string file in ReportWriter.RequiredFiles)
            if (!File.Exists(Path.Combine(report.Directory, file))) problems.Add("missing report file " + file);
        File.WriteAllText(Path.Combine(outputDirectory, "smoke-test-result.txt"),
            problems.Count == 0
                ? $"OK: {discovery.Processes.Count} processes, {discovery.Candidates.Count} candidates, {discovery.InstalledApps.Value?.Count ?? 0} installed entries, Ghidra {(Tools.GhidraAvailable ? "found" : "not found")}, Detect It Easy {(Tools.DieConsole is null ? "not found" : "found")}, report at {report.Directory}\n"
                : "FAILED: " + string.Join("; ", problems) + "\n");
        return problems.Count == 0 ? 0 : 1;
    }

    public void Dispose()
    {
        Store.Dispose();
        Log.Dispose();
    }
}

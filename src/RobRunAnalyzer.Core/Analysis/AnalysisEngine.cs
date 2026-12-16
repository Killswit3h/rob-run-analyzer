using RobRunAnalyzer.Core.Binary;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Inventory;
using RobRunAnalyzer.Core.Models;
using RobRunAnalyzer.Core.Recovery;
using RobRunAnalyzer.Core.Storage;

namespace RobRunAnalyzer.Core.Analysis;

public sealed record RuntimeTargets
{
    /// <summary>Processes to watch (approved applications and the game). Children started later are followed.</summary>
    public HashSet<int> Pids { get; init; } = [];
    public Dictionary<int, string> ProcessNames { get; init; } = [];
    /// <summary>Installation and configuration folders of approved applications.</summary>
    public List<string> Directories { get; init; } = [];
    /// <summary>Executables of the applications the owner approved. The game is never in this list.</summary>
    public List<string> ExecutablePaths { get; init; } = [];
    /// <summary>Product and company names, used to find the application's own registry keys.</summary>
    public List<string> RegistryNames { get; init; } = [];

    /// <summary>True only for an executable the owner approved. The full path must match; the same file name elsewhere is not enough.</summary>
    public bool IsApprovedExecutable(string? path) =>
        !string.IsNullOrWhiteSpace(path) && ExecutablePaths.Any(p => string.Equals(TextUtil.Canonical(p), TextUtil.Canonical(path), StringComparison.OrdinalIgnoreCase));
}

/// <summary>Read-only run-time observation. Implementations never inject code or change another process's memory.</summary>
public interface IRuntimeMonitor
{
    /// <summary>Observes until the duration passes or <paramref name="stop"/> is signalled, then returns what was collected.</summary>
    Task<RuntimeCapture> RunAsync(RuntimeTargets targets, TimeSpan duration, bool preferEtw, IProgress<RuntimeEvent>? live, CancellationToken stop);
}

public sealed class UnavailableRuntimeMonitor : IRuntimeMonitor
{
    public Task<RuntimeCapture> RunAsync(RuntimeTargets targets, TimeSpan duration, bool preferEtw, IProgress<RuntimeEvent>? live, CancellationToken stop) =>
        Task.FromResult(new RuntimeCapture
        {
            StartedUtc = DateTime.UtcNow, FinishedUtc = DateTime.UtcNow, Mode = "None",
            Status = CollectionStatus.DataUnavailable,
            Detail = "Run-time monitoring needs Windows; it is not available on this operating system.",
        });
}

public sealed record AnalysisOptions
{
    public InventoryOptions Inventory { get; init; } = new();
    public RecoveryOptions Recovery { get; init; } = new();
    public TimeSpan MonitoringDuration { get; init; } = TimeSpan.FromSeconds(120);
    public bool PreferEtw { get; init; } = true;
    public bool RunDetectItEasy { get; init; } = true;
    public int MaxBinariesPerApplication { get; init; } = 400;
    public int MaxDieFilesPerApplication { get; init; } = 25;
    public required string RecoveryOutputRoot { get; init; }
}

/// <summary>
/// Runs the approved-application analysis: inventory, binary analysis, source recovery, run-time monitoring,
/// integrity verification and indicator documentation. Each finished stage is saved, so an interrupted run can resume.
/// </summary>
public sealed class AnalysisEngine(
    InventoryService inventory,
    PeAnalyzer pe,
    DieRunner die,
    SourceRecoveryService recovery,
    IRuntimeMonitor monitor,
    AnalyzerStore store,
    IAppLog log)
{
    public const string StageInventory = "Inventory";
    public const string StageBinary = "Binary analysis";
    public const string StageRecovery = "Source recovery";
    public const string StageRuntime = "Runtime diagnostics";
    public const string StageIntegrity = "Integrity verification";
    public const string StageIndicators = "Architecture indicators";

    public static AnalysisResult NewSession(DiscoveryResult discovery) => new()
    {
        SessionId = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..6],
        StartedUtc = DateTime.UtcNow,
        Discovery = discovery,
        ApprovedCandidateIds = discovery.Candidates.Where(c => c.Decision == OwnerDecision.Approved).Select(c => c.Id).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
    };

    public async Task<AnalysisResult> RunAsync(
        AnalysisResult state, AnalysisOptions options,
        IProgress<ProgressUpdate>? progress, IProgress<RuntimeEvent>? live, CancellationToken ct)
    {
        // Owner approval is enforced here, not only in the interface. Candidates sharing one Id
        // (the same executable under several PIDs) are analysed once, not once per process row.
        List<Candidate> approved = state.Discovery.Candidates
            .Where(c => c.Decision == OwnerDecision.Approved && state.ApprovedCandidateIds.Contains(c.Id) && c.Classification != Classification.ConfirmedGame)
            .DistinctBy(c => c.Id, StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (approved.Count == 0)
            throw new InvalidOperationException("No application has been approved by the owner. Deeper analysis does not run without approval.");

        store.Record("analysis.start", $"Session {state.SessionId}; approved: {string.Join(", ", approved.Select(c => c.DisplayName))}");
        store.SaveSession(state, "running", state.CompletedStages.LastOrDefault() ?? "Starting");
        ProcessRecord? game = state.Discovery.Game.Confirmed?.Process;
        string currentStage = "Starting";

        // Run-time monitoring runs alongside the static stages so the owner does not wait twice.
        using var monitorStop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        Task<RuntimeCapture>? monitorTask = null;
        if (!state.CompletedStages.Contains(StageRuntime))
        {
            RuntimeTargets targets = BuildTargets(approved, game);
            store.Record("runtime.start", $"Read-only monitoring for {options.MonitoringDuration.TotalSeconds:0} s; watching PIDs {string.Join(", ", targets.Pids)}");
            monitorTask = Task.Run(() => monitor.RunAsync(targets, options.MonitoringDuration, options.PreferEtw, live, monitorStop.Token), CancellationToken.None);
        }

        try
        {
            // ---------- Inventory ----------
            if (!state.CompletedStages.Contains(StageInventory))
            {
                currentStage = StageInventory;
                var inventories = new List<ApplicationInventory>();
                foreach (Candidate candidate in approved)
                {
                    progress?.Report(new(StageInventory, $"Listing files of {candidate.DisplayName}…"));
                    store.Record("inventory.start", candidate.DisplayName);
                    ApplicationInventory result = await Task.Run(() => inventory.Inventory(candidate, options.Inventory, progress, ct), ct).ConfigureAwait(false);
                    store.Record("inventory.finish", $"{candidate.DisplayName}: {result.Status}, {result.Files.Count} files, {result.Errors.Count} errors");
                    inventories.Add(result);
                }
                state.Inventories = inventories;
                Complete(state, StageInventory);
            }

            // ---------- Binary analysis ----------
            if (!state.CompletedStages.Contains(StageBinary))
            {
                currentStage = StageBinary;
                var reports = new List<BinaryReport>();
                foreach (ApplicationInventory inv in state.Inventories)
                {
                    Candidate? candidate = approved.FirstOrDefault(c => c.Id == inv.CandidateId);
                    var peFiles = inv.Files
                        .Where(f => f.Category is "EXE" or "DLL" or "SYS" && f.DuplicateOf is null && f.File.Status == CollectionStatus.Success)
                        .OrderByDescending(f => candidate?.ExecutablePath is { } exe && string.Equals(exe, f.File.Path, StringComparison.OrdinalIgnoreCase))
                        .ThenBy(f => SourceRecoveryService.IsRuntimeLibrary(f))
                        .ToList();
                    if (peFiles.Count > options.MaxBinariesPerApplication)
                    {
                        state.Limitations.Add(new Limitation(StageBinary, CollectionStatus.DataUnavailable,
                            $"{inv.DisplayName}: {peFiles.Count} binary files found; only the first {options.MaxBinariesPerApplication} were analysed."));
                        peFiles = peFiles.Take(options.MaxBinariesPerApplication).ToList();
                    }
                    int index = 0, dieRuns = 0;
                    foreach (InventoryFile file in peFiles)
                    {
                        ct.ThrowIfCancellationRequested();
                        index++;
                        progress?.Report(new(StageBinary, $"{inv.DisplayName}: {Path.GetFileName(file.File.Path)} ({index}/{peFiles.Count})", (double)index / peFiles.Count));
                        BinaryReport report = await Task.Run(() => pe.Analyze(file.File.Path, ct), ct).ConfigureAwait(false);
                        if (options.RunDetectItEasy && report.Status == CollectionStatus.Success && dieRuns < options.MaxDieFilesPerApplication && !SourceRecoveryService.IsRuntimeLibrary(file))
                        {
                            dieRuns++;
                            ExternalToolResult dieResult = await die.RunAsync(file.File.Path, ct).ConfigureAwait(false);
                            report = report with { ExternalTools = [.. report.ExternalTools, dieResult] };
                        }
                        reports.Add(report);
                    }
                    store.Record("binary.finish", $"{inv.DisplayName}: {index} binary file(s) analysed statically");
                }
                state.Binaries = reports;

                // The game executable is identified on its own, separately from external applications.
                if (game?.ExecutablePath.Value is { } gameExe)
                {
                    progress?.Report(new(StageBinary, "Identifying the game executable (separately)…"));
                    state.GameBinary = await Task.Run(() => pe.Analyze(gameExe, ct), ct).ConfigureAwait(false);
                }
                Complete(state, StageBinary);
            }

            // ---------- Source recovery ----------
            if (!state.CompletedStages.Contains(StageRecovery))
            {
                currentStage = StageRecovery;
                var results = new List<RecoveryResult>();
                foreach (ApplicationInventory inv in state.Inventories)
                {
                    Candidate? candidate = approved.FirstOrDefault(c => c.Id == inv.CandidateId);
                    if (candidate is null) continue;
                    store.Record("recovery.start", candidate.DisplayName);
                    var appBinaries = state.Binaries.Where(b => inv.Files.Any(f => string.Equals(f.File.Path, b.Path, StringComparison.OrdinalIgnoreCase))).ToList();
                    RecoveryResult result = await recovery.RecoverAsync(candidate, inv, appBinaries, options.Recovery, Path.Combine(options.RecoveryOutputRoot, state.SessionId), progress, ct).ConfigureAwait(false);
                    store.Record("recovery.finish", $"{candidate.DisplayName}: class {(int)result.Classification} ({result.Classification})");
                    results.Add(result);
                }
                state.Recovery = results;
                Complete(state, StageRecovery);
            }

            // ---------- Run-time monitoring (wait for the configured duration) ----------
            if (monitorTask is not null)
            {
                currentStage = StageRuntime;
                progress?.Report(new(StageRuntime, "Static stages are finished; run-time monitoring continues until its time is up…"));
                using (ct.Register(() => { }))
                    state.Runtime = await monitorTask.WaitAsync(ct).ConfigureAwait(false);
                store.Record("runtime.finish", $"{state.Runtime.Mode}: {state.Runtime.Status}, {state.Runtime.Events.Count} events");
                Complete(state, StageRuntime);
            }

            // ---------- Integrity ----------
            if (!state.CompletedStages.Contains(StageIntegrity))
            {
                currentStage = StageIntegrity;
                foreach (ApplicationInventory inv in state.Inventories)
                {
                    progress?.Report(new(StageIntegrity, $"Re-checking SHA-256 of {inv.DisplayName} files…"));
                    inv.Integrity = await Task.Run(() => inventory.VerifyIntegrity(inv, ct), ct).ConfigureAwait(false);
                    store.Record("integrity.check", $"{inv.DisplayName}: {inv.Integrity.Detail}");
                }
                Complete(state, StageIntegrity);
            }

            // ---------- Indicators ----------
            if (!state.CompletedStages.Contains(StageIndicators))
            {
                currentStage = StageIndicators;
                var items = new List<IndicatorItem>();
                foreach (Candidate candidate in approved)
                {
                    ApplicationInventory? inv = state.Inventories.FirstOrDefault(i => i.CandidateId == candidate.Id);
                    var appBinaries = inv is null ? [] : state.Binaries.Where(b => inv.Files.Any(f => string.Equals(f.File.Path, b.Path, StringComparison.OrdinalIgnoreCase))).ToList();
                    items.AddRange(IndicatorBuilder.Build(candidate, inv, appBinaries, game));
                }
                state.Indicators = items;
                Complete(state, StageIndicators);
            }

            state.FinishedUtc = DateTime.UtcNow;
            store.SaveSession(state, "finished", "Finished");
            store.Record("analysis.finish", $"Session {state.SessionId} finished.");
        }
        catch (OperationCanceledException)
        {
            state.Cancelled = true;
            state.FinishedUtc = DateTime.UtcNow;
            state.Limitations.Add(new Limitation("Analysis", CollectionStatus.Failed,
                $"The analysis was stopped during \"{currentStage}\". Stages after it did not run; results from finished stages are kept."));
            monitorStop.Cancel();
            if (monitorTask is not null && state.Runtime is null)
            {
                try { state.Runtime = await monitorTask.ConfigureAwait(false); }
                catch (Exception ex) { log.Warn("analysis", "Run-time monitor failed while stopping", null, ex); }
            }
            DocumentIndicatorsIfPossible(state, approved, game);
            store.SaveSession(state, "stopped", currentStage);
            store.Record("analysis.stopped", $"Session {state.SessionId} stopped during {currentStage}.");
        }
        catch (Exception ex)
        {
            log.Error("analysis", "Analysis failed", ex, new { stage = currentStage });
            state.Limitations.Add(new Limitation(currentStage, CollectionStatus.Failed, $"The stage failed: {ex.GetType().Name}: {ex.Message}"));
            monitorStop.Cancel();
            if (monitorTask is not null && state.Runtime is null)
            {
                try { state.Runtime = await monitorTask.ConfigureAwait(false); } catch { /* reported above */ }
            }
            state.FinishedUtc = DateTime.UtcNow;
            store.SaveSession(state, "failed", currentStage);
            store.Record("analysis.failed", $"Session {state.SessionId} failed during {currentStage}: {ex.Message}");
        }
        return state;
    }

    /// <summary>When a run is stopped after the static stages, the indicator sections are still written from what was collected.</summary>
    private void DocumentIndicatorsIfPossible(AnalysisResult state, List<Candidate> approved, ProcessRecord? game)
    {
        if (state.Indicators.Count > 0 || !state.CompletedStages.Contains(StageBinary)) return;
        try
        {
            foreach (Candidate candidate in approved)
            {
                ApplicationInventory? inv = state.Inventories.FirstOrDefault(i => i.CandidateId == candidate.Id);
                var appBinaries = inv is null ? [] : state.Binaries.Where(b => inv.Files.Any(f => string.Equals(f.File.Path, b.Path, StringComparison.OrdinalIgnoreCase))).ToList();
                state.Indicators.AddRange(IndicatorBuilder.Build(candidate, inv, appBinaries, game));
            }
            state.CompletedStages.Add(StageIndicators);
        }
        catch (Exception ex)
        {
            log.Warn("analysis", "Indicators could not be documented after the stop", null, ex);
        }
    }

    private void Complete(AnalysisResult state, string stage)
    {
        if (!state.CompletedStages.Contains(stage)) state.CompletedStages.Add(stage);
        store.SaveSession(state, "running", stage);
        log.Info("analysis", "Stage finished", new { stage, session = state.SessionId });
    }

    private static RuntimeTargets BuildTargets(List<Candidate> approved, ProcessRecord? game)
    {
        var targets = new RuntimeTargets();
        foreach (Candidate candidate in approved)
        {
            if (candidate.Pid is { } pid)
            {
                targets.Pids.Add(pid);
                targets.ProcessNames[pid] = candidate.Process?.Name ?? candidate.DisplayName;
            }
            if (candidate.ExecutablePath is { } exe)
            {
                targets.ExecutablePaths.Add(exe);
                if (TextUtil.DirectoryOf(exe) is { } dir && TextUtil.Canonical(dir).Length > 3) targets.Directories.Add(dir);
            }
            foreach (string? name in new[] { candidate.Process?.File?.ProductName, candidate.Process?.File?.CompanyName, candidate.ExecutablePath is null ? null : TextUtil.Stem(candidate.ExecutablePath) })
                if (!string.IsNullOrWhiteSpace(name) && name.Length >= 3) targets.RegistryNames.Add(name);
        }
        if (game is not null)
        {
            targets.Pids.Add(game.Pid);
            targets.ProcessNames[game.Pid] = game.Name;
        }
        return targets;
    }
}

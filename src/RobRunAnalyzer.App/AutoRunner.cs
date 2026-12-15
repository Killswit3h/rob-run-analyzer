using RobRunAnalyzer.Core.Analysis;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;
using RobRunAnalyzer.Core.Reporting;
using RobRunAnalyzer.Core.Storage;
using RobRunAnalyzer.Windows;

namespace RobRunAnalyzer.App;

/// <summary>
/// Headless end-to-end run — does in order what the owner does in the UI:
/// consent, discovery, game confirmation, approval of related applications,
/// analysis, report and ZIP export. Progress goes to the console so the .cmd
/// wrapper (or a pipeline) can show it. Returned string is the report ZIP path.
/// </summary>
public static class AutoRunner
{
    private static readonly object ConsoleLock = new();

    public static async Task<string> Run(AppServices services, int? monitoringSeconds = null, CancellationToken ct = default)
    {
        AppSettings settings = services.Store.LoadSettings();
        if (monitoringSeconds is > 0)
        {
            settings = settings with { MonitoringSeconds = Math.Clamp(monitoringSeconds.Value, 10, 3600) };
            services.Store.SaveSettings(settings);
        }

        if (services.Store.ConsentGivenUtc() is null)
            services.Store.RecordConsent(Elevation.CurrentUser());

        services.Store.Record("auto.run", $"Headless auto run started (monitoring {settings.MonitoringSeconds}s, elevated: {services.IsElevated}).");

        Say("Rob Run Analyzer — headless auto run");
        Say($"Game hints: {string.Join(", ", settings.GameNameHints)}");
        Say($"Monitoring: {settings.MonitoringSeconds}s");

        // 1) Discovery — the same thing "Start Discovery" does.
        Say("[1/4] Discovery...");
        DiscoveryResult discovery = await Task.Run(
            () => services.Discovery.Run(AppServices.DiscoveryOptions(settings, null), new ConsoleProgress<ProgressUpdate>(p => Say($"      [{p.Stage}] {p.Message}")), ct),
            ct);

        GameAssessment? game = discovery.Game.Confirmed;
        if (game is null)
            throw new InvalidOperationException(
                "No game could be confirmed. Start ROB RUN, keep it on the menu screen, and run again.\n      " + discovery.Game.Explanation);
        Say($"      Game confirmed: {game.Process.Name} — {game.Process.ExecutablePath.Value}");

        // 2) Decisions — re-apply stored rejections (as Start Discovery does), then
        //    approve every PotentiallyRelated candidate (as clicking Approve does).
        Dictionary<string, OwnerDecision> stored = services.Store.LoadDecisions();
        int approved = 0;
        var handled = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Candidate candidate in discovery.Candidates)
        {
            // The same executable running under several PIDs (e.g. crashpad children) shares one
            // candidate Id; decide it once so the analysis does not see the same application twice.
            if (!handled.Add(candidate.Id))
                continue;
            if (stored.TryGetValue(candidate.Id, out OwnerDecision decision) && decision == OwnerDecision.Rejected)
            {
                candidate.Decision = OwnerDecision.Rejected;
                continue;
            }
            if (candidate.Classification == Classification.PotentiallyRelated)
            {
                candidate.Decision = OwnerDecision.Approved;
                services.Store.SaveDecision(candidate, OwnerDecision.Approved);
                approved++;
                Say($"      Approved: {candidate.DisplayName}");
            }
        }
        if (approved == 0)
            throw new InvalidOperationException(
                "No related application was found to approve — is hardwareui.exe running next to the game?\n      " +
                string.Join(" | ", discovery.Candidates.Select(c => $"{c.DisplayName}: {c.Classification}")));

        // 3) Analysis — NewSession snapshots the approvals, so the decisions above must be set first.
        AnalysisOptions options = AppServices.AnalysisOptions(settings);
        AnalysisResult state = AnalysisEngine.NewSession(discovery);
        int runtimeEvents = 0;
        int cheatEvents = 0;
        Say($"[2/4] Analysis ({options.MonitoringDuration.TotalSeconds:0}s monitoring, {(options.PreferEtw && services.IsElevated ? "Windows event tracing" : "polling")})...");
        AnalysisResult result = await Task.Run(
            () => services.Analysis.RunAsync(
                state,
                options,
                new ConsoleProgress<ProgressUpdate>(p => Say($"      [{p.Stage}] {p.Message}")),
                new ConsoleProgress<RuntimeEvent>(e =>
                {
                    runtimeEvents++;
                    if (e.Kind == RuntimeEventKind.CheatMemoryOperation)
                    {
                        cheatEvents++;
                        Say($"      [cheat] {e.Subject} — {e.Detail}");
                    }
                }),
                ct),
            ct);
        services.Store.PruneSessions();
        Say($"      Finished: {runtimeEvents} runtime event(s), {cheatEvents} cheat memory event(s)." + (result.Cancelled ? " (cancelled — finished stages are kept)" : ""));

        // 4) Report and ZIP — the same thing "Export Report as ZIP" does.
        Say("[3/4] Report...");
        ReportOutput report = await Task.Run(
            () => services.Reports.Write(result, AppServices.ReportsDirectory(settings), services.Store.ReadAudit(), null, ct),
            ct);
        Say("[4/4] ZIP...");
        string zip = await Task.Run(() => ReportWriter.ExportZip(report.Directory), ct);
        services.Store.Record("auto.run", $"Headless auto run finished. Report: {report.Directory}. ZIP: {zip}.");

        Say("");
        Say($"Report: {report.Directory}");
        Say($"ZIP:    {zip}");
        Say($"Open:   {report.SummaryPath}");
        return zip;
    }

    private static void Say(string line)
    {
        lock (ConsoleLock) Console.WriteLine(line);
    }

    /// <summary>IProgress that reports inline instead of marshalling to a dispatcher — --auto has no window.</summary>
    private sealed class ConsoleProgress<T>(Action<T> onValue) : IProgress<T>
    {
        public void Report(T value) => onValue(value);
    }
}
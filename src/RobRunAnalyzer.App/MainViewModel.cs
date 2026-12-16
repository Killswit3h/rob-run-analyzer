using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using RobRunAnalyzer.Core.Analysis;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;
using RobRunAnalyzer.Core.Recovery;
using RobRunAnalyzer.Core.Reporting;
using RobRunAnalyzer.Core.Storage;
using RobRunAnalyzer.Windows;

namespace RobRunAnalyzer.App;

public sealed record ProcessRow(
    int Pid, int ParentPid, string Name, string Path, string CommandLine, string Started, string Architecture,
    string Size, string Sha256, string Signature, string Publisher, string FileVersion, string ProductName, string Modules, ProcessRecord Record);

public sealed partial class CandidateRow(Candidate candidate) : ObservableObject
{
    public Candidate Candidate { get; } = candidate;
    public string Name => Candidate.DisplayName;
    public string Pid => Candidate.Pid?.ToString() ?? "";
    public string Path => Candidate.ExecutablePath ?? Candidate.Installed?.InstallLocation ?? "(not available)";
    public string Classification => Candidate.Classification switch
    {
        Core.Models.Classification.ConfirmedGame => "Confirmed game",
        Core.Models.Classification.PotentiallyRelated => "Potentially related application",
        Core.Models.Classification.Unrelated => "Unrelated application",
        _ => "Unknown",
    };
    public string Confidence => Candidate.Classification == Core.Models.Classification.ConfirmedGame ? "-" : Candidate.Confidence == ConfidenceLevel.Unknown ? "Unknown" : Candidate.Confidence + " confidence";
    public int EvidenceCount => Candidate.Evidence.Count;
    public bool CanDecide => Candidate.Classification != Core.Models.Classification.ConfirmedGame;

    [ObservableProperty] private string _decision = candidate.Decision.ToString();

    public string Detail
    {
        get
        {
            var sb = new StringBuilder();
            sb.AppendLine(Name).AppendLine(Path).AppendLine();
            sb.AppendLine($"Classification: {Classification}").AppendLine($"Confidence: {Confidence}").AppendLine();
            sb.AppendLine("Explanation").AppendLine(Candidate.Explanation).AppendLine();
            sb.AppendLine(Candidate.Evidence.Count == 0 ? "Evidence: none" : "Evidence");
            foreach (EvidenceItem e in Candidate.Evidence)
            {
                sb.AppendLine($"  [{e.Strength}] ({e.Group}) {e.Summary}");
                foreach (var kv in e.Observations) sb.AppendLine($"        {kv.Key} = {kv.Value}");
            }
            if (Candidate.ChecksPerformed.Count > 0) sb.AppendLine().AppendLine("Checks run: " + string.Join("; ", Candidate.ChecksPerformed));
            if (Candidate.Limitations.Count > 0)
            {
                sb.AppendLine().AppendLine("Limitations");
                foreach (Limitation l in Candidate.Limitations) sb.AppendLine($"  [{StatusText.Of(l.Status)}] {l.Area}: {l.Detail}");
            }
            return sb.ToString();
        }
    }
}

public sealed record FileRow(string Application, string RelativePath, string Category, string Size, string Modified, string Architecture, string Version, string Description, string Signature, string Sha256, string Status);
public sealed record EventRow(string Time, string Kind, int Pid, string Process, string Subject, string Detail, string Source);
public sealed record BinaryRow(string File, string Kind, string Architecture, string Compiler, string Status, BinaryReport Report);
public sealed record RecoveryRow(string Application, string File, string Method, string Status, string Result, string? Output);
public sealed record LimitationRow(string Area, string Status, string Detail);
public sealed record ReportRow(string Name, string Path);

public static class StatusText
{
    public static string Of(CollectionStatus status) => status switch
    {
        CollectionStatus.Success => "Collection successful",
        CollectionStatus.NoDataFound => "No data found",
        CollectionStatus.DataUnavailable => "Data unavailable",
        CollectionStatus.AccessDenied => "Access denied",
        _ => "Collection failed",
    };
}

public sealed partial class MainViewModel : ObservableObject
{
    private readonly AppServices _services;
    private CancellationTokenSource? _cts;
    private DiscoveryResult? _discovery;
    private AnalysisResult? _analysis;
    private string? _ownerConfirmedGamePath;
    private AppSettings _settings;

    public MainViewModel(AppServices services)
    {
        _services = services;
        _settings = services.Store.LoadSettings();
        _isElevated = services.IsElevated;
        _consentGiven = services.Store.ConsentGivenUtc() is not null;
        LoadSettingsFields();
        RefreshToolStatus();
        RefreshReports();
        SessionRow? interrupted = services.Store.FindInterruptedSession();
        if (interrupted is not null)
        {
            _interruptedSessionId = interrupted.Id;
            InterruptedText = $"An analysis started {interrupted.StartedUtc.ToLocalTime():g} did not finish (last completed stage: {interrupted.Stage}). You can resume it or discard it.";
            HasInterruptedSession = true;
        }
        RefreshAudit();
    }

    // ---------------- state ----------------
    [ObservableProperty] [NotifyCanExecuteChangedFor(nameof(StartDiscoveryCommand), nameof(StartAnalysisCommand), nameof(ResumeSessionCommand))] private bool _consentGiven;
    [ObservableProperty] private bool _isElevated;
    [ObservableProperty] [NotifyCanExecuteChangedFor(nameof(StartDiscoveryCommand), nameof(StartAnalysisCommand), nameof(StopAnalysisCommand), nameof(ExportReportCommand), nameof(ExportZipCommand), nameof(ConfirmGameCommand), nameof(ResumeSessionCommand), nameof(AutoRunCommand))]
    private bool _isBusy;
    [ObservableProperty] private bool _isIndeterminate;
    [ObservableProperty] private double _progressValue;
    [ObservableProperty] private string _status = "Ready. Click Start Discovery to list running applications.";
    [ObservableProperty] private string _stage = "Idle";
    [ObservableProperty] private int _selectedTab;

    [ObservableProperty] private string _gameSummary = "Discovery has not been run yet.";
    [ObservableProperty] private string _countsSummary = "";
    [ObservableProperty] private string _analysisSummary = "No analysis has been run.";
    [ObservableProperty] private string _gameDetail = "";
    [ObservableProperty] private bool _hasInterruptedSession;
    [ObservableProperty] private string _interruptedText = "";
    private string? _interruptedSessionId;

    public string ElevationText => IsElevated
        ? "Running as administrator: Windows event tracing is available for run-time diagnostics."
        : "Running without administrator rights. Discovery and file analysis work. Administrator rights are only needed for detailed run-time diagnostics (Windows event tracing: DNS names, per-process file and registry activity) and to see processes owned by other accounts.";

    public ObservableCollection<ProcessRow> Processes { get; } = [];
    public ObservableCollection<string> SelectedProcessModules { get; } = [];
    public ObservableCollection<CandidateRow> Candidates { get; } = [];
    public ObservableCollection<FileRow> Files { get; } = [];
    public ObservableCollection<EventRow> Events { get; } = [];
    public ObservableCollection<BinaryRow> Binaries { get; } = [];
    public ObservableCollection<RecoveryRow> RecoveryRows { get; } = [];
    public ObservableCollection<LimitationRow> Limitations { get; } = [];
    public ObservableCollection<ReportRow> ReportFolders { get; } = [];
    public ObservableCollection<string> AuditLines { get; } = [];

    [ObservableProperty] private string _processFilter = "";
    [ObservableProperty] [NotifyCanExecuteChangedFor(nameof(ConfirmGameCommand))] private ProcessRow? _selectedProcess;
    [ObservableProperty] [NotifyCanExecuteChangedFor(nameof(ApproveCommand), nameof(RejectCommand), nameof(UnclassifyCommand))] private CandidateRow? _selectedCandidate;
    [ObservableProperty] private string _candidateDetail = "Select an application to see the evidence behind its classification.";
    [ObservableProperty] private bool _showUnrelated;
    [ObservableProperty] private BinaryRow? _selectedBinary;
    [ObservableProperty] private string _binaryDetail = "Binary analysis runs for approved applications when you click Start Analysis.";
    [ObservableProperty] private string _recoverySummary = "Source recovery runs for approved applications when you click Start Analysis.";
    [ObservableProperty] private string _runtimeSummary = "Run-time diagnostics run during analysis, for the time set in Settings.";
    [ObservableProperty] private string _inventorySummary = "Approve an application, then click Start Analysis to inventory its files.";
    [ObservableProperty] private string _lastReportPath = "";
    [ObservableProperty] private string _toolStatus = "";

    // settings fields
    [ObservableProperty] private string _gameNames = "Rob Run";
    [ObservableProperty] private string _monitoringSeconds = "120";
    [ObservableProperty] private bool _referenceScan = true;
    [ObservableProperty] private bool _useEtw = true;
    [ObservableProperty] private bool _runDie = true;
    [ObservableProperty] private bool _runNative = true;
    [ObservableProperty] private string _maxNativeBinaries = "3";
    [ObservableProperty] private string _ghidraMinutes = "45";
    [ObservableProperty] private string _reportsDirectory = "";
    [ObservableProperty] private string _settingsMessage = "";

    private List<ProcessRow> _allProcesses = [];

    partial void OnProcessFilterChanged(string value) => ApplyProcessFilter();
    partial void OnShowUnrelatedChanged(bool value) => FillCandidates();

    partial void OnSelectedProcessChanged(ProcessRow? value)
    {
        SelectedProcessModules.Clear();
        if (value is null) return;
        if (value.Record.Modules.Value is { } modules)
            foreach (ModuleRecord m in modules) SelectedProcessModules.Add(m.Path.Length > 0 ? m.Path : m.Name);
        else SelectedProcessModules.Add($"[{StatusText.Of(value.Record.Modules.Status)}] {value.Record.Modules.Detail}");
    }

    partial void OnSelectedCandidateChanged(CandidateRow? value) =>
        CandidateDetail = value?.Detail ?? "Select an application to see the evidence behind its classification.";

    partial void OnSelectedBinaryChanged(BinaryRow? value) => BinaryDetail = value is null ? "" : DescribeBinary(value.Report);

    // ---------------- consent and elevation ----------------
    [RelayCommand]
    private void GrantConsent()
    {
        _services.Store.RecordConsent(Elevation.CurrentUser());
        ConsentGiven = true;
        RefreshAudit();
        StartDiscoveryCommand.NotifyCanExecuteChanged();
    }

    [RelayCommand]
    private void DeclineConsent() => System.Windows.Application.Current.Shutdown();

    [RelayCommand]
    private void RevokeConsent()
    {
        _services.Store.RevokeConsent();
        ConsentGiven = false;
        RefreshAudit();
    }

    [RelayCommand]
    private void RestartElevated()
    {
        try
        {
            string exe = Environment.ProcessPath ?? "";
            Process.Start(new ProcessStartInfo(exe) { UseShellExecute = true, Verb = "runas" });
            _services.Store.Record("elevation.requested", "The owner chose to restart the analyzer as administrator.");
            System.Windows.Application.Current.Shutdown();
        }
        catch (System.ComponentModel.Win32Exception)
        {
            Status = "Administrator rights were not granted. The analyzer keeps running without them.";
        }
    }

    // ---------------- auto-run ----------------
    private bool CanAutoRun() => !IsBusy;

    /// <summary>
    /// The same end-to-end run as the installed .cmd: fires Run-Rob-Run-Analyzer-Auto.cmd
    /// next to the exe, which self-elevates and shows console progress with a DONE box.
    /// If the .cmd is missing (a portable copy), restarts the exe elevated with --auto
    /// instead. The window stays usable while the auto-run works.
    /// </summary>
    [RelayCommand(CanExecute = nameof(CanAutoRun))]
    private void AutoRun()
    {
        string exePath = Environment.ProcessPath ?? "";
        string? dir = Path.GetDirectoryName(exePath);
        string cmd = dir is null ? "" : Path.Combine(dir, "Run-Rob-Run-Analyzer-Auto.cmd");
        try
        {
            if (File.Exists(cmd))
                Process.Start(new ProcessStartInfo(cmd) { UseShellExecute = true, WorkingDirectory = dir });
            else
                Process.Start(new ProcessStartInfo(exePath, "--auto --seconds 600") { UseShellExecute = true, Verb = "runas", WorkingDirectory = dir });
            _services.Store.Record("auto.button", "Owner started an auto-run from the window.");
            Status = "Auto-run started — watch the console window. The report ZIP lands in Documents\\RobRunAnalyzer\\Reports.";
        }
        catch (System.ComponentModel.Win32Exception)
        {
            Status = "The auto-run did not start. Use the \"Rob Run Analyzer - auto-run\" Start Menu entry instead.";
        }
    }

    // ---------------- discovery ----------------
    private bool CanStartDiscovery() => !IsBusy && ConsentGiven;

    [RelayCommand(CanExecute = nameof(CanStartDiscovery))]
    private async Task StartDiscovery()
    {
        Begin("Discovery");
        _services.Store.Record("discovery.start", "Owner started discovery.");
        try
        {
            var progress = new Progress<ProgressUpdate>(OnProgress);
            CancellationToken ct = _cts!.Token;
            var options = AppServices.DiscoveryOptions(_settings, _ownerConfirmedGamePath);
            DiscoveryResult result = await Task.Run(() => _services.Discovery.Run(options, progress, ct), ct);

            // Earlier rejections are remembered; approvals are always asked for again.
            Dictionary<string, OwnerDecision> saved = _services.Store.LoadDecisions();
            foreach (Candidate c in result.Candidates)
                if (saved.TryGetValue(c.Id, out OwnerDecision d) && d == OwnerDecision.Rejected) c.Decision = OwnerDecision.Rejected;

            _discovery = result;
            _analysis = null;
            ShowDiscovery(result);
            _services.Store.Record("discovery.finish", $"{result.Processes.Count} processes; game {(result.Game.Confirmed is null ? "not confirmed" : "confirmed: " + result.Game.Confirmed.Process.Name)}; {result.Candidates.Count(c => c.Classification == Classification.PotentiallyRelated)} potentially related.");
            Status = result.Game.Confirmed is null
                ? "Discovery finished. The game was not confirmed: start Rob Run and run discovery again, or select its process and click \"Confirm selected process as the game\"."
                : "Discovery finished. Review the applications on the Application Inventory page and approve the ones to analyse.";
            SelectedTab = result.Game.Confirmed is null ? 1 : 2;
        }
        catch (OperationCanceledException)
        {
            Status = "Discovery was stopped. No results were kept from the stopped run.";
            _services.Store.Record("discovery.stopped", "Stopped by the owner.");
        }
        catch (Exception ex)
        {
            _services.Log.Error("discovery", "Discovery failed", ex);
            _services.Store.Record("discovery.failed", ex.Message);
            Status = "Discovery failed: " + ex.Message;
        }
        finally { End(); }
    }

    private bool CanConfirmGame() => !IsBusy && ConsentGiven && SelectedProcess?.Record.ExecutablePath.Value is not null;

    [RelayCommand(CanExecute = nameof(CanConfirmGame))]
    private async Task ConfirmGame()
    {
        _ownerConfirmedGamePath = SelectedProcess!.Record.ExecutablePath.Value;
        _services.Store.Record("game.owner-confirmed", $"Owner confirmed {SelectedProcess.Name} ({_ownerConfirmedGamePath}) as the game.");
        await StartDiscovery();
    }

    private void ShowDiscovery(DiscoveryResult result)
    {
        _allProcesses = result.Processes.Select(p => new ProcessRow(
            p.Pid, p.ParentPid, p.Name,
            p.ExecutablePath.Value ?? $"[{StatusText.Of(p.ExecutablePath.Status)}]",
            p.CommandLine.Value ?? $"[{StatusText.Of(p.CommandLine.Status)}]",
            p.StartTimeUtc?.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") ?? "",
            p.Architecture,
            p.File?.Size is { } size ? FormatSize(size) : "",
            p.File?.Sha256.Value ?? (p.File is null ? "" : $"[{StatusText.Of(p.File.Sha256.Status)}]"),
            p.File?.Signature.State.ToString() ?? "",
            p.File?.Signature.Publisher ?? p.File?.CompanyName ?? "",
            p.File?.FileVersion ?? "",
            p.File?.ProductName ?? "",
            p.Modules.Value is { } m ? m.Count.ToString() : $"[{StatusText.Of(p.Modules.Status)}]",
            p)).OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).ToList();
        ApplyProcessFilter();
        FillCandidates();

        GameAssessment? game = result.Game.Confirmed;
        GameSummary = game is null
            ? "Game not confirmed. " + result.Game.Explanation
            : $"Game confirmed: {game.Process.Name} (PID {game.Process.Pid}). {game.Explanation}";
        var sb = new StringBuilder();
        sb.AppendLine(result.Game.Explanation).AppendLine();
        foreach (GameAssessment a in result.Game.Assessments.Take(15))
        {
            sb.AppendLine($"{a.Process.Name} (PID {a.Process.Pid}) - {(a.Confirmed ? "CONFIRMED" : "not confirmed")}");
            sb.AppendLine("  " + a.Explanation);
            foreach (GameIndicator i in a.Indicators) sb.AppendLine($"    [{i.Group}] {i.Summary}");
            sb.AppendLine();
        }
        GameDetail = sb.ToString();
        CountsSummary = $"{result.Processes.Count} processes examined · {result.Candidates.Count(c => c.Classification == Classification.PotentiallyRelated)} potentially related · {result.Candidates.Count(c => c.Classification == Classification.Unknown)} unknown · {result.Candidates.Count(c => c.Classification == Classification.Unrelated)} unrelated";
        AnalysisSummary = "No analysis has been run for this discovery.";
        Files.Clear(); Events.Clear(); Binaries.Clear(); RecoveryRows.Clear();
        ShowLimitations(AnalysisEngine.NewSession(result));
        StartAnalysisCommand.NotifyCanExecuteChanged();
        ExportReportCommand.NotifyCanExecuteChanged();
        ExportZipCommand.NotifyCanExecuteChanged();
    }

    private void ApplyProcessFilter()
    {
        Processes.Clear();
        string f = ProcessFilter.Trim();
        foreach (ProcessRow row in _allProcesses)
            if (f.Length == 0 || row.Name.Contains(f, StringComparison.OrdinalIgnoreCase) || row.Path.Contains(f, StringComparison.OrdinalIgnoreCase) || row.Pid.ToString() == f || row.Publisher.Contains(f, StringComparison.OrdinalIgnoreCase))
                Processes.Add(row);
    }

    private void FillCandidates()
    {
        Candidates.Clear();
        if (_discovery is null) return;
        foreach (Candidate c in _discovery.Candidates)
            if (ShowUnrelated || c.Classification != Classification.Unrelated)
                Candidates.Add(new CandidateRow(c));
    }

    // ---------------- owner decisions ----------------
    private bool CanDecide() => !IsBusy && SelectedCandidate is { CanDecide: true };

    [RelayCommand(CanExecute = nameof(CanDecide))] private void Approve() => Decide(OwnerDecision.Approved);
    [RelayCommand(CanExecute = nameof(CanDecide))] private void Reject() => Decide(OwnerDecision.Rejected);
    [RelayCommand(CanExecute = nameof(CanDecide))] private void Unclassify() => Decide(OwnerDecision.Unclassified);

    private void Decide(OwnerDecision decision)
    {
        if (SelectedCandidate is null) return;
        SelectedCandidate.Candidate.Decision = decision;
        SelectedCandidate.Decision = decision.ToString();
        _services.Store.SaveDecision(SelectedCandidate.Candidate, decision);
        StartAnalysisCommand.NotifyCanExecuteChanged();
        Status = decision switch
        {
            OwnerDecision.Approved => $"{SelectedCandidate.Name} approved for deeper analysis. Click Start Analysis when ready.",
            OwnerDecision.Rejected => $"{SelectedCandidate.Name} rejected. It will not be analysed.",
            _ => $"{SelectedCandidate.Name} left unclassified. It will not be analysed.",
        };
        RefreshAudit();
    }

    // ---------------- analysis ----------------
    private bool CanStartAnalysis() => !IsBusy && ConsentGiven && _discovery is not null && _discovery.Candidates.Any(c => c.Decision == OwnerDecision.Approved && c.Classification != Classification.ConfirmedGame);

    [RelayCommand(CanExecute = nameof(CanStartAnalysis))]
    private Task StartAnalysis() => RunAnalysis(AnalysisEngine.NewSession(_discovery!));

    private bool CanResume() => !IsBusy && ConsentGiven && HasInterruptedSession;

    [RelayCommand(CanExecute = nameof(CanResume))]
    private async Task ResumeSession()
    {
        AnalysisResult? state = _interruptedSessionId is null ? null : _services.Store.LoadSession(_interruptedSessionId);
        HasInterruptedSession = false;
        if (state is null) { Status = "The interrupted analysis could not be loaded."; return; }
        _discovery = state.Discovery;
        ShowDiscovery(state.Discovery);
        _services.Store.Record("analysis.resume", $"Session {state.SessionId} resumed after stage {state.CompletedStages.LastOrDefault() ?? "none"}.");
        await RunAnalysis(state);
    }

    [RelayCommand]
    private void DiscardSession()
    {
        if (_interruptedSessionId is not null)
        {
            _services.Store.MarkSession(_interruptedSessionId, "discarded");
            _services.Store.Record("analysis.discarded", $"Interrupted session {_interruptedSessionId} discarded by the owner.");
        }
        HasInterruptedSession = false;
    }

    private async Task RunAnalysis(AnalysisResult state)
    {
        Begin("Analysis");
        Events.Clear();
        SelectedTab = 3;
        try
        {
            var progress = new Progress<ProgressUpdate>(OnProgress);
            var live = new Progress<RuntimeEvent>(e => { if (Events.Count < 3000) Events.Add(ToRow(e)); });
            AnalysisOptions options = AppServices.AnalysisOptions(_settings);
            RuntimeSummary = $"Monitoring for {options.MonitoringDuration.TotalSeconds:0} seconds ({(IsElevated && options.PreferEtw ? "Windows event tracing" : "polling")})…";
            CancellationToken ct = _cts!.Token;
            AnalysisResult result = await Task.Run(() => _services.Analysis.RunAsync(state, options, progress, live, ct));
            _analysis = result;
            ShowAnalysis(result);
            Status = result.Cancelled
                ? "Analysis stopped. Results from the finished stages are kept; you can still export a report."
                : "Analysis finished. Click Export Report to write the report folder.";
            SelectedTab = 0;
        }
        catch (InvalidOperationException ex)
        {
            Status = ex.Message;
        }
        catch (Exception ex)
        {
            _services.Log.Error("analysis", "Analysis failed", ex);
            Status = "Analysis failed: " + ex.Message;
        }
        finally
        {
            End();
            _services.Store.PruneSessions();
            RefreshAudit();
        }
    }

    private bool CanStop() => IsBusy;

    [RelayCommand(CanExecute = nameof(CanStop))]
    private void StopAnalysis()
    {
        _cts?.Cancel();
        Status = "Stopping… finished results are being kept.";
    }

    private void ShowAnalysis(AnalysisResult r)
    {
        Files.Clear();
        foreach (ApplicationInventory inv in r.Inventories)
            foreach (InventoryFile f in inv.Files)
                Files.Add(new FileRow(inv.DisplayName, f.RelativePath, f.Category, FormatSize(f.File.Size ?? 0), f.File.LastWriteUtc?.ToLocalTime().ToString("yyyy-MM-dd HH:mm") ?? "",
                    f.File.Architecture ?? "", f.File.ProductVersion ?? f.File.FileVersion ?? "", f.File.FileDescription ?? "",
                    f.File.Signature.State + (f.File.Signature.Publisher is { } p ? " - " + p : ""), f.File.Sha256.Value ?? $"[{StatusText.Of(f.File.Sha256.Status)}]",
                    StatusText.Of(f.File.Status) + (f.DuplicateOf is null ? "" : " (duplicate)")));
        InventorySummary = r.Inventories.Count == 0
            ? "The inventory stage did not run."
            : string.Join("\n", r.Inventories.Select(i => $"{i.DisplayName}: {StatusText.Of(i.Status)} - {i.Files.Count} files in {i.Roots.Count} folder(s), {i.Errors.Count} read errors. {(i.Integrity?.Detail ?? "Integrity re-check not run.")}"));

        Binaries.Clear();
        foreach (BinaryReport b in r.Binaries)
            Binaries.Add(new BinaryRow(Path.GetFileName(b.Path), b.PrimaryKind.ToString(), b.Architecture, string.Join("; ", b.Compiler.Concat(b.Runtime)), StatusText.Of(b.Status), b));
        if (r.GameBinary is { } game)
            Binaries.Add(new BinaryRow(Path.GetFileName(game.Path) + "  (the game, analysed separately)", game.PrimaryKind.ToString(), game.Architecture, string.Join("; ", game.Compiler.Concat(game.Runtime)), StatusText.Of(game.Status), game));
        BinaryDetail = Binaries.Count == 0 ? "The binary analysis stage did not run." : "Select a file to see its details.";

        RecoveryRows.Clear();
        var summary = new StringBuilder();
        foreach (RecoveryResult rec in r.Recovery)
        {
            summary.AppendLine($"{rec.DisplayName}: {rec.Explanation}").AppendLine();
            foreach (BinaryRecovery b in rec.Binaries)
                RecoveryRows.Add(new RecoveryRow(rec.DisplayName, Path.GetFileName(b.Path), b.Method, StatusText.Of(b.Status), (b.Detail + " " + string.Join(" ", b.Notes)).Trim(), b.OutputDirectory));
        }
        RecoverySummary = r.Recovery.Count == 0 ? "The source recovery stage did not run." : summary.ToString().TrimEnd();

        Events.Clear();
        if (r.Runtime is { } rt)
        {
            foreach (RuntimeEvent e in rt.Events.Take(3000)) Events.Add(ToRow(e));
            RuntimeSummary = $"{StatusText.Of(rt.Status)} - mode: {rt.Mode}. {rt.Detail} {rt.Events.Count} event(s){(rt.StoppedEarly ? ", stopped early" : "")}.";
        }
        else RuntimeSummary = "Run-time diagnostics did not run.";

        AnalysisSummary = $"Stages completed: {(r.CompletedStages.Count == 0 ? "none" : string.Join(", ", r.CompletedStages))}." + (r.Cancelled ? " The analysis was stopped before it finished." : "");
        ShowLimitations(r);
    }

    private void ShowLimitations(AnalysisResult r)
    {
        Limitations.Clear();
        foreach (Limitation l in ReportWriter.AllLimitations(r)) Limitations.Add(new LimitationRow(l.Area, StatusText.Of(l.Status), l.Detail));
    }

    private static EventRow ToRow(RuntimeEvent e) => new(e.TimeUtc.ToLocalTime().ToString("HH:mm:ss.fff"), e.Kind.ToString(), e.Pid, e.ProcessName, e.Subject, e.Detail, e.Source);

    // ---------------- reports ----------------
    private bool CanExport() => !IsBusy && _discovery is not null;

    [RelayCommand(CanExecute = nameof(CanExport))]
    private Task ExportReport() => Export(zip: false);

    [RelayCommand(CanExecute = nameof(CanExport))]
    private Task ExportZip() => Export(zip: true);

    private async Task Export(bool zip)
    {
        Begin("Report");
        try
        {
            AnalysisResult result = _analysis ?? AnalysisEngine.NewSession(_discovery!);
            string root = AppServices.ReportsDirectory(_settings);
            _services.Store.Record("report.export", $"Report export started ({(zip ? "folder and ZIP" : "folder")}) to {root}.");
            List<AuditEntry> audit = _services.Store.ReadAudit();
            CancellationToken ct = _cts!.Token;
            ReportOutput output = await Task.Run(() => _services.Reports.Write(result, root, audit, null, ct), ct);
            string shown = output.Directory;
            if (zip) shown = await Task.Run(() => ReportWriter.ExportZip(output.Directory), ct);
            LastReportPath = shown;
            Status = (zip ? "Report folder and ZIP archive written: " : "Report written: ") + shown;
            RefreshReports();
            SelectedTab = 6;
        }
        catch (OperationCanceledException) { Status = "Report export was stopped."; }
        catch (Exception ex)
        {
            _services.Log.Error("report", "Report export failed", ex);
            Status = "Report export failed: " + ex.Message;
        }
        finally { End(); RefreshAudit(); }
    }

    [RelayCommand]
    private void OpenReportsFolder() => OpenInExplorer(AppServices.ReportsDirectory(_settings));

    [RelayCommand]
    private void OpenReport(ReportRow? row)
    {
        if (row is null) return;
        string summary = Path.Combine(row.Path, "summary.html");
        OpenInExplorer(File.Exists(summary) ? summary : row.Path);
    }

    [RelayCommand]
    private void OpenRecoveryOutput(RecoveryRow? row)
    {
        if (row?.Output is { } output && Directory.Exists(output)) OpenInExplorer(output);
    }

    /// <summary>Opens a folder or a report file the analyzer itself wrote. Never used for discovered programs.</summary>
    private void OpenInExplorer(string path)
    {
        try
        {
            if (!File.Exists(path)) Directory.CreateDirectory(path);
            Process.Start(new ProcessStartInfo("explorer.exe") { ArgumentList = { path }, UseShellExecute = false });
        }
        catch (Exception ex) { Status = "Could not open " + path + ": " + ex.Message; }
    }

    private void RefreshReports()
    {
        ReportFolders.Clear();
        string root = AppServices.ReportsDirectory(_settings);
        try
        {
            if (!Directory.Exists(root)) return;
            foreach (string dir in Directory.GetDirectories(root).OrderByDescending(d => d).Take(50))
                ReportFolders.Add(new ReportRow(Path.GetFileName(dir), dir));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
    }

    // ---------------- settings ----------------
    private void LoadSettingsFields()
    {
        GameNames = string.Join(", ", _settings.GameNameHints);
        MonitoringSeconds = _settings.MonitoringSeconds.ToString();
        ReferenceScan = _settings.ReferenceScan;
        UseEtw = _settings.UseEtwWhenElevated;
        RunDie = _settings.RunDetectItEasy;
        RunNative = _settings.RunNativeReconstruction;
        MaxNativeBinaries = _settings.MaxNativeBinaries.ToString();
        GhidraMinutes = _settings.GhidraTimeoutMinutes.ToString();
        ReportsDirectory = AppServices.ReportsDirectory(_settings);
    }

    [RelayCommand]
    private void SaveSettings()
    {
        var names = GameNames.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).ToList();
        if (names.Count == 0 || names.Any(n => TextUtil.Normalize(n).Length < 3))
        {
            SettingsMessage = "Enter at least one game name of three or more letters.";
            return;
        }
        if (!int.TryParse(MonitoringSeconds, out int seconds) || seconds is < 10 or > 3600)
        {
            SettingsMessage = "Monitoring time must be between 10 and 3600 seconds.";
            return;
        }
        if (!int.TryParse(MaxNativeBinaries, out int natives) || natives is < 0 or > 20 || !int.TryParse(GhidraMinutes, out int minutes) || minutes is < 5 or > 240)
        {
            SettingsMessage = "Native files must be 0-20 and the Ghidra time limit 5-240 minutes.";
            return;
        }
        _settings = _settings with
        {
            GameNameHints = names, MonitoringSeconds = seconds, ReferenceScan = ReferenceScan, UseEtwWhenElevated = UseEtw,
            RunDetectItEasy = RunDie, RunNativeReconstruction = RunNative, MaxNativeBinaries = natives, GhidraTimeoutMinutes = minutes,
            ReportsDirectory = string.IsNullOrWhiteSpace(ReportsDirectory) || ReportsDirectory == WindowsPaths.DefaultReports ? null : ReportsDirectory.Trim(),
        };
        _services.Store.SaveSettings(_settings);
        _services.Store.Record("settings.saved", "Settings changed by the owner.");
        SettingsMessage = "Settings saved.";
        RefreshReports();
        RefreshAudit();
    }

    private void RefreshToolStatus()
    {
        ToolLocator t = _services.Tools;
        ToolStatus =
            $"ILSpy decompiler engine: built in ({ManagedDecompiler.ToolName})\n" +
            $"Ghidra: {(t.GhidraAvailable ? "found - " + t.GhidraHome : "NOT AVAILABLE - " + t.GhidraUnavailableReason + " Native pseudocode will be reported as unavailable.")}\n" +
            $"Detect It Easy: {(t.DieConsole is not null ? "found - " + t.DieConsole : "NOT AVAILABLE - not found in " + t.ToolsDirectory + ". Its results will be reported as unavailable.")}\n" +
            $"Data folder: {WindowsPaths.DataRoot}\nLog file: {_services.Log.FilePath}";
    }

    private void RefreshAudit()
    {
        AuditLines.Clear();
        foreach (AuditEntry a in _services.Store.ReadAudit(300))
            AuditLines.Add($"{a.TimeUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}  {a.Action}  {a.Detail}");
    }

    // ---------------- helpers ----------------
    private void Begin(string stage)
    {
        _cts?.Dispose();
        _cts = new CancellationTokenSource();
        IsBusy = true;
        IsIndeterminate = true;
        ProgressValue = 0;
        Stage = stage;
    }

    private void End()
    {
        IsBusy = false;
        IsIndeterminate = false;
        ProgressValue = 0;
        Stage = "Idle";
    }

    private void OnProgress(ProgressUpdate update)
    {
        Stage = update.Stage;
        Status = update.Message;
        if (update.Fraction is { } fraction)
        {
            IsIndeterminate = false;
            ProgressValue = Math.Clamp(fraction, 0, 1) * 100;
        }
        else IsIndeterminate = true;
    }

    private static string FormatSize(long bytes) => bytes switch
    {
        >= 1L << 30 => $"{bytes / (double)(1L << 30):0.0} GB",
        >= 1L << 20 => $"{bytes / (double)(1L << 20):0.0} MB",
        >= 1L << 10 => $"{bytes / (double)(1L << 10):0.0} KB",
        _ => $"{bytes} B",
    };

    private static string DescribeBinary(BinaryReport b)
    {
        var sb = new StringBuilder();
        sb.AppendLine(b.Path).AppendLine($"Status: {StatusText.Of(b.Status)} {b.StatusDetail}").AppendLine();
        sb.AppendLine($"Format: {b.Format}   Architecture: {b.Architecture}   Subsystem: {b.Subsystem}");
        sb.AppendLine($"SHA-256: {b.Sha256}");
        sb.AppendLine($"Linker: {b.LinkerVersion}   Link time (UTC): {b.LinkTimestampUtc?.ToString("u") ?? "not reported"}").AppendLine();
        sb.AppendLine("Identification");
        foreach (KindFinding k in b.Kinds) sb.AppendLine($"  {k.Kind}: {k.Evidence}");
        sb.AppendLine().AppendLine("Compiler / toolchain: " + (b.Compiler.Count == 0 ? "not identified" : string.Join("; ", b.Compiler)));
        sb.AppendLine("Runtime: " + (b.Runtime.Count == 0 ? "not identified" : string.Join("; ", b.Runtime)));
        if (b.Frameworks.Count > 0) sb.AppendLine("Libraries and frameworks: " + string.Join("; ", b.Frameworks));
        if (b.ProtectionHints.Count > 0) sb.AppendLine("Packing / protection indicators: " + string.Join(" ", b.ProtectionHints));
        sb.AppendLine().AppendLine(b.Debug.HasDebugDirectory ? $"Debug data: PDB reference {b.Debug.PdbPath ?? "none"}; PDB beside the file: {(b.Debug.PdbFoundBesideBinary ? "yes" : "no")}" : "Debug data: none");
        if (b.Managed is { } m)
        {
            sb.AppendLine().AppendLine($".NET assembly {m.AssemblyName} {m.AssemblyVersion} ({m.TargetFramework ?? "framework not stated"}): {m.TypeCount} types, {m.MethodCount} methods");
            sb.AppendLine("  Namespaces: " + string.Join(", ", m.Namespaces.Take(40)));
            sb.AppendLine("  References: " + string.Join("; ", m.References));
            if (m.PInvokeModules.Count > 0) sb.AppendLine("  P/Invoke into: " + string.Join(", ", m.PInvokeModules));
        }
        sb.AppendLine().AppendLine($"Imports ({b.Imports.Count} libraries)");
        foreach (ImportedLibrary i in b.Imports)
            sb.AppendLine($"  {i.Name}{(i.DelayLoaded ? " (delay-loaded)" : "")}: {string.Join(", ", i.Functions.Take(40))}{(i.Functions.Count > 40 ? $" … (+{i.Functions.Count - 40})" : "")}");
        sb.AppendLine().AppendLine($"Exports ({b.Exports.Count}): {string.Join(", ", b.Exports.Take(60))}");
        sb.AppendLine().AppendLine("Sections");
        foreach (SectionInfo s in b.Sections) sb.AppendLine($"  {s.Name,-10} raw {s.RawSize,10}  entropy {s.Entropy:0.00}  {s.Characteristics}");
        if (b.Resources.Count > 0) sb.AppendLine().AppendLine("Embedded resources: " + string.Join("; ", b.Resources));
        foreach (ExternalToolResult tool in b.ExternalTools)
            sb.AppendLine().AppendLine($"{tool.Tool}: {StatusText.Of(tool.Status)} {(tool.Status == CollectionStatus.Success ? string.Join("; ", DieRunner.Summarize(tool.Output)) : tool.Detail)}");
        if (b.Limitations.Count > 0) sb.AppendLine().AppendLine("Limitations: " + string.Join(" ", b.Limitations));
        return sb.ToString();
    }
}

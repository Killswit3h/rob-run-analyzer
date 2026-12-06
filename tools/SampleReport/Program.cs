using RobRunAnalyzer.Core.Analysis;
using RobRunAnalyzer.Core.Binary;
using RobRunAnalyzer.Core.Discovery;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Inventory;
using RobRunAnalyzer.Core.Models;
using RobRunAnalyzer.Core.Recovery;
using RobRunAnalyzer.Core.Reporting;
using RobRunAnalyzer.Core.Storage;
using RobRunAnalyzer.Fixtures;

// Builds the sample report from SYNTHETIC data. The files are generated test programs and the process list is
// scripted; the real discovery, inventory, binary analysis, decompiler and report code then run over them.
// Usage: SampleReport <output-folder> [<synthetic-machine-folder>]

if (args.Length < 1)
{
    Console.Error.WriteLine("Usage: SampleReport <output-folder> [<synthetic-machine-folder>]");
    return 2;
}

string output = Path.GetFullPath(args[0]);
string work = Path.Combine(Path.GetTempPath(), "rra-sample-" + Guid.NewGuid().ToString("N"));
string machine = args.Length > 1 ? Path.GetFullPath(args[1]) : Path.Combine(work, "SyntheticPC");
if (Directory.Exists(machine)) Directory.Delete(machine, recursive: true);
Directory.CreateDirectory(work);

try
{
    SyntheticScenario scenario = SyntheticScenario.Create(machine);
    using var store = new AnalyzerStore(Path.Combine(work, "analyzer.db"));
    store.RecordConsent("synthetic-owner");

    DiscoveryResult discovery = scenario.Engine().Run(new DiscoveryOptions(), null, CancellationToken.None) with { SyntheticData = true };
    Candidate helper = discovery.Candidates.Single(c => c.Pid == SyntheticScenario.HelperPid);
    helper.Decision = OwnerDecision.Approved;
    store.SaveDecision(helper, OwnerDecision.Approved);
    Candidate notes = discovery.Candidates.Single(c => c.Pid == SyntheticScenario.SuspiciousPid);
    notes.Decision = OwnerDecision.Rejected;
    store.SaveDecision(notes, OwnerDecision.Rejected);

    // No external tools are used for the sample, so their sections honestly say "data unavailable".
    var tools = new ToolLocator(Path.Combine(work, "no-tools"));
    var engine = new AnalysisEngine(
        new InventoryService(new FileIdentityReader(new NoSignatureVerifier()), NullLog.Instance),
        new PeAnalyzer(), new DieRunner(tools, NullLog.Instance),
        new SourceRecoveryService(new ManagedDecompiler(NullLog.Instance), new GhidraRunner(tools, NullLog.Instance), NullLog.Instance),
        new ScriptedRuntimeMonitor(scenario.ScriptedEvents), store, NullLog.Instance);
    var options = new AnalysisOptions { RecoveryOutputRoot = Path.Combine(work, "recovered"), MonitoringDuration = TimeSpan.FromSeconds(1) };

    AnalysisResult result = await engine.RunAsync(AnalysisEngine.NewSession(discovery), options, null, null, CancellationToken.None);
    ReportOutput report = new ReportWriter(NullLog.Instance).Write(result, Path.Combine(work, "reports"), store.ReadAudit());

    var missing = ReportWriter.RequiredFiles.Where(f => !File.Exists(Path.Combine(report.Directory, f))).ToList();
    if (missing.Count > 0)
    {
        Console.Error.WriteLine("Sample report is incomplete. Missing: " + string.Join(", ", missing));
        return 1;
    }
    if (!File.ReadAllText(report.SummaryPath).Contains("SAMPLE REPORT - SYNTHETIC DATA"))
    {
        Console.Error.WriteLine("Sample report does not carry the synthetic-data banner.");
        return 1;
    }

    if (Directory.Exists(output)) Directory.Delete(output, recursive: true);
    CopyDirectory(report.Directory, output);
    Console.WriteLine($"Sample report (synthetic data) written to {output}");
    Console.WriteLine($"Stages completed: {string.Join(", ", result.CompletedStages)}");
    return 0;
}
finally
{
    try { Directory.Delete(work, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
}

static void CopyDirectory(string from, string to)
{
    Directory.CreateDirectory(to);
    foreach (string file in Directory.GetFiles(from)) File.Copy(file, Path.Combine(to, Path.GetFileName(file)), overwrite: true);
    foreach (string dir in Directory.GetDirectories(from)) CopyDirectory(dir, Path.Combine(to, Path.GetFileName(dir)));
}

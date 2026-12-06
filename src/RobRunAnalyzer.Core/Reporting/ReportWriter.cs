using System.IO.Compression;
using System.Text;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;
using RobRunAnalyzer.Core.Recovery;
using RobRunAnalyzer.Core.Storage;

namespace RobRunAnalyzer.Core.Reporting;

public sealed record ReportOutput(string Directory, List<string> Files, string SummaryPath);

/// <summary>Writes the timestamped report folder. Every file is produced from collected data; nothing is filled in.</summary>
public sealed class ReportWriter(IAppLog log)
{
    public static readonly string[] RequiredFiles =
    [
        "summary.html", "system-info.json", "processes.json", "process-tree.json", "application-discovery.json",
        "modules.csv", "files.csv", "network.csv", "hashes.csv", "runtime-events.json", "binary-analysis.json",
        "compiler-information.json", "dependencies.json", "symbols-inventory.json", "decompilation-report.html", "findings.json",
    ];

    public ReportOutput Write(AnalysisResult result, string reportsRoot, IReadOnlyList<AuditEntry> audit, DateTime? nowLocal = null, CancellationToken ct = default)
    {
        string stamp = (nowLocal ?? DateTime.Now).ToString("yyyy-MM-dd_HH-mm-ss");
        string directory = Path.Combine(reportsRoot, stamp);
        for (int n = 2; Directory.Exists(directory); n++) directory = Path.Combine(reportsRoot, $"{stamp}_{n}");
        Directory.CreateDirectory(directory);
        var written = new List<string>();

        void Text(string name, string content)
        {
            ct.ThrowIfCancellationRequested();
            File.WriteAllText(Path.Combine(directory, name), content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            written.Add(name);
        }
        void JsonFile<T>(string name, T value) => Text(name, Json.Serialize(value));

        DiscoveryResult d = result.Discovery;
        var approved = d.Candidates.Where(c => result.ApprovedCandidateIds.Contains(c.Id) && c.Decision == OwnerDecision.Approved).ToList();

        JsonFile("system-info.json", new { synthetic = d.SyntheticData, system = d.System, discoveryStartedUtc = d.StartedUtc, discoveryFinishedUtc = d.FinishedUtc, analysisSession = result.SessionId, analysisStartedUtc = result.StartedUtc, analysisFinishedUtc = result.FinishedUtc, completedStages = result.CompletedStages, stopped = result.Cancelled });
        JsonFile("processes.json", d.Processes);
        JsonFile("process-tree.json", d.ProcessTree);
        JsonFile("application-discovery.json", new { game = d.Game, candidates = d.Candidates, installedApplications = d.InstalledApps, limitations = d.Limitations });

        // modules.csv
        var modules = new Csv("pid", "process", "module_name", "module_path", "status");
        foreach (ProcessRecord p in d.Processes)
        {
            if (p.Modules.Value is { } list)
                foreach (ModuleRecord m in list) modules.Row(p.Pid, p.Name, m.Name, m.Path, "Success");
            else modules.Row(p.Pid, p.Name, "", "", p.Modules.Status + (p.Modules.Detail is null ? "" : ": " + p.Modules.Detail));
        }
        Text("modules.csv", modules.ToString());

        // files.csv
        var files = new Csv("application", "root", "relative_path", "full_path", "filename", "extension", "category", "size_bytes", "last_modified_utc", "sha256", "signature", "publisher", "file_description", "product_version", "architecture", "duplicate_of", "status");
        foreach (ApplicationInventory inv in result.Inventories)
            foreach (InventoryFile f in inv.Files)
                files.Row(inv.DisplayName, f.Root, f.RelativePath, f.File.Path, Path.GetFileName(f.File.Path), f.Extension, f.Category, f.File.Size, f.File.LastWriteUtc?.ToString("u"),
                    f.File.Sha256.Value ?? f.File.Sha256.Status.ToString(), f.File.Signature.State, f.File.Signature.Publisher ?? f.File.CompanyName, f.File.FileDescription, f.File.ProductVersion, f.File.Architecture, f.DuplicateOf,
                    f.File.Status + (f.File.StatusDetail is null ? "" : ": " + f.File.StatusDetail));
        Text("files.csv", files.ToString());

        // hashes.csv - every hash taken, from processes and inventories
        var hashes = new Csv("sha256", "path", "size_bytes", "source", "verified_unchanged_at_end");
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (ProcessRecord p in d.Processes)
            if (p.File?.Sha256.Value is { } h && seen.Add(p.File.Path)) hashes.Row(h, p.File.Path, p.File.Size, "running process executable", "");
        foreach (ApplicationInventory inv in result.Inventories)
            foreach (InventoryFile f in inv.Files)
                if (f.File.Sha256.Value is { } h)
                {
                    string verified = inv.Integrity is null ? "not checked" : inv.Integrity.Changed.Contains(f.File.Path) ? "CHANGED" : inv.Integrity.Missing.Contains(f.File.Path) ? "MISSING" : "yes";
                    if (seen.Add(f.File.Path)) hashes.Row(h, f.File.Path, f.File.Size, "inventory: " + inv.DisplayName, verified);
                }
        Text("hashes.csv", hashes.ToString());

        // network.csv and runtime-events.json
        var network = new Csv("time_utc", "kind", "pid", "process", "endpoint_or_name", "detail", "source");
        List<RuntimeEvent> events = result.Runtime?.Events ?? [];
        foreach (RuntimeEvent e in events.Where(e => e.Kind is RuntimeEventKind.NetworkConnection or RuntimeEventKind.DnsQuery))
            network.Row(e.TimeUtc.ToString("o"), e.Kind, e.Pid, e.ProcessName, e.Subject, e.Detail, e.Source);
        Text("network.csv", network.ToString());
        JsonFile("runtime-events.json", new
        {
            status = result.Runtime?.Status.ToString() ?? "NotRun",
            detail = result.Runtime?.Detail ?? "Run-time monitoring was not run for this report.",
            mode = result.Runtime?.Mode,
            startedUtc = result.Runtime?.StartedUtc,
            finishedUtc = result.Runtime?.FinishedUtc,
            stoppedEarly = result.Runtime?.StoppedEarly ?? false,
            limitations = result.Runtime?.Limitations ?? [],
            events,
        });

        JsonFile("binary-analysis.json", new { applications = result.Binaries, game = result.GameBinary });
        JsonFile("compiler-information.json", result.Binaries.Append(result.GameBinary).Where(b => b is not null).Select(b => new
        {
            b!.Path, b.Status, b.Format, b.Architecture, kind = b.PrimaryKind, kindEvidence = b.Kinds, b.Compiler, b.Runtime, b.LinkerVersion, b.LinkTimestampUtc,
            b.Frameworks, b.ProtectionHints, targetFramework = b.Managed?.TargetFramework,
            detectItEasy = b.ExternalTools.Where(t => t.Tool == "Detect It Easy").Select(t => new { t.Status, t.Detail, detections = DieRunner.Summarize(t.Output) }).FirstOrDefault(),
        }));
        JsonFile("dependencies.json", result.Binaries.Select(b => new
        {
            b.Path,
            imports = b.Imports,
            exports = new { module = b.ExportModuleName, count = b.Exports.Count, names = b.Exports },
            managedReferences = b.Managed?.References ?? [],
            pinvokeModules = b.Managed?.PInvokeModules ?? [],
            embeddedResources = b.Resources.Concat(b.Managed?.Resources ?? []),
        }));
        JsonFile("symbols-inventory.json", new
        {
            binaries = result.Binaries.Select(b => new { b.Path, b.Debug, b.HasSymbols, exportedNames = b.Exports.Count, managedTypes = b.Managed?.TypeCount, managedMethods = b.Managed?.MethodCount, namespaces = b.Managed?.Namespaces ?? [] }),
            symbolFiles = result.Recovery.SelectMany(r => r.SymbolFiles),
        });

        // Copy reconstructed output into the report so it is self-contained.
        var copied = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (BinaryRecovery r in result.Recovery.SelectMany(x => x.Binaries))
        {
            if (r.OutputDirectory is null || !Directory.Exists(r.OutputDirectory) || copied.ContainsKey(r.OutputDirectory)) continue;
            string relative = Path.Combine("reconstructed", TextUtil.SafeFileName(Path.GetFileName(Path.GetDirectoryName(r.OutputDirectory.TrimEnd(Path.DirectorySeparatorChar)) ?? "app")), Path.GetFileName(r.OutputDirectory.TrimEnd(Path.DirectorySeparatorChar)));
            try
            {
                CopyDirectory(r.OutputDirectory, Path.Combine(directory, relative), ct);
                copied[r.OutputDirectory] = relative.Replace('\\', '/');
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                log.Warn("report", "Could not copy reconstructed output", new { r.OutputDirectory }, ex);
            }
        }

        JsonFile("findings.json", BuildFindings(result, approved));
        Text("decompilation-report.html", HtmlReport.Decompilation(result, copied));
        JsonFile("audit-log.json", audit.OrderBy(a => a.Id));
        Text("summary.html", HtmlReport.Summary(result, approved, audit));

        // Manifest: SHA-256 of every report file, so the report itself can be verified later.
        var manifest = new Csv("sha256", "file", "size_bytes");
        foreach (string file in Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories).OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
        {
            ct.ThrowIfCancellationRequested();
            manifest.Row(Hasher.Sha256(file, ct).Value, Path.GetRelativePath(directory, file).Replace('\\', '/'), new FileInfo(file).Length);
        }
        Text("report-manifest.csv", manifest.ToString());

        log.Info("report", "Report written", new { directory, files = written.Count });
        return new ReportOutput(directory, written, Path.Combine(directory, "summary.html"));
    }

    public static string ExportZip(string reportDirectory, string? zipPath = null)
    {
        zipPath ??= reportDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + ".zip";
        if (File.Exists(zipPath)) File.Delete(zipPath);
        ZipFile.CreateFromDirectory(reportDirectory, zipPath, CompressionLevel.Optimal, includeBaseDirectory: true);
        return zipPath;
    }

    private static void CopyDirectory(string source, string target, CancellationToken ct)
    {
        Directory.CreateDirectory(target);
        foreach (string file in Directory.EnumerateFiles(source))
        {
            ct.ThrowIfCancellationRequested();
            File.Copy(file, Path.Combine(target, Path.GetFileName(file)), overwrite: true);
        }
        foreach (string dir in Directory.EnumerateDirectories(source))
            CopyDirectory(dir, Path.Combine(target, Path.GetFileName(dir)), ct);
    }

    private static object BuildFindings(AnalysisResult result, List<Candidate> approved)
    {
        DiscoveryResult d = result.Discovery;
        return new
        {
            synthetic = d.SyntheticData,
            note = "Classifications describe a possible relationship to the game. No application is labelled as a cheat by this tool.",
            game = d.Game.Confirmed is null
                ? new { status = "NotConfirmed", explanation = d.Game.Explanation, process = (object?)null }
                : new { status = d.Game.Confirmed.OwnerConfirmed ? "ConfirmedByOwner" : "ConfirmedAutomatically", explanation = d.Game.Confirmed.Explanation, process = (object?)new { d.Game.Confirmed.Process.Pid, d.Game.Confirmed.Process.Name, path = d.Game.Confirmed.Process.ExecutablePath.Value, d.Game.Confirmed.UnityBackend } },
            candidates = d.Candidates.Where(c => c.Classification != Classification.Unrelated).Select(c => new
            {
                c.Id, c.DisplayName, c.Kind, c.ExecutablePath, c.Pid, c.Classification, c.Confidence, c.Explanation, c.Evidence, c.Limitations, ownerDecision = c.Decision,
            }),
            unrelatedCount = d.Candidates.Count(c => c.Classification == Classification.Unrelated),
            analysed = approved.Select(c => new
            {
                c.Id, c.DisplayName,
                inventory = result.Inventories.Where(i => i.CandidateId == c.Id).Select(i => new { i.Status, files = i.Files.Count, errors = i.Errors.Count, i.Truncated, i.Integrity, i.Limitations }).FirstOrDefault(),
                sourceRecovery = result.Recovery.FirstOrDefault(r => r.CandidateId == c.Id),
                indicators = result.Indicators.Where(i => i.CandidateId == c.Id),
            }),
            runtime = result.Runtime is null ? null : new { result.Runtime.Status, result.Runtime.Mode, result.Runtime.Detail, events = result.Runtime.Events.Count, result.Runtime.StoppedEarly, result.Runtime.Limitations },
            limitations = AllLimitations(result),
            completedStages = result.CompletedStages,
            stopped = result.Cancelled,
        };
    }

    public static List<Limitation> AllLimitations(AnalysisResult result)
    {
        var all = new List<Limitation>();
        all.AddRange(result.Discovery.Limitations);
        all.AddRange(result.Limitations);
        foreach (ApplicationInventory inv in result.Inventories)
            all.AddRange(inv.Limitations.Select(l => l with { Area = $"{l.Area} ({inv.DisplayName})" }));
        if (result.Runtime is not null)
        {
            if (result.Runtime.Status != CollectionStatus.Success)
                all.Add(new Limitation("Run-time monitoring", result.Runtime.Status, result.Runtime.Detail));
            all.AddRange(result.Runtime.Limitations);
        }
        foreach (BinaryReport b in result.Binaries)
        {
            if (b.Status != CollectionStatus.Success)
                all.Add(new Limitation("Binary analysis", b.Status, $"{b.Path}: {b.StatusDetail}"));
            foreach (ExternalToolResult tool in b.ExternalTools.Where(t => t.Status != CollectionStatus.Success).Take(1))
                all.Add(new Limitation(tool.Tool, tool.Status, $"{Path.GetFileName(b.Path)}: {tool.Detail}"));
        }
        foreach (BinaryRecovery r in result.Recovery.SelectMany(x => x.Binaries).Where(r => r.Status != CollectionStatus.Success))
            all.Add(new Limitation("Source recovery", r.Status, $"{Path.GetFileName(r.Path)}: {r.Detail}"));
        // The same tool being unavailable for many files is one limitation, not many.
        return all
            .GroupBy(l => (l.Area, l.Status, Key: l.Detail.Contains(": ") && (l.Area is "Detect It Easy") ? l.Detail[(l.Detail.IndexOf(": ", StringComparison.Ordinal) + 2)..] : l.Detail))
            .Select(g => g.Count() == 1 ? g.First() : g.First() with { Detail = $"{g.Key.Key} ({g.Count()} files)" })
            .ToList();
    }
}

/// <summary>Minimal CSV writer with quoting and spreadsheet-formula neutralisation.</summary>
public sealed class Csv
{
    private readonly StringBuilder _sb = new();

    public Csv(params string[] header) => Row(header.Cast<object?>().ToArray());

    public void Row(params object?[] cells)
    {
        for (int i = 0; i < cells.Length; i++)
        {
            if (i > 0) _sb.Append(',');
            _sb.Append(Escape(cells[i]));
        }
        _sb.Append("\r\n");
    }

    public static string Escape(object? cell)
    {
        string value = cell switch
        {
            null => "",
            IFormattable f => f.ToString(null, System.Globalization.CultureInfo.InvariantCulture),
            _ => cell.ToString() ?? "",
        };
        // A cell starting with = + - @ would be run as a formula by spreadsheet programs.
        if (value.Length > 0 && value[0] is '=' or '+' or '-' or '@' && cell is string) value = "'" + value;
        return value.IndexOfAny([',', '"', '\r', '\n']) >= 0 ? "\"" + value.Replace("\"", "\"\"") + "\"" : value;
    }

    public override string ToString() => _sb.ToString();
}

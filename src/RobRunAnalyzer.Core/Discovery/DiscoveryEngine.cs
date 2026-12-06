using RobRunAnalyzer.Core.Binary;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Core.Discovery;

/// <summary>What a static look at one executable showed, used as discovery evidence.</summary>
public sealed record ExecutableReferences(List<string> GameStrings, bool ImportsProcessMemoryApis, CollectionStatus Status, string? Detail);

public interface IExecutableReferenceScanner
{
    ExecutableReferences Scan(string path, IReadOnlyList<string> gameStrings, long maxBytes, CancellationToken ct);
}

/// <summary>Reads an executable (never runs it) and reports whether it names the game or imports cross-process memory APIs.</summary>
public sealed class ExecutableReferenceScanner : IExecutableReferenceScanner
{
    private readonly PeAnalyzer _pe = new();

    public ExecutableReferences Scan(string path, IReadOnlyList<string> gameStrings, long maxBytes, CancellationToken ct)
    {
        try
        {
            byte[] data;
            using (FileStream fs = Hasher.OpenRead(path))
            {
                if (fs.Length > maxBytes)
                    return new ExecutableReferences([], false, CollectionStatus.DataUnavailable, "Executable is larger than the reference-scan limit.");
                data = new byte[fs.Length];
                fs.ReadExactly(data);
            }
            ct.ThrowIfCancellationRequested();
            var found = gameStrings.Where(s => ByteSearch.ContainsAnyCase(data, s)).ToList();
            BinaryReport report = _pe.AnalyzeBytes(path, data, new RealFileProbe());
            var functions = report.Imports.SelectMany(i => i.Functions).ToHashSet(StringComparer.Ordinal);
            if (report.Managed is { } managed) functions.UnionWith(managed.PInvokeFunctions);
            bool memory = functions.Contains("OpenProcess") && (functions.Contains("ReadProcessMemory") || functions.Contains("NtReadVirtualMemory"));
            return new ExecutableReferences(found, memory, CollectionStatus.Success, null);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            var (status, detail) = Collect.Classify(ex);
            return new ExecutableReferences([], false, status, detail);
        }
    }
}

public sealed class DiscoveryEngine(
    IProcessSource processes,
    IInstalledAppSource installedApps,
    ISystemInfoSource systemInfo,
    FileIdentityReader files,
    IFileProbe probe,
    IExecutableReferenceScanner scanner,
    IAppLog log)
{
    public static readonly string[] Checks =
    [
        "Parent/child relationship with the game process",
        "Command line referring to the game",
        "Game file or product name inside the executable",
        "Executable or loaded modules located in the game's folders",
        "Overlay-style window covering the game window",
        "Start time close to the game's start time",
        "Imports of cross-process memory APIs",
        "Installation metadata naming the game",
    ];

    public DiscoveryResult Run(DiscoveryOptions options, IProgress<ProgressUpdate>? progress, CancellationToken ct)
    {
        DateTime started = DateTime.UtcNow;
        var limitations = new List<Limitation>();
        progress?.Report(new("Discovery", "Enumerating running processes…", 0.02));

        ProcessSnapshot snapshot = processes.Capture(ct);
        limitations.AddRange(snapshot.Limitations);
        log.Info("discovery", "Process snapshot captured", new { count = snapshot.Processes.Count });

        // File identity (hash, version, signature) for each distinct executable.
        var enriched = new List<ProcessRecord>(snapshot.Processes.Count);
        int index = 0;
        foreach (ProcessRecord raw in snapshot.Processes)
        {
            ct.ThrowIfCancellationRequested();
            index++;
            if (index % 10 == 0)
                progress?.Report(new("Discovery", $"Reading executable metadata ({index}/{snapshot.Processes.Count})…", 0.05 + 0.45 * index / snapshot.Processes.Count));
            FileIdentity? identity = raw.ExecutablePath.Value is { } path ? files.Read(path, ct) : null;
            enriched.Add(raw with { File = identity });
        }
        int unreadable = enriched.Count(p => !p.ExecutablePath.HasValue);
        if (unreadable > 0)
            limitations.Add(new Limitation("Process executable paths",
                enriched.Any(p => p.ExecutablePath.Status == CollectionStatus.AccessDenied) ? CollectionStatus.AccessDenied : CollectionStatus.DataUnavailable,
                $"{unreadable} of {enriched.Count} processes did not expose an executable path (protected or system processes). They are listed with what could be read."));

        progress?.Report(new("Discovery", "Reading installation metadata…", 0.52));
        Collected<List<InstalledApp>> installed = installedApps.Capture(ct);
        if (installed.Status != CollectionStatus.Success)
            limitations.Add(new Limitation("Installed applications", installed.Status, installed.Detail ?? "Installation metadata could not be read."));
        // The analyzer never evaluates itself: its own name contains the game's name.
        string? selfDir = options.AnalyzerDirectory;
        bool IsAnalyzer(string? path) => selfDir is { Length: > 3 } && path is { Length: > 0 } &&
            (TextUtil.IsUnder(path, selfDir) || TextUtil.Canonical(path).Equals(TextUtil.Canonical(selfDir), StringComparison.OrdinalIgnoreCase));
        List<InstalledApp> installedList = (installed.Value ?? []).Where(a => !IsAnalyzer(a.InstallLocation) && !IsAnalyzer(a.TargetPath)).ToList();
        var analyzerPids = enriched.Where(p => p.Pid == Environment.ProcessId || IsAnalyzer(p.ExecutablePath.Value)).Select(p => p.Pid).ToHashSet();
        List<ProcessRecord> assessable = enriched.Where(p => !analyzerPids.Contains(p.Pid)).ToList();

        progress?.Report(new("Discovery", "Identifying the game process…", 0.56));
        GameIdentification game = new GameIdentifier(probe).Identify(assessable, installedList, options);
        log.Info("discovery", "Game identification finished", new { confirmed = game.Confirmed?.Process.Pid, assessed = game.Assessments.Count });

        progress?.Report(new("Discovery", "Evaluating relationships…", 0.6));
        var candidates = BuildCandidates(assessable, installedList, game, options, progress, ct);

        return new DiscoveryResult
        {
            StartedUtc = started,
            FinishedUtc = DateTime.UtcNow,
            System = systemInfo.Capture(),
            Processes = enriched,
            ProcessTree = BuildTree(enriched, game, candidates),
            InstalledApps = installed,
            Game = game,
            Candidates = candidates,
            Limitations = limitations,
        };
    }

    private List<Candidate> BuildCandidates(
        List<ProcessRecord> all, List<InstalledApp> installed, GameIdentification game,
        DiscoveryOptions options, IProgress<ProgressUpdate>? progress, CancellationToken ct)
    {
        var result = new List<Candidate>();
        ProcessRecord? gameProcess = game.Confirmed?.Process;
        string? gameExe = gameProcess?.ExecutablePath.Value;
        string? gameDir = TextUtil.DirectoryOf(gameExe);
        var gamePids = game.Assessments.Where(a => a.Confirmed).Select(a => a.Process.Pid).ToHashSet();
        List<string> gameStrings = GameStrings(gameProcess, options);
        var scanCache = new Dictionary<string, ExecutableReferences>(StringComparer.OrdinalIgnoreCase);
        int self = Environment.ProcessId;

        if (gameProcess is not null)
        {
            result.Add(new Candidate
            {
                Id = CandidateId(gameExe, gameProcess.Pid),
                DisplayName = DisplayName(gameProcess),
                Kind = "Process",
                ExecutablePath = gameExe,
                Pid = gameProcess.Pid,
                Process = gameProcess,
                Classification = Classification.ConfirmedGame,
                Confidence = ConfidenceLevel.High,
                Explanation = game.Confirmed!.Explanation,
                Evidence = game.Confirmed.Indicators
                    .Select(i => new EvidenceItem { Code = i.Code, Group = i.Group + ":" + i.Code, Strength = EvidenceStrength.Strong, Summary = i.Summary })
                    .ToList(),
            });
        }

        int n = 0;
        foreach (ProcessRecord process in all)
        {
            ct.ThrowIfCancellationRequested();
            n++;
            if (n % 15 == 0)
                progress?.Report(new("Discovery", $"Evaluating relationships ({n}/{all.Count})…", 0.6 + 0.35 * n / all.Count));
            if (gamePids.Contains(process.Pid) && process.Pid == gameProcess?.Pid) continue;
            if (process.Pid == self || process.Pid is 0 or 4) continue;

            var evidence = new List<EvidenceItem>();
            var candidateLimits = new List<Limitation>();
            string? exe = process.ExecutablePath.Value;
            bool osComponent = IsOsComponent(process);
            bool dataComplete = process.ExecutablePath.HasValue && process.CommandLine.Status is CollectionStatus.Success or CollectionStatus.NoDataFound;

            if (!process.ExecutablePath.HasValue)
                candidateLimits.Add(new Limitation("Executable path", process.ExecutablePath.Status, process.ExecutablePath.Detail ?? "Not exposed by Windows for this process."));
            if (process.CommandLine.Status is CollectionStatus.AccessDenied or CollectionStatus.DataUnavailable or CollectionStatus.Failed)
                candidateLimits.Add(new Limitation("Command line", process.CommandLine.Status, process.CommandLine.Detail ?? "Could not be read."));
            if (process.Modules.Status is CollectionStatus.AccessDenied or CollectionStatus.Failed)
                candidateLimits.Add(new Limitation("Loaded modules", process.Modules.Status, process.Modules.Detail ?? "Could not be read."));

            if (gameProcess is not null)
            {
                // --- Relationship ---
                if (process.ParentPid == gameProcess.Pid && StartedAfter(process, gameProcess))
                {
                    evidence.Add(new EvidenceItem
                    {
                        Code = "REL_STARTED_BY_GAME", Group = "Relationship", Strength = EvidenceStrength.Strong,
                        Summary = "This process was started by the game process.",
                        Observations = { ["parentPid"] = gameProcess.Pid.ToString(), ["gamePid"] = gameProcess.Pid.ToString() },
                    });
                }
                else if (gameProcess.ParentPid == process.Pid && StartedAfter(gameProcess, process))
                {
                    evidence.Add(new EvidenceItem
                    {
                        Code = "REL_STARTED_THE_GAME", Group = "Relationship",
                        Strength = osComponent ? EvidenceStrength.Weak : EvidenceStrength.Moderate,
                        Summary = osComponent
                            ? "This Windows component is the parent of the game process (normal when a game is started from the desktop)."
                            : "This process started the game process (typical of a launcher or store client).",
                        Observations = { ["gameParentPid"] = gameProcess.ParentPid.ToString() },
                    });
                }

                // --- Command line reference ---
                if (process.CommandLine.Value is { } commandLine && gameExe is not null)
                {
                    string gameFile = TextUtil.FileName(gameExe);
                    string arguments = StripExecutable(commandLine, exe);
                    string? hit =
                        arguments.Contains(gameExe, StringComparison.OrdinalIgnoreCase) ? "the game's full executable path"
                        : gameDir is not null && arguments.Contains(gameDir, StringComparison.OrdinalIgnoreCase) ? "the game's folder"
                        : arguments.Contains(gameFile, StringComparison.OrdinalIgnoreCase) ? "the game's executable file name"
                        : null;
                    if (hit is not null)
                        evidence.Add(new EvidenceItem
                        {
                            Code = "REF_COMMAND_LINE", Group = "CommandLine", Strength = EvidenceStrength.Strong,
                            Summary = $"The process's command-line arguments contain {hit}.",
                            Observations = { ["match"] = hit },
                        });
                }

                // --- Location ---
                if (exe is not null && gameDir is not null && TextUtil.IsUnder(exe, gameDir))
                {
                    evidence.Add(new EvidenceItem
                    {
                        Code = "LOC_INSIDE_GAME_FOLDER", Group = "Location", Strength = EvidenceStrength.Moderate,
                        Summary = "The executable is inside the game's installation folder (it may be part of the game itself, such as a crash handler).",
                        Observations = { ["path"] = exe, ["gameFolder"] = gameDir },
                    });
                }
                else if (gameDir is not null && !osComponent && process.Modules.Value is { } modules)
                {
                    ModuleRecord? fromGame = modules.FirstOrDefault(m => TextUtil.IsUnder(m.Path, gameDir));
                    if (fromGame is not null)
                        evidence.Add(new EvidenceItem
                        {
                            Code = "LOC_MODULE_FROM_GAME_FOLDER", Group = "Location", Strength = EvidenceStrength.Moderate,
                            Summary = $"The process has loaded a module from the game's folder ({fromGame.Name}).",
                            Observations = { ["module"] = fromGame.Path },
                        });
                }

                // --- Static reference inside the executable ---
                if (options.ReferenceScan && exe is not null && !osComponent && gameStrings.Count > 0)
                {
                    if (!scanCache.TryGetValue(exe, out ExecutableReferences? refs))
                        scanCache[exe] = refs = scanner.Scan(exe, gameStrings, options.ReferenceScanMaxBytes, ct);
                    if (refs.Status != CollectionStatus.Success)
                    {
                        candidateLimits.Add(new Limitation("Executable reference scan", refs.Status, refs.Detail ?? "Could not read the executable."));
                        dataComplete = false;
                    }
                    else
                    {
                        if (refs.GameStrings.Count > 0)
                            evidence.Add(new EvidenceItem
                            {
                                Code = "REF_GAME_NAME_IN_EXECUTABLE", Group = "StaticReference", Strength = EvidenceStrength.Moderate,
                                Summary = $"The executable file contains the game's own name(s) as text: {string.Join(", ", refs.GameStrings.Select(s => $"\"{s}\""))}.",
                                Observations = { ["strings"] = string.Join("|", refs.GameStrings) },
                            });
                        if (refs.ImportsProcessMemoryApis)
                            evidence.Add(new EvidenceItem
                            {
                                Code = "IMP_PROCESS_MEMORY_APIS", Group = "Imports", Strength = EvidenceStrength.Weak,
                                Summary = "The executable imports OpenProcess together with ReadProcessMemory. Many ordinary tools (debuggers, launchers, monitoring software) do the same.",
                            });
                    }
                }

                // --- Overlay-style window ---
                if (!osComponent)
                {
                    WindowRecord? gameWindow = gameProcess.Windows.Where(w => w.Visible).OrderByDescending(w => w.Rect.Area).FirstOrDefault();
                    if (gameWindow is not null && gameWindow.Rect.Area > 0)
                    {
                        WindowRecord? overlay = process.Windows.FirstOrDefault(w =>
                            w.Visible && w.Layered && w.TopMost &&
                            w.Rect.IntersectionArea(gameWindow.Rect) >= gameWindow.Rect.Area / 2);
                        if (overlay is not null)
                            evidence.Add(new EvidenceItem
                            {
                                Code = "WIN_OVERLAY_OVER_GAME", Group = "Window", Strength = EvidenceStrength.Weak,
                                Summary = "The process owns a topmost, layered window covering at least half of the game window. Chat, capture and performance overlays look the same.",
                                Observations =
                                {
                                    ["class"] = overlay.ClassName, ["title"] = overlay.Title,
                                    ["clickThrough"] = overlay.ClickThrough.ToString(), ["exStyle"] = "0x" + overlay.ExStyle.ToString("X8"),
                                },
                            });
                    }
                }

                // --- Timing ---
                if (!osComponent && process.StartTimeUtc is { } pStart && gameProcess.StartTimeUtc is { } gStart)
                {
                    double delta = (pStart - gStart).TotalSeconds;
                    if (Math.Abs(delta) <= options.StartProximitySeconds)
                        evidence.Add(new EvidenceItem
                        {
                            Code = "TIME_STARTED_NEAR_GAME", Group = "Timing", Strength = EvidenceStrength.Weak,
                            Summary = $"The process started {Math.Abs(delta):0} seconds {(delta >= 0 ? "after" : "before")} the game. Timing alone is circumstantial.",
                            Observations = { ["deltaSeconds"] = delta.ToString("0") },
                        });
                }
            }

            ScoreResult score = ConfidenceScorer.Score(evidence, dataComplete, gameProcess is not null);
            result.Add(new Candidate
            {
                Id = CandidateId(exe, process.Pid),
                DisplayName = DisplayName(process),
                Kind = "Process",
                ExecutablePath = exe,
                Pid = process.Pid,
                Process = process,
                Classification = score.Classification,
                Confidence = score.Confidence,
                Explanation = score.Explanation,
                Evidence = evidence,
                ChecksPerformed = gameProcess is null ? [] : [.. Checks],
                Limitations = candidateLimits,
            });
        }

        // Installed applications that name the game but are not running.
        if (gameStrings.Count > 0 || options.GameNameHints.Count > 0)
        {
            var hints = options.GameNameHints.Select(TextUtil.Normalize).Where(h => h.Length >= 3).ToList();
            var runningPaths = result.Where(c => c.ExecutablePath is not null).Select(c => TextUtil.Canonical(c.ExecutablePath!)).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (InstalledApp app in installed)
            {
                string normalized = TextUtil.Normalize(app.DisplayName);
                if (!hints.Any(normalized.Contains)) continue;
                if (app.TargetPath is not null && runningPaths.Contains(TextUtil.Canonical(app.TargetPath))) continue;
                if (gameDir is not null && app.InstallLocation is not null && TextUtil.Canonical(app.InstallLocation).Equals(TextUtil.Canonical(gameDir), StringComparison.OrdinalIgnoreCase)) continue;
                if (gameExe is not null && app.TargetPath is not null && TextUtil.Canonical(app.TargetPath).Equals(TextUtil.Canonical(gameExe), StringComparison.OrdinalIgnoreCase)) continue;
                string id = "installed:" + Hasher.Sha256Text((app.Key ?? app.DisplayName) + "|" + app.TargetPath)[..16];
                if (result.Any(c => c.Id == id)) continue;
                var item = new EvidenceItem
                {
                    Code = "REF_INSTALL_METADATA_NAMES_GAME", Group = "InstallMetadata", Strength = EvidenceStrength.Moderate,
                    Summary = $"Windows installation metadata ({app.Source}) for \"{app.DisplayName}\" contains the game's name. It may be the game's own entry or a separate product.",
                    Observations = { ["source"] = app.Source, ["location"] = app.InstallLocation ?? app.TargetPath ?? "" },
                };
                ScoreResult score = ConfidenceScorer.Score([item], dataComplete: true, gameIdentified: true);
                result.Add(new Candidate
                {
                    Id = id,
                    DisplayName = app.DisplayName,
                    Kind = "InstalledApplication",
                    ExecutablePath = app.TargetPath,
                    Installed = app,
                    Classification = score.Classification,
                    Confidence = score.Confidence,
                    Explanation = score.Explanation + " This application was not running during discovery.",
                    Evidence = [item],
                    ChecksPerformed = ["Installation metadata naming the game"],
                });
            }
        }

        return result
            .OrderBy(c => c.Classification switch { Classification.ConfirmedGame => 0, Classification.PotentiallyRelated => 1, Classification.Unknown => 2, _ => 3 })
            .ThenByDescending(c => c.Confidence)
            .ThenByDescending(c => c.Evidence.Count)
            .ThenBy(c => c.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>Text that is specific to the game: its executable file name, product name and window title.</summary>
    private static List<string> GameStrings(ProcessRecord? game, DiscoveryOptions options)
    {
        var strings = new List<string>();
        if (game is null) return strings;
        if (game.ExecutablePath.Value is { } exe)
        {
            string file = TextUtil.FileName(exe);
            if (file.Length >= 6) strings.Add(file);
        }
        if (game.File?.ProductName is { Length: >= 5 } product && !IsGeneric(product)) strings.Add(product);
        foreach (string hint in options.GameNameHints)
            if (hint.Length >= 5) strings.Add(hint);
        return strings.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static bool IsGeneric(string value) =>
        TextUtil.Normalize(value) is "unity" or "unityplayer" or "game" or "application" or "launcher";

    private static string StripExecutable(string commandLine, string? exe)
    {
        string trimmed = commandLine.TrimStart();
        if (trimmed.StartsWith('"'))
        {
            int close = trimmed.IndexOf('"', 1);
            return close > 0 ? trimmed[(close + 1)..] : "";
        }
        if (exe is not null && trimmed.StartsWith(exe, StringComparison.OrdinalIgnoreCase)) return trimmed[exe.Length..];
        int space = trimmed.IndexOf(' ');
        return space < 0 ? "" : trimmed[space..];
    }

    private static bool StartedAfter(ProcessRecord child, ProcessRecord parent) =>
        child.StartTimeUtc is null || parent.StartTimeUtc is null || child.StartTimeUtc >= parent.StartTimeUtc.Value.AddSeconds(-1);

    /// <summary>A Microsoft-signed file under the Windows folder. Used only to avoid over-reading normal OS behaviour.</summary>
    public static bool IsOsComponent(ProcessRecord process)
    {
        string? exe = process.ExecutablePath.Value;
        if (exe is null) return process.Pid is 0 or 4;
        string canonical = TextUtil.Canonical(exe);
        bool inWindows = canonical.Contains(@":\Windows\", StringComparison.OrdinalIgnoreCase);
        if (!inWindows) return false;
        SignatureInfo? signature = process.File?.Signature;
        return signature is { State: SignatureState.Valid } && (signature.Publisher?.Contains("Microsoft", StringComparison.OrdinalIgnoreCase) ?? false);
    }

    public static string CandidateId(string? exe, int pid) =>
        exe is null ? "pid:" + pid : "exe:" + Hasher.Sha256Text(TextUtil.Canonical(exe).ToLowerInvariant())[..16];

    private static string DisplayName(ProcessRecord p) =>
        p.File?.ProductName is { Length: > 0 } product && !string.Equals(product, p.Name, StringComparison.OrdinalIgnoreCase)
            ? $"{p.Name} ({product})"
            : p.Name;

    private static List<ProcessTreeNode> BuildTree(List<ProcessRecord> all, GameIdentification game, List<Candidate> candidates)
    {
        var byPid = all.GroupBy(p => p.Pid).ToDictionary(g => g.Key, g => g.First());
        var roles = new Dictionary<int, string>();
        foreach (Candidate c in candidates)
        {
            if (c.Pid is not { } pid) continue;
            roles[pid] = c.Classification switch
            {
                Classification.ConfirmedGame => "Confirmed game",
                Classification.PotentiallyRelated => $"Potentially related ({c.Confidence} confidence)",
                _ => "",
            };
        }
        var children = new Dictionary<int, List<ProcessRecord>>();
        var roots = new List<ProcessRecord>();
        foreach (ProcessRecord p in all)
        {
            bool hasParent = p.ParentPid != p.Pid && byPid.TryGetValue(p.ParentPid, out ProcessRecord? parent) && StartedAfter(p, parent);
            if (hasParent)
            {
                if (!children.TryGetValue(p.ParentPid, out var list)) children[p.ParentPid] = list = [];
                list.Add(p);
            }
            else roots.Add(p);
        }

        var visited = new HashSet<int>();
        ProcessTreeNode Build(ProcessRecord p, int depth) => new()
        {
            Pid = p.Pid,
            Name = p.Name,
            Role = roles.GetValueOrDefault(p.Pid) is { Length: > 0 } role ? role : null,
            Children = depth > 64 || !visited.Add(p.Pid) || !children.TryGetValue(p.Pid, out var kids)
                ? []
                : kids.OrderBy(k => k.Name, StringComparer.OrdinalIgnoreCase).Select(k => Build(k, depth + 1)).ToList(),
        };
        return roots.OrderBy(r => r.Name, StringComparer.OrdinalIgnoreCase).Select(r => Build(r, 0)).ToList();
    }
}

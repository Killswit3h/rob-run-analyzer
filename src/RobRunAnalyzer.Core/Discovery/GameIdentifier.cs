using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Core.Discovery;

public sealed record DiscoveryOptions
{
    /// <summary>Folder the analyzer itself runs from. Processes and install records under it are never evaluated.</summary>
    public string? AnalyzerDirectory { get; init; }
    /// <summary>Names the game is known by. Compared with punctuation and spacing removed.</summary>
    public List<string> GameNameHints { get; init; } = ["Rob Run"];
    /// <summary>Set when the owner has pointed at the game process by hand.</summary>
    public string? OwnerConfirmedGamePath { get; init; }
    /// <summary>Seconds around the game's start time that count as "started close to the game".</summary>
    public int StartProximitySeconds { get; init; } = 120;
    /// <summary>Scan each non-system executable for the game's own file and product names.</summary>
    public bool ReferenceScan { get; init; } = true;
    public long ReferenceScanMaxBytes { get; init; } = 300L * 1024 * 1024;
}

/// <summary>
/// Finds the game among running processes without assuming a file name.
/// Confirmation needs a Unity runtime indicator plus the game's name from two independent sources.
/// </summary>
public sealed class GameIdentifier(IFileProbe probe)
{
    public GameIdentification Identify(IReadOnlyList<ProcessRecord> processes, IReadOnlyList<InstalledApp> installed, DiscoveryOptions options)
    {
        var hints = options.GameNameHints.Select(TextUtil.Normalize).Where(h => h.Length >= 3).Distinct().ToList();
        var assessments = new List<GameAssessment>();

        foreach (ProcessRecord process in processes)
        {
            GameAssessment? assessment = Assess(process, installed, hints, options);
            if (assessment is not null) assessments.Add(assessment);
        }

        assessments = assessments
            .OrderByDescending(a => a.Confirmed)
            .ThenByDescending(a => a.IdentitySourceCount)
            .ThenByDescending(a => a.RuntimeIndicatorCount)
            .ThenBy(a => a.Process.StartTimeUtc ?? DateTime.MaxValue)
            .ToList();

        var confirmed = assessments.Where(a => a.Confirmed).ToList();
        string explanation;
        if (confirmed.Count == 0)
        {
            explanation = assessments.Count == 0
                ? "No running process showed Unity runtime indicators or the game's name. The game may not be running, or its executable could not be read."
                : $"{assessments.Count} process(es) showed some indicators, but none met the bar for confirmation (a Unity runtime indicator plus the game's name from two independent sources). The owner can confirm the game by hand.";
        }
        else if (confirmed.Count == 1)
        {
            explanation = "One process met the confirmation bar. " + confirmed[0].Explanation;
        }
        else
        {
            explanation = $"{confirmed.Count} processes met the confirmation bar (for example several instances). The earliest started one is treated as the game; the others are listed.";
        }

        return new GameIdentification
        {
            Confirmed = confirmed.FirstOrDefault(),
            Assessments = assessments,
            Explanation = explanation,
        };
    }

    private GameAssessment? Assess(ProcessRecord process, IReadOnlyList<InstalledApp> installed, List<string> hints, DiscoveryOptions options)
    {
        string? exe = process.ExecutablePath.Value;
        var indicators = new List<GameIndicator>();
        string? backend = null;

        bool ownerConfirmed = exe is not null && options.OwnerConfirmedGamePath is not null
            && string.Equals(TextUtil.Canonical(exe), TextUtil.Canonical(options.OwnerConfirmedGamePath), StringComparison.OrdinalIgnoreCase);

        // ---- Unity runtime indicators ----
        if (process.Modules.Value is { } modules)
        {
            if (modules.Any(m => m.Name.Equals("UnityPlayer.dll", StringComparison.OrdinalIgnoreCase)))
                indicators.Add(new("MODULE_UNITYPLAYER", "Runtime", "The process has UnityPlayer.dll loaded."));
            if (modules.Any(m => m.Name.Equals("GameAssembly.dll", StringComparison.OrdinalIgnoreCase)))
            {
                indicators.Add(new("MODULE_GAMEASSEMBLY", "Runtime", "The process has GameAssembly.dll loaded (Unity IL2CPP)."));
                backend = "IL2CPP";
            }
            if (modules.Any(m => m.Name.StartsWith("mono-2.0", StringComparison.OrdinalIgnoreCase) || m.Name.Equals("mono.dll", StringComparison.OrdinalIgnoreCase)))
            {
                indicators.Add(new("MODULE_MONO", "Runtime", "The process has the Unity Mono runtime loaded."));
                backend ??= "Mono";
            }
        }
        if (process.Windows.Any(w => w.ClassName.Equals("UnityWndClass", StringComparison.Ordinal)))
            indicators.Add(new("WINDOW_UNITY_CLASS", "Runtime", "The process owns a window of class UnityWndClass."));

        string? directory = TextUtil.DirectoryOf(exe);
        string? dataDirectory = null;
        if (exe is not null && directory is not null)
        {
            string stem = TextUtil.Stem(exe);
            if (probe.FileExists(TextUtil.Combine(directory, "UnityPlayer.dll")))
                indicators.Add(new("FILE_UNITYPLAYER", "Runtime", "UnityPlayer.dll is in the executable's folder."));
            if (probe.DirectoryExists(TextUtil.Combine(directory, stem + "_Data")))
            {
                dataDirectory = TextUtil.Combine(directory, stem + "_Data");
                indicators.Add(new("FILE_DATA_FOLDER", "Runtime", $"A Unity data folder ({stem}_Data) is beside the executable."));
            }
            if (probe.FileExists(TextUtil.Combine(directory, "GameAssembly.dll"))) backend ??= "IL2CPP";
            else if (probe.DirectoryExists(TextUtil.Combine(directory, "MonoBleedingEdge"))) backend ??= "Mono";
        }
        int runtimeCount = indicators.Count;

        // ---- Name identity, each from a separate source ----
        bool Matches(string? value)
        {
            string n = TextUtil.Normalize(value);
            return n.Length > 0 && hints.Any(n.Contains);
        }

        int identity = 0;
        if (process.File is { } file && (Matches(file.ProductName) || Matches(file.FileDescription)))
        {
            identity++;
            indicators.Add(new("IDENTITY_VERSION_INFO", "Identity", $"The executable's version information names the game (product \"{file.ProductName}\", description \"{file.FileDescription}\")."));
        }
        if (dataDirectory is not null && probe.ReadSmallText(TextUtil.Combine(dataDirectory, "app.info"), 4096) is { } appInfo)
        {
            string[] lines = appInfo.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
            if (lines.Any(Matches))
            {
                identity++;
                indicators.Add(new("IDENTITY_APP_INFO", "Identity", $"Unity's app.info file names the game (\"{string.Join(" / ", lines.Take(2))}\")."));
            }
        }
        WindowRecord? titled = process.Windows.FirstOrDefault(w => w.Visible && Matches(w.Title));
        if (titled is not null)
        {
            identity++;
            indicators.Add(new("IDENTITY_WINDOW_TITLE", "Identity", $"A visible window title names the game (\"{titled.Title}\")."));
        }
        InstalledApp? entry = exe is null ? null : installed.FirstOrDefault(a =>
            Matches(a.DisplayName) &&
            ((a.InstallLocation is { Length: > 3 } loc && TextUtil.IsUnder(exe, loc)) ||
             (a.TargetPath is not null && string.Equals(TextUtil.Canonical(a.TargetPath), TextUtil.Canonical(exe), StringComparison.OrdinalIgnoreCase))));
        if (entry is not null)
        {
            identity++;
            indicators.Add(new("IDENTITY_INSTALL_METADATA", "Identity", $"Windows installation metadata ({entry.Source}: \"{entry.DisplayName}\") names the game and points at this executable."));
        }
        if (Matches(process.Name) || (exe is not null && Matches(TextUtil.FileName(exe))))
        {
            identity++;
            indicators.Add(new("IDENTITY_FILE_NAME", "Identity", "The executable file name contains the game's name. This is counted as one source only and is never required."));
        }

        if (indicators.Count == 0 && !ownerConfirmed) return null;
        // A process with only generic Unity indicators is some Unity program; record it only when it is a real candidate.
        if (identity == 0 && runtimeCount < 2 && !ownerConfirmed) return null;

        bool confirmed = ownerConfirmed || (runtimeCount >= 1 && identity >= 2);
        string explanation;
        if (ownerConfirmed)
            explanation = $"Confirmed by the owner. Automatic indicators: {runtimeCount} Unity runtime, {identity} name source(s).";
        else if (confirmed)
            explanation = $"Confirmed automatically: {runtimeCount} Unity runtime indicator(s) and the game's name from {identity} independent sources.";
        else if (runtimeCount >= 1 && identity == 1)
            explanation = "Probable, not confirmed: Unity runtime indicators are present but the game's name comes from one source only. Owner confirmation is needed.";
        else if (runtimeCount == 0 && identity >= 2)
            explanation = "Probable, not confirmed: the game's name appears in several sources but no Unity runtime indicator was observed. The game may not be a Unity program, or its modules could not be read. Owner confirmation is needed.";
        else if (identity == 0)
            explanation = "A Unity program whose name does not match the game. Listed so the owner can confirm it by hand if it is the game.";
        else
            explanation = "Weak match: the game's name appears in one source and no Unity runtime indicator was observed.";

        return new GameAssessment
        {
            Process = process,
            Indicators = indicators,
            RuntimeIndicatorCount = runtimeCount,
            IdentitySourceCount = identity,
            Confirmed = confirmed,
            OwnerConfirmed = ownerConfirmed,
            Explanation = explanation,
            UnityBackend = backend,
        };
    }
}

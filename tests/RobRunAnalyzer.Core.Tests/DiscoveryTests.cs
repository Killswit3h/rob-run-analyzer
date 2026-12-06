using RobRunAnalyzer.Core.Discovery;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;
using RobRunAnalyzer.Fixtures;

namespace RobRunAnalyzer.Core.Tests;

public sealed class TempDir : IDisposable
{
    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "rra-tests", Guid.NewGuid().ToString("N"));
    public TempDir() => Directory.CreateDirectory(Path);
    public void Dispose()
    {
        try
        {
            foreach (string dir in Directory.EnumerateDirectories(Path, "*", SearchOption.AllDirectories))
                if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(dir, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            Directory.Delete(Path, recursive: true);
        }
        catch { /* best effort */ }
    }
}

public class ProcessDiscoveryTests
{
    [Fact]
    public void Discovery_collects_metadata_and_real_hashes_for_each_process()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        DiscoveryResult result = s.Engine().Run(new DiscoveryOptions(), null, CancellationToken.None);

        Assert.Equal(s.Processes.Count, result.Processes.Count);
        ProcessRecord game = result.Processes.Single(p => p.Pid == SyntheticScenario.GamePid);
        Assert.Equal(SyntheticScenario.ShellPid, game.ParentPid);
        Assert.Equal(s.GameExe, game.ExecutablePath.Value);
        Assert.Equal(new FileInfo(s.GameExe).Length, game.File!.Size);
        Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(s.GameExe))).ToLowerInvariant(), game.File.Sha256.Value);
        Assert.Equal("x64", game.File.Architecture);
        Assert.Equal(3, game.Modules.Value!.Count);
        Assert.False(result.SyntheticData); // only the sample generator sets this flag
    }

    [Fact]
    public void Game_is_identified_without_relying_on_its_file_name()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        DiscoveryResult result = s.Engine().Run(new DiscoveryOptions(), null, CancellationToken.None);

        GameAssessment confirmed = Assert.IsType<GameAssessment>(result.Game.Confirmed);
        Assert.Equal(SyntheticScenario.GamePid, confirmed.Process.Pid);
        Assert.DoesNotContain("robrun", TextUtil.Normalize(confirmed.Process.Name)); // the file is called rr_client.exe
        Assert.DoesNotContain(confirmed.Indicators, i => i.Code == "IDENTITY_FILE_NAME");
        Assert.True(confirmed.RuntimeIndicatorCount >= 1);
        Assert.True(confirmed.IdentitySourceCount >= 2);
        Assert.Equal("IL2CPP", confirmed.UnityBackend);
        Assert.Equal(Classification.ConfirmedGame, result.Candidates.Single(c => c.Pid == SyntheticScenario.GamePid).Classification);
    }

    [Fact]
    public void A_single_name_source_is_not_enough_to_confirm_the_game()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        File.WriteAllText(Path.Combine(s.GameDirectory, "rr_client_Data", "app.info"), "Synthetic Studio\nSomething Else\n");
        // Only the window title now names the game; installation metadata is removed.
        DiscoveryResult result = s.Engine(installed: Collected<List<InstalledApp>>.Ok([])).Run(new DiscoveryOptions(), null, CancellationToken.None);

        Assert.Null(result.Game.Confirmed);
        GameAssessment probable = result.Game.Assessments.Single(a => a.Process.Pid == SyntheticScenario.GamePid);
        Assert.False(probable.Confirmed);
        Assert.Contains("Owner confirmation", probable.Explanation);
        Assert.All(result.Candidates, c => Assert.NotEqual(Classification.PotentiallyRelated, c.Classification));
        Assert.All(result.Candidates, c => Assert.NotEqual(Classification.ConfirmedGame, c.Classification));
    }

    [Fact]
    public void Owner_can_confirm_the_game_by_hand()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        File.WriteAllText(Path.Combine(s.GameDirectory, "rr_client_Data", "app.info"), "x\ny\n");
        DiscoveryResult result = s.Engine(installed: Collected<List<InstalledApp>>.Ok([]))
            .Run(new DiscoveryOptions { OwnerConfirmedGamePath = s.GameExe }, null, CancellationToken.None);
        Assert.True(result.Game.Confirmed!.OwnerConfirmed);
        Assert.Contains("Confirmed by the owner", result.Game.Confirmed.Explanation);
    }

    [Fact]
    public void A_unity_program_with_another_name_is_not_taken_for_the_game()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        File.WriteAllText(Path.Combine(s.GameDirectory, "rr_client_Data", "app.info"), "Other Studio\nSpace Farm\n");
        var processes = s.Processes.Select(p => p.Pid == SyntheticScenario.GamePid
            ? p with { Windows = [p.Windows[0] with { Title = "Space Farm" }] } : p).ToList();
        DiscoveryResult result = s.Engine(processes: processes, installed: Collected<List<InstalledApp>>.Ok([])).Run(new DiscoveryOptions(), null, CancellationToken.None);
        Assert.Null(result.Game.Confirmed);
    }
}

public class ProcessRelationshipTests
{
    [Fact]
    public void Process_tree_follows_parent_links_and_marks_roles()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        DiscoveryResult result = s.Engine().Run(new DiscoveryOptions(), null, CancellationToken.None);

        ProcessTreeNode shell = Find(result.ProcessTree, SyntheticScenario.ShellPid)!;
        ProcessTreeNode game = shell.Children.Single(c => c.Pid == SyntheticScenario.GamePid);
        Assert.Equal("Confirmed game", game.Role);
        Assert.Contains(game.Children, c => c.Pid == SyntheticScenario.CrashPid);
        Assert.Contains(shell.Children, c => c.Pid == SyntheticScenario.HelperPid && c.Role!.StartsWith("Potentially related"));
    }

    [Fact]
    public void A_reused_parent_pid_is_not_treated_as_a_parent()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        // A process whose recorded parent PID now belongs to a process that started later.
        DateTime now = new(2026, 1, 15, 12, 0, 0, DateTimeKind.Utc);
        var processes = new List<ProcessRecord>(s.Processes)
        {
            SyntheticScenario.Process(7000, 7100, "old_child.exe", s.NotePalExe, null, now.AddHours(-10)),
            SyntheticScenario.Process(7100, 4, "new_owner_of_pid.exe", s.NotePalExe, null, now),
        };
        DiscoveryResult result = s.Engine(processes: processes).Run(new DiscoveryOptions(), null, CancellationToken.None);
        Assert.Contains(result.ProcessTree, n => n.Pid == 7000); // listed as a root, not under 7100
        Assert.Empty(Find(result.ProcessTree, 7100)!.Children);
    }

    internal static ProcessTreeNode? Find(IEnumerable<ProcessTreeNode> nodes, int pid)
    {
        foreach (ProcessTreeNode n in nodes)
        {
            if (n.Pid == pid) return n;
            if (Find(n.Children, pid) is { } found) return found;
        }
        return null;
    }
}

public class CandidateClassificationTests
{
    [Fact]
    public void The_analyzer_never_lists_its_own_installation_as_related_to_the_game()
    {
        using var temp = new TempDir();
        SyntheticScenario scenario = SyntheticScenario.Create(System.IO.Path.Combine(temp.Path, "machine"));
        string analyzerDir = Directory.CreateDirectory(System.IO.Path.Combine(temp.Path, "RobRunAnalyzer")).FullName;
        string analyzerExe = System.IO.Path.Combine(analyzerDir, "RobRunAnalyzer.exe");
        File.WriteAllBytes(analyzerExe, SyntheticBinaries.NativePe());
        var installed = scenario.Installed.Concat(
        [
            new InstalledApp { Source = "UninstallRegistry", DisplayName = "Rob Run Analyzer", InstallLocation = analyzerDir },
            new InstalledApp { Source = "StartMenu", DisplayName = "Rob Run Analyzer", TargetPath = analyzerExe },
        ]).ToList();

        DiscoveryResult with = scenario.Engine(installed: Collected<List<InstalledApp>>.Ok(installed))
            .Run(new DiscoveryOptions { AnalyzerDirectory = analyzerDir }, null, CancellationToken.None);
        Assert.DoesNotContain(with.Candidates, c => c.DisplayName.Contains("Analyzer"));

        DiscoveryResult without = scenario.Engine(installed: Collected<List<InstalledApp>>.Ok(installed))
            .Run(new DiscoveryOptions(), null, CancellationToken.None);
        Assert.Contains(without.Candidates, c => c.DisplayName.Contains("Analyzer")); // proves the exclusion is what removed it
    }

    private static DiscoveryResult Run(SyntheticScenario s, List<ProcessRecord>? processes = null) =>
        s.Engine(processes: processes).Run(new DiscoveryOptions(), null, CancellationToken.None);

    [Fact]
    public void Helper_that_refers_to_the_game_is_potentially_related_with_documented_evidence()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        Candidate helper = Run(s).Candidates.Single(c => c.Pid == SyntheticScenario.HelperPid);

        Assert.Equal(Classification.PotentiallyRelated, helper.Classification);
        Assert.Equal(ConfidenceLevel.High, helper.Confidence);
        Assert.Contains(helper.Evidence, e => e.Code == "REF_COMMAND_LINE" && e.Strength == EvidenceStrength.Strong);
        Assert.Contains(helper.Evidence, e => e.Code == "REF_GAME_NAME_IN_EXECUTABLE" && e.Strength == EvidenceStrength.Moderate);
        Assert.Contains(helper.Evidence, e => e.Code == "WIN_OVERLAY_OVER_GAME" && e.Strength == EvidenceStrength.Weak);
        Assert.False(string.IsNullOrWhiteSpace(helper.Explanation));
        Assert.All(helper.Evidence, e => Assert.False(string.IsNullOrWhiteSpace(e.Summary)));
        Assert.Equal(OwnerDecision.Unclassified, helper.Decision); // never pre-approved
    }

    [Fact]
    public void A_suspicious_sounding_name_alone_changes_nothing()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        Candidate suspicious = Run(s).Candidates.Single(c => c.Pid == SyntheticScenario.SuspiciousPid);
        Assert.Equal(Classification.Unrelated, suspicious.Classification);
        Assert.Empty(suspicious.Evidence);
    }

    [Fact]
    public void Running_at_the_same_time_as_the_game_is_not_evidence()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        Candidate notePal = Run(s).Candidates.Single(c => c.Pid == SyntheticScenario.NotePalPid);
        Assert.Equal(Classification.Unrelated, notePal.Classification);
        Assert.Empty(notePal.Evidence);
    }

    [Fact]
    public void Overlay_window_and_close_start_time_alone_stay_unknown_with_low_confidence()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        ProcessRecord game = s.Processes.Single(p => p.Pid == SyntheticScenario.GamePid);
        var processes = new List<ProcessRecord>(s.Processes)
        {
            // An overlay program (think voice-chat overlay) started right after the game, with a graphics library.
            SyntheticScenario.Process(8000, SyntheticScenario.ShellPid, "CheatSheetNotes.exe", s.SuspiciousNameExe, $"\"{s.SuspiciousNameExe}\"", game.StartTimeUtc!.Value.AddSeconds(5),
                windows: [new WindowRecord { Pid = 8000, ClassName = "Overlay", Visible = true, TopMost = true, Layered = true, ClickThrough = true, Rect = new(0, 0, 1920, 1080) }]),
        };
        Candidate overlay = Run(s, processes).Candidates.Single(c => c.Pid == 8000);

        Assert.NotEqual(Classification.PotentiallyRelated, overlay.Classification);
        Assert.Equal(Classification.Unknown, overlay.Classification);
        Assert.Equal(ConfidenceLevel.Low, overlay.Confidence);
        Assert.All(overlay.Evidence, e => Assert.Equal(EvidenceStrength.Weak, e.Strength));
        Assert.Contains("circumstantial", overlay.Explanation);
    }

    [Fact]
    public void No_candidate_is_ever_labelled_a_cheat()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        DiscoveryResult result = Run(s);
        string json = Json.Serialize(result.Candidates.Select(c => new { c.Classification, c.Confidence }));
        Assert.DoesNotContain("cheat", json, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(["ConfirmedGame", "PotentiallyRelated", "Unrelated", "Unknown"], Enum.GetNames<Classification>());
    }

    [Fact]
    public void Process_started_by_the_game_inside_its_folder_is_high_confidence()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        Candidate crash = Run(s).Candidates.Single(c => c.Pid == SyntheticScenario.CrashPid);
        Assert.Equal(ConfidenceLevel.High, crash.Confidence);
        Assert.Contains(crash.Evidence, e => e.Code == "REL_STARTED_BY_GAME");
        Assert.Contains(crash.Evidence, e => e.Code == "LOC_INSIDE_GAME_FOLDER");
    }

    [Fact]
    public void Process_whose_data_was_denied_is_unknown_not_unrelated()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        DiscoveryResult result = Run(s);
        Candidate denied = result.Candidates.Single(c => c.Pid == 6000);
        Assert.Equal(Classification.Unknown, denied.Classification);
        Assert.Contains(denied.Limitations, l => l.Status == CollectionStatus.AccessDenied);
        Assert.Contains(result.Limitations, l => l.Area == "Process executable paths" && l.Status == CollectionStatus.AccessDenied);
    }

    [Fact]
    public void Without_an_identified_game_nothing_is_called_related()
    {
        using var temp = new TempDir();
        SyntheticScenario s = SyntheticScenario.Create(temp.Path);
        var processes = s.Processes.Where(p => p.Pid != SyntheticScenario.GamePid).ToList();
        DiscoveryResult result = s.Engine(processes: processes, installed: Collected<List<InstalledApp>>.Ok([])).Run(new DiscoveryOptions(), null, CancellationToken.None);
        Assert.Null(result.Game.Confirmed);
        Assert.All(result.Candidates, c => Assert.Equal(Classification.Unknown, c.Classification));
    }
}

public class ConfidenceScoringTests
{
    private static EvidenceItem Item(string group, EvidenceStrength strength) =>
        new() { Code = group + "_" + strength, Group = group, Strength = strength, Summary = $"{strength} item in {group}." };

    [Theory]
    [InlineData(new[] { "A:Strong", "B:Moderate" }, Classification.PotentiallyRelated, ConfidenceLevel.High)]
    [InlineData(new[] { "A:Strong", "B:Strong" }, Classification.PotentiallyRelated, ConfidenceLevel.High)]
    [InlineData(new[] { "A:Strong" }, Classification.PotentiallyRelated, ConfidenceLevel.Medium)]
    [InlineData(new[] { "A:Strong", "B:Weak" }, Classification.PotentiallyRelated, ConfidenceLevel.Medium)]
    [InlineData(new[] { "A:Moderate", "B:Moderate" }, Classification.PotentiallyRelated, ConfidenceLevel.Medium)]
    [InlineData(new[] { "A:Moderate", "B:Weak", "C:Weak" }, Classification.PotentiallyRelated, ConfidenceLevel.Medium)]
    [InlineData(new[] { "A:Moderate" }, Classification.PotentiallyRelated, ConfidenceLevel.Low)]
    [InlineData(new[] { "A:Moderate", "B:Weak" }, Classification.PotentiallyRelated, ConfidenceLevel.Low)]
    [InlineData(new[] { "A:Weak", "B:Weak", "C:Weak" }, Classification.Unknown, ConfidenceLevel.Low)]
    [InlineData(new[] { "A:Weak" }, Classification.Unknown, ConfidenceLevel.Low)]
    public void Scores_follow_the_documented_rules(string[] items, Classification classification, ConfidenceLevel confidence)
    {
        var evidence = items.Select(i => i.Split(':')).Select(p => Item(p[0], Enum.Parse<EvidenceStrength>(p[1]))).ToList();
        ScoreResult score = ConfidenceScorer.Score(evidence, dataComplete: true, gameIdentified: true);
        Assert.Equal(classification, score.Classification);
        Assert.Equal(confidence, score.Confidence);
        Assert.False(string.IsNullOrWhiteSpace(score.Explanation));
        foreach (EvidenceItem e in evidence.GroupBy(e => e.Group).Select(g => g.First())) Assert.Contains(e.Summary, score.Explanation);
    }

    [Fact]
    public void Two_items_resting_on_the_same_observation_count_once()
    {
        var evidence = new List<EvidenceItem> { Item("Location", EvidenceStrength.Moderate), Item("Location", EvidenceStrength.Moderate) };
        Assert.Equal(ConfidenceLevel.Low, ConfidenceScorer.Score(evidence, true, true).Confidence);
    }

    [Fact]
    public void No_evidence_is_unrelated_only_when_every_check_could_run()
    {
        Assert.Equal(Classification.Unrelated, ConfidenceScorer.Score([], dataComplete: true, gameIdentified: true).Classification);
        Assert.Equal(Classification.Unknown, ConfidenceScorer.Score([], dataComplete: false, gameIdentified: true).Classification);
        Assert.Equal(Classification.Unknown, ConfidenceScorer.Score([Item("A", EvidenceStrength.Strong)], true, gameIdentified: false).Classification);
    }
}

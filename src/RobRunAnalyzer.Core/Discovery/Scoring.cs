using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Core.Discovery;

public sealed record ScoreResult(Classification Classification, ConfidenceLevel Confidence, string Explanation);

/// <summary>
/// Turns evidence into a classification and a confidence level.
///
/// Rules (independent group = evidence that does not rest on the same observation):
///   High    - a strong item plus at least one more item of moderate or strong strength from a different group.
///   Medium  - one strong item alone; or moderate items from two different groups; or one moderate item
///             supported by weak items from two other groups.
///   Low     - a single moderate item, or weak items only.
///   Unknown - no evidence at all, or the checks could not be run.
///
/// Names, running at the same time as the game, graphics libraries, overlay windows and ordinary
/// Windows API use are never enough: each is either not evidence at all or weak, and weak evidence
/// alone never produces a "potentially related" classification.
/// </summary>
public static class ConfidenceScorer
{
    public static ScoreResult Score(IReadOnlyList<EvidenceItem> evidence, bool dataComplete, bool gameIdentified)
    {
        if (!gameIdentified)
            return new ScoreResult(Classification.Unknown, ConfidenceLevel.Unknown,
                "The game process has not been identified, so no relationship to it can be evaluated.");

        // Strongest item per independent group.
        var byGroup = evidence
            .GroupBy(e => e.Group, StringComparer.Ordinal)
            .Select(g => g.OrderByDescending(e => e.Strength).First())
            .ToList();
        int strong = byGroup.Count(e => e.Strength == EvidenceStrength.Strong);
        int moderate = byGroup.Count(e => e.Strength == EvidenceStrength.Moderate);
        int weak = byGroup.Count(e => e.Strength == EvidenceStrength.Weak);

        if (byGroup.Count == 0)
        {
            return dataComplete
                ? new ScoreResult(Classification.Unrelated, ConfidenceLevel.Unknown,
                    "No relationship indicators were observed. All discovery checks could be run for this application.")
                : new ScoreResult(Classification.Unknown, ConfidenceLevel.Unknown,
                    "No relationship indicators were observed, but some checks could not be run (see limitations), so the application is left as unknown rather than unrelated.");
        }

        string list = string.Join(" ", byGroup.OrderByDescending(e => e.Strength).Select(e => $"[{e.Strength}] {e.Summary}"));

        if (strong >= 1 && strong + moderate >= 2)
            return new ScoreResult(Classification.PotentiallyRelated, ConfidenceLevel.High,
                $"High confidence: {strong + moderate} independent indicators of moderate or strong strength support a relationship to the game, including {strong} strong. {list}");

        if (strong >= 1)
            return new ScoreResult(Classification.PotentiallyRelated, ConfidenceLevel.Medium,
                $"Medium confidence: one strong indicator supports a relationship, without independent confirmation. {list}");

        if (moderate >= 2)
            return new ScoreResult(Classification.PotentiallyRelated, ConfidenceLevel.Medium,
                $"Medium confidence: {moderate} independent moderate indicators suggest a relationship; none is conclusive. {list}");

        if (moderate == 1 && weak >= 2)
            return new ScoreResult(Classification.PotentiallyRelated, ConfidenceLevel.Medium,
                $"Medium confidence: one moderate indicator with {weak} independent circumstantial observations. {list}");

        if (moderate == 1)
            return new ScoreResult(Classification.PotentiallyRelated, ConfidenceLevel.Low,
                $"Low confidence: a single moderate indicator, not confirmed by anything else. {list}");

        return new ScoreResult(Classification.Unknown, ConfidenceLevel.Low,
            $"Low confidence: only weak or circumstantial observations exist. These are common among ordinary applications and are not treated as a relationship. {list}");
    }
}

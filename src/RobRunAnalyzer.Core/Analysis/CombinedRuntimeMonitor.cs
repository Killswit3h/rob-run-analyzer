using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Core.Analysis;

/// <summary>
/// Runs several monitors side by side and merges what they collected. A monitor that fails never hides the
/// others' results, and its own failure stays visible in the detail text and the limitations.
/// </summary>
public sealed class CombinedRuntimeMonitor(IAppLog log, params (string Name, IRuntimeMonitor Monitor)[] parts) : IRuntimeMonitor
{
    public async Task<RuntimeCapture> RunAsync(RuntimeTargets targets, TimeSpan duration, bool preferEtw, IProgress<RuntimeEvent>? live, CancellationToken stop)
    {
        RuntimeCapture[] captures = await Task.WhenAll(parts.Select(p => RunPart(p.Name, p.Monitor))).ConfigureAwait(false);

        var limitations = new List<Limitation>();
        for (int i = 0; i < parts.Length; i++)
        {
            if (captures[i].Status is not (CollectionStatus.Success or CollectionStatus.NoDataFound))
                limitations.Add(new Limitation(parts[i].Name, captures[i].Status, captures[i].Detail));
            limitations.AddRange(captures[i].Limitations);
        }

        return new RuntimeCapture
        {
            StartedUtc = captures.Min(c => c.StartedUtc),
            FinishedUtc = captures.Max(c => c.FinishedUtc),
            Mode = string.Join(" + ", captures.Select(c => c.Mode)),
            Status = Merge(captures.Select(c => c.Status).ToList()),
            Detail = string.Join(" ", parts.Zip(captures, (p, c) => $"{p.Name} ({c.Status}): {c.Detail}")),
            Events = captures.SelectMany(c => c.Events).OrderBy(e => e.TimeUtc).ToList(),
            Limitations = limitations,
            StoppedEarly = captures.Any(c => c.StoppedEarly),
        };

        async Task<RuntimeCapture> RunPart(string name, IRuntimeMonitor monitor)
        {
            DateTime started = DateTime.UtcNow;
            try
            {
                return await Task.Run(() => monitor.RunAsync(targets, duration, preferEtw, live, stop), CancellationToken.None).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                log.Error("runtime", name + " failed", ex);
                return new RuntimeCapture
                {
                    StartedUtc = started, FinishedUtc = DateTime.UtcNow, Mode = name + " failed",
                    Status = CollectionStatus.Failed, Detail = $"{ex.GetType().Name}: {ex.Message}",
                    StoppedEarly = stop.IsCancellationRequested,
                };
            }
        }
    }

    /// <summary>Success when any part collected data; otherwise the most serious problem, so a failure is never shown as "nothing found".</summary>
    private static CollectionStatus Merge(List<CollectionStatus> statuses)
    {
        CollectionStatus[] order = [CollectionStatus.Success, CollectionStatus.Failed, CollectionStatus.AccessDenied, CollectionStatus.DataUnavailable];
        foreach (CollectionStatus status in order)
            if (statuses.Contains(status)) return status;
        return CollectionStatus.NoDataFound;
    }
}

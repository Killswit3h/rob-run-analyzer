using System.Net;
using System.Text;
using RobRunAnalyzer.Core.Models;
using RobRunAnalyzer.Core.Recovery;
using RobRunAnalyzer.Core.Storage;

namespace RobRunAnalyzer.Core.Reporting;

public static class HtmlReport
{
    private const string Style = """
        :root{color-scheme:dark}
        body{background:#14161a;color:#dfe3ea;font:14px/1.5 "Segoe UI",system-ui,sans-serif;margin:0;padding:0 0 60px}
        header{background:#1c1f25;border-bottom:1px solid #2c313a;padding:22px 34px}
        h1{font-size:22px;margin:0 0 4px}
        h2{font-size:17px;margin:34px 0 10px;padding-top:14px;border-top:1px solid #2c313a}
        h3{font-size:14.5px;margin:18px 0 6px;color:#f1f3f6}
        main{padding:0 34px;max-width:1280px}
        table{border-collapse:collapse;width:100%;margin:8px 0 14px;font-size:13px}
        th,td{text-align:left;padding:5px 9px;border-bottom:1px solid #272b33;vertical-align:top;word-break:break-word}
        th{color:#9aa3b2;font-weight:600;background:#191c21}
        code,.mono{font-family:Consolas,"Cascadia Mono",monospace;font-size:12.5px}
        .muted{color:#9aa3b2}
        .tag{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;border:1px solid #3a404b;margin-right:4px;white-space:nowrap}
        .game{border-color:#3d8bd4;color:#8cc4f5}.high{border-color:#d4883d;color:#f0b877}.medium{border-color:#b9a13a;color:#e2cf74}
        .low{border-color:#5d6675;color:#aeb6c4}.ok{border-color:#3f9a63;color:#86d3a4}.bad{border-color:#c0504d;color:#f09c99}
        .box{background:#1a1d22;border:1px solid #2c313a;border-radius:6px;padding:12px 16px;margin:10px 0}
        .warn{background:#2a2414;border:1px solid #6b5a1e;border-radius:6px;padding:12px 16px;margin:14px 0;color:#f0dc9a}
        .synthetic{background:#3a1d1d;border:2px solid #c0504d;border-radius:6px;padding:14px 18px;margin:16px 0;color:#ffc9c6;font-weight:600}
        ul.tree,ul.tree ul{list-style:none;margin:0;padding-left:20px;border-left:1px solid #343a45}
        ul.tree{border-left:none;padding-left:0}
        ul.tree li{margin:2px 0}
        nav a{color:#8cc4f5;text-decoration:none;margin-right:14px;font-size:13px;white-space:nowrap}
        a{color:#8cc4f5}
        details{margin:6px 0}summary{cursor:pointer;color:#c9d0db}
        .hyp{color:#e2cf74}.obs{color:#86d3a4}
        """;

    private static string E(object? value) => WebUtility.HtmlEncode(value?.ToString() ?? "");

    private static string Status(CollectionStatus status) => status switch
    {
        CollectionStatus.Success => "<span class=\"tag ok\">Collection successful</span>",
        CollectionStatus.NoDataFound => "<span class=\"tag low\">No data found</span>",
        CollectionStatus.DataUnavailable => "<span class=\"tag medium\">Data unavailable</span>",
        CollectionStatus.AccessDenied => "<span class=\"tag bad\">Access denied</span>",
        _ => "<span class=\"tag bad\">Collection failed</span>",
    };

    private static string ClassTag(Candidate c) => c.Classification switch
    {
        Classification.ConfirmedGame => "<span class=\"tag game\">Confirmed game</span>",
        Classification.PotentiallyRelated => "<span class=\"tag " + c.Confidence.ToString().ToLowerInvariant() + "\">Potentially related application</span>",
        Classification.Unrelated => "<span class=\"tag low\">Unrelated application</span>",
        _ => "<span class=\"tag low\">Unknown</span>",
    };

    private static string ConfidenceTag(ConfidenceLevel level) => level switch
    {
        ConfidenceLevel.High => "<span class=\"tag high\">High confidence</span>",
        ConfidenceLevel.Medium => "<span class=\"tag medium\">Medium confidence</span>",
        ConfidenceLevel.Low => "<span class=\"tag low\">Low confidence</span>",
        _ => "<span class=\"tag low\">Unknown</span>",
    };

    private static string Page(string title, bool synthetic, string body) =>
        $"<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{E(title)}</title><style>{Style}</style></head><body>" +
        body + "</body></html>";

    private static string SyntheticBanner(bool synthetic) => synthetic
        ? "<div class=\"synthetic\">SAMPLE REPORT - SYNTHETIC DATA. Every process, file and event in this report was generated from test fixtures to show the report layout. It does not describe any real computer, game or application.</div>"
        : "";

    public static string Summary(AnalysisResult r, List<Candidate> approved, IReadOnlyList<AuditEntry> audit)
    {
        DiscoveryResult d = r.Discovery;
        var sb = new StringBuilder();
        var related = d.Candidates.Where(c => c.Classification == Classification.PotentiallyRelated).ToList();
        var unknown = d.Candidates.Where(c => c.Classification == Classification.Unknown).ToList();
        int unrelated = d.Candidates.Count(c => c.Classification == Classification.Unrelated);
        List<Limitation> limitations = ReportWriter.AllLimitations(r);

        sb.Append("<header><h1>Rob Run Analyzer - Analysis Report</h1>")
          .Append($"<div class=\"muted\">Generated {E(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"))} local time · session {E(r.SessionId)} · analyzer {E(d.System.AnalyzerVersion)} · {E(d.System.OsDescription)} ({E(d.System.MachineArchitecture)}) · {(d.System.IsElevated ? "run as administrator" : "run without administrator rights")}</div>")
          .Append("<nav style=\"margin-top:10px\">");
        string[] sections = ["Executive summary", "Confirmed Rob Run process", "Discovered applications", "Classification and confidence", "Evidence", "Process relationship graph", "Installation locations", "Executable inventory", "DLL and dependency inventory", "Runtime event timeline", "Network metadata", "Binary architecture findings", "Source recovery assessment", "ESP architecture indicators", "Input and targeting architecture indicators", "Collection limitations"];
        for (int i = 0; i < sections.Length; i++) sb.Append($"<a href=\"#s{i + 1}\">{i + 1}. {E(sections[i])}</a>");
        sb.Append("</nav></header><main>").Append(SyntheticBanner(d.SyntheticData));

        // 1 ---------------------------------------------------------------
        sb.Append("<h2 id=\"s1\">1. Executive summary</h2><div class=\"box\">");
        sb.Append(d.Game.Confirmed is { } g
            ? $"<p>The game process was identified: <b>{E(g.Process.Name)}</b> (PID {g.Process.Pid}). {E(g.Explanation)}</p>"
            : $"<p><b>The game process was not confirmed.</b> {E(d.Game.Explanation)}</p>");
        sb.Append($"<p>{d.Processes.Count} running processes were examined. {related.Count} application(s) were classified as potentially related to the game, {unknown.Count} as unknown and {unrelated} as unrelated. ")
          .Append($"The owner approved {approved.Count} application(s) for deeper analysis.</p>");
        if (approved.Count > 0)
        {
            sb.Append("<ul>");
            foreach (Candidate c in approved)
            {
                RecoveryResult? rec = r.Recovery.FirstOrDefault(x => x.CandidateId == c.Id);
                ApplicationInventory? inv = r.Inventories.FirstOrDefault(x => x.CandidateId == c.Id);
                sb.Append($"<li><b>{E(c.DisplayName)}</b>: {ConfidenceTag(c.Confidence)} {(inv is null ? "inventory not run" : $"{inv.Files.Count} files inventoried")}; ")
                  .Append(rec is null ? "source recovery not run." : $"source recovery class {(int)rec.Classification}.").Append("</li>");
            }
            sb.Append("</ul>");
        }
        sb.Append($"<p>Analysis stages completed: {(r.CompletedStages.Count == 0 ? "none (discovery only)" : E(string.Join(", ", r.CompletedStages)))}.")
          .Append(r.Cancelled ? " <span class=\"tag bad\">The analysis was stopped before it finished.</span>" : "").Append("</p>");
        sb.Append($"<p>{limitations.Count} collection limitation(s) are listed in section 16.</p>");
        sb.Append("<p class=\"muted\">This tool reports relationships and architecture. It does not decide whether an application is a cheat, and no application in this report is labelled as one.</p></div>");

        // 2 ---------------------------------------------------------------
        sb.Append("<h2 id=\"s2\">2. Confirmed Rob Run process</h2>");
        if (d.Game.Confirmed is { } game)
        {
            ProcessRecord p = game.Process;
            sb.Append("<table>")
              .Append(Row("Process", $"{E(p.Name)} (PID {p.Pid}, parent PID {p.ParentPid})"))
              .Append(Row("Executable", $"<code>{E(p.ExecutablePath.Value)}</code>"))
              .Append(Row("Started (UTC)", E(p.StartTimeUtc?.ToString("u"))))
              .Append(Row("Architecture", E(p.Architecture)))
              .Append(Row("SHA-256", $"<code>{E(p.File?.Sha256.Value ?? p.File?.Sha256.Status.ToString())}</code>"))
              .Append(Row("Signature", E(p.File?.Signature.State) + (p.File?.Signature.Publisher is { } pub ? " - " + E(pub) : "")))
              .Append(Row("Product / version", E(p.File?.ProductName) + " / " + E(p.File?.FileVersion)))
              .Append(Row("Unity scripting backend", E(game.UnityBackend ?? "not determined")))
              .Append(Row("How it was confirmed", E(game.Explanation)))
              .Append("</table><h3>Indicators</h3><ul>");
            foreach (GameIndicator i in game.Indicators) sb.Append($"<li><span class=\"tag low\">{E(i.Group)}</span> {E(i.Summary)}</li>");
            sb.Append("</ul>");
        }
        else sb.Append($"<div class=\"warn\">{E(d.Game.Explanation)}</div>");
        var others = d.Game.Assessments.Where(a => a != d.Game.Confirmed).ToList();
        if (others.Count > 0)
        {
            sb.Append("<h3>Other processes assessed as possible game processes</h3><table><tr><th>Process</th><th>PID</th><th>Assessment</th></tr>");
            foreach (GameAssessment a in others.Take(25)) sb.Append($"<tr><td>{E(a.Process.Name)}</td><td>{a.Process.Pid}</td><td>{E(a.Explanation)}</td></tr>");
            sb.Append("</table>");
        }

        // 3 ---------------------------------------------------------------
        sb.Append("<h2 id=\"s3\">3. Discovered applications</h2>");
        sb.Append("<table><tr><th>Application</th><th>PID</th><th>Executable</th><th>Publisher / signature</th><th>Classification</th><th>Owner decision</th></tr>");
        foreach (Candidate c in d.Candidates.Where(c => c.Classification != Classification.Unrelated))
            sb.Append($"<tr><td>{E(c.DisplayName)}</td><td>{E(c.Pid)}</td><td><code>{E(c.ExecutablePath ?? "(not available)")}</code></td><td>{E(c.Process?.File?.Signature.Publisher ?? c.Process?.File?.CompanyName ?? c.Installed?.Publisher)} <span class=\"muted\">{E(c.Process?.File?.Signature.State)}</span></td><td>{ClassTag(c)}</td><td>{E(c.Decision)}</td></tr>");
        sb.Append($"</table><p class=\"muted\">{unrelated} further running application(s) showed no relationship indicators and were classified as unrelated. They are listed in application-discovery.json and processes.json.</p>");

        // 4 ---------------------------------------------------------------
        sb.Append("<h2 id=\"s4\">4. Candidate classification and confidence scores</h2>");
        sb.Append("<div class=\"box muted\">High: a strong indicator plus at least one more independent indicator of moderate or strong strength. Medium: one strong indicator alone, or moderate indicators from two independent groups, or one moderate indicator with two independent weak ones. Low: a single moderate indicator, or weak indicators only. Unknown: no evidence, or checks could not run. A suspicious-sounding name, running at the same time as the game, using graphics libraries, having an overlay window, or calling ordinary Windows APIs is never enough on its own.</div>");
        sb.Append("<table><tr><th>Application</th><th>Classification</th><th>Confidence</th><th>Written explanation</th></tr>");
        foreach (Candidate c in d.Candidates.Where(c => c.Classification != Classification.Unrelated))
            sb.Append($"<tr><td>{E(c.DisplayName)}</td><td>{ClassTag(c)}</td><td>{ConfidenceTag(c.Confidence)}</td><td>{E(c.Explanation)}</td></tr>");
        sb.Append("</table>");

        // 5 ---------------------------------------------------------------
        sb.Append("<h2 id=\"s5\">5. Evidence supporting each classification</h2>");
        foreach (Candidate c in d.Candidates.Where(c => c.Classification is Classification.PotentiallyRelated or Classification.ConfirmedGame || c.Evidence.Count > 0))
        {
            sb.Append($"<h3>{E(c.DisplayName)} {ClassTag(c)}</h3>");
            if (c.Evidence.Count == 0) { sb.Append("<p class=\"muted\">No evidence items.</p>"); continue; }
            sb.Append("<table><tr><th>Strength</th><th>Independent group</th><th>Observation</th><th>Recorded values</th></tr>");
            foreach (EvidenceItem e in c.Evidence)
                sb.Append($"<tr><td>{E(e.Strength)}</td><td>{E(e.Group)}</td><td>{E(e.Summary)} <span class=\"muted mono\">[{E(e.Code)}]</span></td><td class=\"mono\">{E(string.Join("; ", e.Observations.Select(kv => kv.Key + "=" + kv.Value)))}</td></tr>");
            sb.Append("</table>");
            if (c.ChecksPerformed.Count > 0) sb.Append($"<p class=\"muted\">Checks run: {E(string.Join("; ", c.ChecksPerformed))}.</p>");
            foreach (Limitation l in c.Limitations) sb.Append($"<p>{Status(l.Status)} {E(l.Area)}: {E(l.Detail)}</p>");
        }

        // 6 ---------------------------------------------------------------
        sb.Append("<h2 id=\"s6\">6. Process relationship graph</h2><p class=\"muted\">Branches that contain the game or a potentially related application. The complete tree is in process-tree.json.</p>");
        var relevant = d.ProcessTree.Select(Prune).Where(n => n is not null).ToList();
        if (relevant.Count == 0) sb.Append("<p class=\"muted\">No game or related application was identified, so there is no branch to show.</p>");
        else { sb.Append("<ul class=\"tree\">"); foreach (ProcessTreeNode? n in relevant) Tree(sb, n!); sb.Append("</ul>"); }

        // 7 ---------------------------------------------------------------
        sb.Append("<h2 id=\"s7\">7. Installation locations</h2><table><tr><th>Application</th><th>Location</th><th>Source</th></tr>");
        foreach (Candidate c in d.Candidates.Where(c => c.Classification is Classification.ConfirmedGame or Classification.PotentiallyRelated))
        {
            if (c.ExecutablePath is not null) sb.Append($"<tr><td>{E(c.DisplayName)}</td><td><code>{E(Infrastructure.TextUtil.DirectoryOf(c.ExecutablePath))}</code></td><td>Executable path of the running process</td></tr>");
            if (c.Installed is not null) sb.Append($"<tr><td>{E(c.DisplayName)}</td><td><code>{E(c.Installed.InstallLocation ?? c.Installed.TargetPath)}</code></td><td>{E(c.Installed.Source)}</td></tr>");
        }
        foreach (ApplicationInventory inv in r.Inventories)
            foreach (string root in inv.Roots) sb.Append($"<tr><td>{E(inv.DisplayName)}</td><td><code>{E(root)}</code></td><td>Inventoried folder</td></tr>");
        sb.Append("</table>");
        sb.Append($"<p>Installation metadata: {Status(d.InstalledApps.Status)} {E(d.InstalledApps.Value?.Count ?? 0)} uninstall-registry and Start Menu entries read.</p>");

        // 8 ---------------------------------------------------------------
        sb.Append("<h2 id=\"s8\">8. Executable inventory</h2>");
        if (r.Inventories.Count == 0) sb.Append("<p class=\"muted\">No application was inventoried. Inventory runs only for applications the owner has approved.</p>");
        foreach (ApplicationInventory inv in r.Inventories)
        {
            sb.Append($"<h3>{E(inv.DisplayName)} {Status(inv.Status)}</h3>");
            sb.Append($"<p>{inv.Files.Count} files in {inv.Roots.Count} folder(s); {inv.Errors.Count} read error(s); {inv.Files.Count(f => f.DuplicateOf is not null)} duplicate(s) by SHA-256. ")
              .Append(inv.Integrity is null ? "Integrity re-check not run." : E(inv.Integrity.Detail)).Append("</p>");
            sb.Append("<table><tr><th>Category</th><th>Files</th><th>Total size</th></tr>");
            foreach (var group in inv.Files.GroupBy(f => f.Category).OrderByDescending(x => x.Count()))
                sb.Append($"<tr><td>{E(group.Key)}</td><td>{group.Count()}</td><td>{Size(group.Sum(f => f.File.Size ?? 0))}</td></tr>");
            sb.Append("</table>");
            var exes = inv.Files.Where(f => f.Category is "EXE" or "SYS").Take(200).ToList();
            if (exes.Count > 0)
            {
                sb.Append("<table><tr><th>File</th><th>Size</th><th>Modified (UTC)</th><th>Arch</th><th>Version</th><th>Description</th><th>Signature / publisher</th><th>SHA-256</th></tr>");
                foreach (InventoryFile f in exes) sb.Append(FileRow(f));
                sb.Append("</table>");
            }
            if (inv.Errors.Count > 0)
            {
                sb.Append($"<details><summary>{inv.Errors.Count} file access error(s)</summary><table><tr><th>Path</th><th>Status</th><th>Detail</th></tr>");
                foreach (InventoryError e in inv.Errors.Take(300)) sb.Append($"<tr><td><code>{E(e.Path)}</code></td><td>{Status(e.Status)}</td><td>{E(e.Detail)}</td></tr>");
                sb.Append("</table></details>");
            }
        }

        // 9 ---------------------------------------------------------------
        sb.Append("<h2 id=\"s9\">9. DLL and dependency inventory</h2>");
        if (r.Inventories.Count == 0) sb.Append("<p class=\"muted\">Not run.</p>");
        foreach (ApplicationInventory inv in r.Inventories)
        {
            var dlls = inv.Files.Where(f => f.Category == "DLL").ToList();
            sb.Append($"<h3>{E(inv.DisplayName)}: {dlls.Count} DLL file(s)</h3>");
            if (dlls.Count > 0)
            {
                sb.Append("<details" + (dlls.Count <= 40 ? " open" : "") + "><summary>DLL files</summary><table><tr><th>File</th><th>Size</th><th>Modified (UTC)</th><th>Arch</th><th>Version</th><th>Description</th><th>Signature / publisher</th><th>SHA-256</th></tr>");
                foreach (InventoryFile f in dlls.Take(500)) sb.Append(FileRow(f));
                sb.Append("</table></details>");
            }
            var appBinaries = r.Binaries.Where(b => inv.Files.Any(f => string.Equals(f.File.Path, b.Path, StringComparison.OrdinalIgnoreCase)) && b.Imports.Count + (b.Managed?.References.Count ?? 0) > 0).Take(60);
            foreach (BinaryReport b in appBinaries)
            {
                sb.Append($"<details><summary>Imports of {E(Path.GetFileName(b.Path))}: {b.Imports.Count} libraries, {b.Imports.Sum(i => i.Functions.Count)} functions")
                  .Append(b.Managed is null ? "" : $", {b.Managed.References.Count} .NET references").Append("</summary><table><tr><th>Library</th><th>Functions</th></tr>");
                foreach (ImportedLibrary i in b.Imports)
                    sb.Append($"<tr><td class=\"mono\">{E(i.Name)}{(i.DelayLoaded ? " <span class=\"muted\">(delay-loaded)</span>" : "")}</td><td class=\"mono\">{E(string.Join(", ", i.Functions.Take(60)))}{(i.Functions.Count > 60 ? $" … (+{i.Functions.Count - 60})" : "")}</td></tr>");
                if (b.Managed is not null)
                    sb.Append($"<tr><td>.NET references</td><td class=\"mono\">{E(string.Join("; ", b.Managed.References))}</td></tr>");
                sb.Append("</table></details>");
            }
        }
        sb.Append("<p class=\"muted\">Loaded modules of every running process are in modules.csv; complete import and export lists are in dependencies.json.</p>");

        // 10 --------------------------------------------------------------
        sb.Append("<h2 id=\"s10\">10. Runtime event timeline</h2>");
        if (r.Runtime is null) sb.Append("<p class=\"muted\">Run-time monitoring was not run for this report.</p>");
        else
        {
            RuntimeCapture rt = r.Runtime;
            sb.Append($"<p>{Status(rt.Status)} Mode: <b>{E(rt.Mode)}</b>. {E(rt.Detail)} Window: {E(rt.StartedUtc.ToString("u"))} to {E(rt.FinishedUtc.ToString("u"))}{(rt.StoppedEarly ? " (stopped early)" : "")}. {rt.Events.Count} event(s).</p>");
            if (rt.Events.Count > 0)
            {
                sb.Append("<table><tr><th>Event kind</th><th>Count</th></tr>");
                foreach (var group in rt.Events.GroupBy(e => e.Kind).OrderByDescending(x => x.Count())) sb.Append($"<tr><td>{E(group.Key)}</td><td>{group.Count()}</td></tr>");
                sb.Append("</table><details open><summary>Timeline (first 600 events; all events are in runtime-events.json)</summary><table><tr><th>Time (UTC)</th><th>Kind</th><th>PID</th><th>Process</th><th>Subject</th><th>Detail</th><th>Source</th></tr>");
                foreach (RuntimeEvent e in rt.Events.OrderBy(e => e.TimeUtc).Take(600))
                    sb.Append($"<tr><td class=\"mono\">{E(e.TimeUtc.ToString("HH:mm:ss.fff"))}</td><td>{E(e.Kind)}</td><td>{e.Pid}</td><td>{E(e.ProcessName)}</td><td class=\"mono\">{E(e.Subject)}</td><td>{E(e.Detail)}</td><td>{E(e.Source)}</td></tr>");
                sb.Append("</table></details>");
            }
        }

        // 11 --------------------------------------------------------------
        sb.Append("<h2 id=\"s11\">11. Network metadata</h2>");
        var net = r.Runtime?.Events.Where(e => e.Kind is RuntimeEventKind.NetworkConnection or RuntimeEventKind.DnsQuery).ToList() ?? [];
        if (r.Runtime is null) sb.Append("<p class=\"muted\">Not run.</p>");
        else if (net.Count == 0) sb.Append("<p>No network connection or DNS metadata was recorded for the watched processes during the monitoring window. See section 16 for what could not be collected.</p>");
        else
        {
            sb.Append("<p class=\"muted\">Connection metadata only (endpoints, ports, protocol). Traffic content is never captured or decrypted.</p><table><tr><th>Process</th><th>Kind</th><th>Endpoint / name</th><th>Times seen</th><th>First seen (UTC)</th></tr>");
            foreach (var group in net.GroupBy(e => (e.ProcessName, e.Kind, e.Subject)).OrderBy(x => x.Min(e => e.TimeUtc)).Take(400))
                sb.Append($"<tr><td>{E(group.Key.ProcessName)}</td><td>{E(group.Key.Kind)}</td><td class=\"mono\">{E(group.Key.Subject)}</td><td>{group.Count()}</td><td class=\"mono\">{E(group.Min(e => e.TimeUtc).ToString("HH:mm:ss"))}</td></tr>");
            sb.Append("</table>");
        }

        // 12 --------------------------------------------------------------
        sb.Append("<h2 id=\"s12\">12. Binary architecture findings</h2>");
        if (r.GameBinary is { } gb)
        {
            sb.Append("<h3>Game executable (analysed separately from external applications)</h3>");
            BinaryBlock(sb, gb);
        }
        if (r.Binaries.Count == 0) sb.Append("<p class=\"muted\">No approved application binaries were analysed.</p>");
        foreach (ApplicationInventory inv in r.Inventories)
        {
            var appBinaries = r.Binaries.Where(b => inv.Files.Any(f => string.Equals(f.File.Path, b.Path, StringComparison.OrdinalIgnoreCase))).ToList();
            sb.Append($"<h3>{E(inv.DisplayName)}: {appBinaries.Count} binary file(s) analysed</h3>");
            sb.Append("<table><tr><th>Kind</th><th>Files</th></tr>");
            foreach (var group in appBinaries.GroupBy(b => b.PrimaryKind).OrderByDescending(x => x.Count())) sb.Append($"<tr><td>{E(group.Key)}</td><td>{group.Count()}</td></tr>");
            sb.Append("</table>");
            foreach (BinaryReport b in appBinaries.Take(40)) BinaryBlock(sb, b);
            if (appBinaries.Count > 40) sb.Append($"<p class=\"muted\">{appBinaries.Count - 40} more file(s) are in binary-analysis.json.</p>");
        }

        // 13 --------------------------------------------------------------
        sb.Append("<h2 id=\"s13\">13. Source recovery assessment</h2>");
        sb.Append("<div class=\"box muted\">Classes: 1 original source files available and authorised · 2 readable managed-code reconstruction · 3 native pseudocode reconstruction · 4 partial metadata or symbols · 5 insufficient information. Reconstructed C# and pseudocode are decompiler output. They are never the original source.</div>");
        if (r.Recovery.Count == 0) sb.Append("<p class=\"muted\">Source recovery was not run.</p>");
        foreach (RecoveryResult rec in r.Recovery)
        {
            sb.Append($"<h3>{E(rec.DisplayName)} <span class=\"tag medium\">Class {(int)rec.Classification}</span></h3><p>{E(rec.Explanation)}</p>");
            if (rec.Binaries.Count > 0)
            {
                sb.Append("<table><tr><th>File</th><th>Method</th><th>Status</th><th>Result</th></tr>");
                foreach (BinaryRecovery b in rec.Binaries)
                    sb.Append($"<tr><td class=\"mono\">{E(Path.GetFileName(b.Path))}</td><td>{E(b.Method)}{(b.Tool is null ? "" : "<br><span class=\"muted\">" + E(b.Tool) + "</span>")}</td><td>{Status(b.Status)}</td><td>{E(b.Detail)} {E(string.Join(" ", b.Notes))}</td></tr>");
                sb.Append("</table>");
            }
        }
        sb.Append("<p>Details and file listings: <a href=\"decompilation-report.html\">decompilation-report.html</a>.</p>");

        // 14 / 15 ---------------------------------------------------------
        Indicators(sb, r, approved, "ESP", 14, "ESP architecture indicators",
            "Observable characteristics relevant to how an application could present information over a game. Player positions, entity data and game memory are not read by this tool.");
        Indicators(sb, r, approved, "Input", 15, "Input and targeting architecture indicators",
            "Observable input-related libraries, API imports and configuration names. No input is generated or intercepted by this tool.");

        // 16 --------------------------------------------------------------
        sb.Append("<h2 id=\"s16\">16. Collection limitations</h2>");
        if (limitations.Count == 0) sb.Append("<p>No limitations were recorded.</p>");
        else
        {
            sb.Append("<table><tr><th>Area</th><th>Status</th><th>Detail</th></tr>");
            foreach (Limitation l in limitations) sb.Append($"<tr><td>{E(l.Area)}</td><td>{Status(l.Status)}</td><td>{E(l.Detail)}</td></tr>");
            sb.Append("</table>");
        }
        sb.Append("<div class=\"box muted\"><b>By design this tool does not:</b> inject code into other processes, read or modify game memory, dump protected process memory, install kernel drivers, bypass anti-cheat or software protection, capture credentials or tokens, intercept or decrypt communications, run discovered programs, or send data off this computer. ")
          .Append("Handle-level relationships between processes (which process has opened which) are not collected because Windows offers no documented API for it.</div>");
        sb.Append($"<details><summary>Audit log ({audit.Count} entries; also in audit-log.json)</summary><table><tr><th>Time (UTC)</th><th>Action</th><th>Detail</th></tr>");
        foreach (AuditEntry a in audit.OrderBy(a => a.Id).TakeLast(400)) sb.Append($"<tr><td class=\"mono\">{E(a.TimeUtc.ToString("u"))}</td><td class=\"mono\">{E(a.Action)}</td><td>{E(a.Detail)}</td></tr>");
        sb.Append("</table></details></main>");
        return Page("Rob Run Analyzer report", d.SyntheticData, sb.ToString());
    }

    private static void Indicators(StringBuilder sb, AnalysisResult r, List<Candidate> approved, string section, int number, string title, string intro)
    {
        sb.Append($"<h2 id=\"s{number}\">{number}. {E(title)}</h2><p class=\"muted\">{E(intro)}</p>");
        var items = r.Indicators.Where(i => i.Section == section).ToList();
        if (items.Count == 0) { sb.Append("<p class=\"muted\">Not run: indicators are documented only for approved applications after analysis.</p>"); return; }
        foreach (Candidate c in approved)
        {
            var mine = items.Where(i => i.CandidateId == c.Id).ToList();
            if (mine.Count == 0) continue;
            sb.Append($"<h3>{E(c.DisplayName)}</h3><h3 class=\"obs\" style=\"font-size:13px\">Verified observations</h3><table><tr><th>Category</th><th>Observation</th><th>Where it was read</th></tr>");
            foreach (IndicatorItem i in mine.Where(i => i.Verified)) sb.Append($"<tr><td>{E(i.Category)}</td><td>{E(i.Statement)}</td><td class=\"mono muted\">{E(i.Source)}</td></tr>");
            sb.Append("</table>");
            var hypotheses = mine.Where(i => !i.Verified).ToList();
            sb.Append("<h3 class=\"hyp\" style=\"font-size:13px\">Hypotheses (not verified)</h3>");
            if (hypotheses.Count == 0) sb.Append("<p class=\"muted\">None.</p>");
            else { sb.Append("<ul>"); foreach (IndicatorItem i in hypotheses) sb.Append($"<li class=\"hyp\">{E(i.Statement)}</li>"); sb.Append("</ul>"); }
        }
    }

    private static void BinaryBlock(StringBuilder sb, BinaryReport b)
    {
        sb.Append($"<details><summary><span class=\"mono\">{E(Path.GetFileName(b.Path))}</span> - {E(b.PrimaryKind)}, {E(b.Architecture)} {E(b.Format)} {(b.Status == CollectionStatus.Success ? "" : Status(b.Status))}</summary><table>");
        sb.Append(Row("Path", $"<code>{E(b.Path)}</code>"));
        if (b.Status != CollectionStatus.Success) sb.Append(Row("Status", Status(b.Status) + " " + E(b.StatusDetail)));
        sb.Append(Row("Identification", string.Join("<br>", b.Kinds.Select(k => $"<b>{E(k.Kind)}</b>: {E(k.Evidence)}"))));
        sb.Append(Row("Compiler / toolchain", b.Compiler.Count == 0 ? "<span class=\"muted\">not identified</span>" : E(string.Join("; ", b.Compiler))));
        sb.Append(Row("Runtime", b.Runtime.Count == 0 ? "<span class=\"muted\">not identified</span>" : E(string.Join("; ", b.Runtime))));
        sb.Append(Row("Subsystem / linker / link time (UTC)", $"{E(b.Subsystem)} / {E(b.LinkerVersion)} / {E(b.LinkTimestampUtc?.ToString("u") ?? "not reported")}"));
        if (b.Frameworks.Count > 0) sb.Append(Row("Libraries and frameworks", E(string.Join("; ", b.Frameworks))));
        sb.Append(Row("Debug data", b.Debug.HasDebugDirectory ? $"PDB reference: <code>{E(b.Debug.PdbPath ?? "none")}</code>; PDB beside binary: {(b.Debug.PdbFoundBesideBinary ? "yes" : "no")}; entries: {E(string.Join(", ", b.Debug.EntryTypes))}" : "no debug directory"));
        sb.Append(Row("Exports", b.Exports.Count == 0 ? "none" : $"{b.Exports.Count}: <span class=\"mono\">{E(string.Join(", ", b.Exports.Take(40)))}{(b.Exports.Count > 40 ? " …" : "")}</span>"));
        sb.Append(Row("Sections", "<span class=\"mono\">" + E(string.Join("; ", b.Sections.Select(s => $"{s.Name} {Size(s.RawSize)} H={s.Entropy:0.00} {s.Characteristics}"))) + "</span>"));
        if (b.Resources.Count > 0) sb.Append(Row("Embedded resources", E(string.Join("; ", b.Resources.Take(30)))));
        if (b.Managed is { } m)
            sb.Append(Row(".NET metadata", $"Assembly {E(m.AssemblyName)} {E(m.AssemblyVersion)}; {m.TypeCount} types, {m.MethodCount} methods; namespaces: <span class=\"mono\">{E(string.Join(", ", m.Namespaces.Take(30)))}</span>" + (m.PInvokeModules.Count > 0 ? $"; P/Invoke into: <span class=\"mono\">{E(string.Join(", ", m.PInvokeModules))}</span>" : "")));
        if (b.ProtectionHints.Count > 0) sb.Append(Row("Packing / protection indicators", E(string.Join(" ", b.ProtectionHints))));
        foreach (ExternalToolResult tool in b.ExternalTools)
            sb.Append(Row(E(tool.Tool), Status(tool.Status) + " " + (tool.Status == CollectionStatus.Success ? "<span class=\"mono\">" + E(string.Join("; ", DieRunner.Summarize(tool.Output))) + "</span>" : E(tool.Detail))));
        if (b.Limitations.Count > 0) sb.Append(Row("Limitations", E(string.Join(" ", b.Limitations))));
        sb.Append("</table></details>");
    }

    public static string Decompilation(AnalysisResult r, IReadOnlyDictionary<string, string> copied)
    {
        var sb = new StringBuilder();
        sb.Append("<header><h1>Rob Run Analyzer - Decompilation Report</h1><div class=\"muted\">Session ").Append(E(r.SessionId)).Append("</div></header><main>")
          .Append(SyntheticBanner(r.Discovery.SyntheticData))
          .Append("<div class=\"warn\"><b>Everything listed here is reconstructed output.</b> C# files come from the ILSpy decompiler engine and pseudocode from Ghidra. Neither is the original source code: local names, comments, formatting and some structure are lost when a program is compiled, and decompilers approximate what is left. Files marked as original source below are files the application itself shipped; they were listed, not changed.</div>");
        if (r.Recovery.Count == 0) sb.Append("<p class=\"muted\">Source recovery was not run for this report. It runs only for applications the owner has approved.</p>");
        foreach (RecoveryResult rec in r.Recovery)
        {
            sb.Append($"<h2>{E(rec.DisplayName)} - class {(int)rec.Classification}: {E(Describe(rec.Classification))}</h2><p>{E(rec.Explanation)}</p>");
            if (rec.OriginalSourceFiles.Count > 0)
            {
                sb.Append($"<h3>Original source files found in the installation ({rec.OriginalSourceFiles.Count})</h3><details><summary>List</summary><ul>");
                foreach (string f in rec.OriginalSourceFiles.Take(500)) sb.Append($"<li class=\"mono\">{E(f)}</li>");
                sb.Append("</ul></details>");
            }
            if (rec.SymbolFiles.Count > 0)
                sb.Append($"<h3>Symbol files ({rec.SymbolFiles.Count})</h3><p class=\"mono\">{E(string.Join("; ", rec.SymbolFiles.Take(100)))}</p>");
            foreach (BinaryRecovery b in rec.Binaries)
            {
                sb.Append($"<h3 class=\"mono\">{E(b.Path)}</h3><table>")
                  .Append(Row("Method", E(b.Method) + (b.Tool is null ? "" : " - " + E(b.Tool))))
                  .Append(Row("Status", Status(b.Status) + " " + E(b.Detail)));
                if (b.Method == "ManagedDecompilation" && b.Status == CollectionStatus.Success)
                    sb.Append(Row("Reconstructed", $"{b.FilesWritten} C# file(s); {b.TypeCount} types; {b.MethodCount} methods")).Append(Row("Namespaces", "<span class=\"mono\">" + E(string.Join(", ", b.Namespaces)) + "</span>"));
                if (b.Method == "NativePseudocode" && b.Status == CollectionStatus.Success)
                    sb.Append(Row("Reconstructed", $"{b.FunctionCount} functions listed; approximate pseudocode for {b.DecompiledFunctionCount}; {b.FilesWritten} file(s) written"));
                if (b.Notes.Count > 0) sb.Append(Row("Notes", E(string.Join(" ", b.Notes))));
                if (b.OutputDirectory is not null)
                    sb.Append(Row("Output", copied.TryGetValue(b.OutputDirectory, out string? rel) ? $"<a href=\"{E(rel)}/\">{E(rel)}/</a> (copied into this report)" : $"<code>{E(b.OutputDirectory)}</code>"));
                sb.Append("</table>");
            }
        }
        sb.Append("</main>");
        return Page("Rob Run Analyzer decompilation report", r.Discovery.SyntheticData, sb.ToString());
    }

    private static string Describe(RecoveryClassification c) => c switch
    {
        RecoveryClassification.OriginalSourceAvailable => "original source files available and authorised",
        RecoveryClassification.ManagedReconstruction => "readable managed-code reconstruction available",
        RecoveryClassification.NativePseudocode => "native pseudocode reconstruction available",
        RecoveryClassification.PartialMetadataOrSymbols => "partial metadata or symbols available",
        _ => "insufficient information for meaningful reconstruction",
    };

    private static string Row(string label, string html) => $"<tr><th style=\"width:230px\">{label}</th><td>{html}</td></tr>";

    private static string FileRow(InventoryFile f) =>
        $"<tr><td class=\"mono\">{E(f.RelativePath)}</td><td>{Size(f.File.Size ?? 0)}</td><td class=\"mono\">{E(f.File.LastWriteUtc?.ToString("yyyy-MM-dd HH:mm"))}</td><td>{E(f.File.Architecture)}</td><td>{E(f.File.ProductVersion ?? f.File.FileVersion)}</td><td>{E(f.File.FileDescription)}</td><td>{E(f.File.Signature.State)}{(f.File.Signature.Publisher is { } p ? " - " + E(p) : f.File.CompanyName is { } c ? " <span class=\"muted\">(" + E(c) + ", unverified)</span>" : "")}</td><td class=\"mono\">{E(f.File.Sha256.Value ?? f.File.Sha256.Status.ToString())}</td></tr>";

    private static string Size(long bytes) => bytes switch
    {
        >= 1L << 30 => $"{bytes / (double)(1L << 30):0.0} GB",
        >= 1L << 20 => $"{bytes / (double)(1L << 20):0.0} MB",
        >= 1L << 10 => $"{bytes / (double)(1L << 10):0.0} KB",
        _ => $"{bytes} B",
    };

    private static ProcessTreeNode? Prune(ProcessTreeNode node)
    {
        var kids = node.Children.Select(Prune).Where(n => n is not null).Select(n => n!).ToList();
        if (node.Role is null && kids.Count == 0) return null;
        // Keep the direct children of the game so its own helpers are visible.
        if (node.Role == "Confirmed game")
            kids = node.Children.Select(c => Prune(c) ?? c with { Children = [] }).ToList();
        return node with { Children = kids };
    }

    private static void Tree(StringBuilder sb, ProcessTreeNode node)
    {
        string tag = node.Role switch
        {
            null => "",
            "Confirmed game" => " <span class=\"tag game\">Confirmed game</span>",
            var role when role.Contains("High") => $" <span class=\"tag high\">{E(role)}</span>",
            var role when role.Contains("Medium") => $" <span class=\"tag medium\">{E(role)}</span>",
            var role => $" <span class=\"tag low\">{E(role)}</span>",
        };
        sb.Append($"<li><span class=\"mono\">{E(node.Name)}</span> <span class=\"muted\">PID {node.Pid}</span>{tag}");
        if (node.Children.Count > 0)
        {
            sb.Append("<ul>");
            foreach (ProcessTreeNode child in node.Children) Tree(sb, child);
            sb.Append("</ul>");
        }
        sb.Append("</li>");
    }
}

using System.IO.Compression;
using System.Text;
using System.Text.Json;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Core.Recovery;

/// <summary>Finds the analysis tools shipped with the analyzer. Nothing is downloaded at run time.</summary>
public sealed class ToolLocator
{
    public string ToolsDirectory { get; }
    public string? GhidraHeadless { get; }
    public string? GhidraHome { get; }
    public string? JavaHome { get; }
    public string? DieConsole { get; }
    public string? GhidraScripts { get; }

    public ToolLocator(string? toolsDirectory = null)
    {
        ToolsDirectory = toolsDirectory
            ?? Environment.GetEnvironmentVariable("ROBRUN_TOOLS_DIR")
            ?? Path.Combine(AppContext.BaseDirectory, "tools");
        if (!Directory.Exists(ToolsDirectory)) return;

        bool windows = OperatingSystem.IsWindows();
        foreach (string dir in SafeDirectories(ToolsDirectory))
        {
            string name = Path.GetFileName(dir).ToLowerInvariant();
            if (name.StartsWith("ghidra") && name != "ghidra_scripts")
            {
                string headless = Path.Combine(dir, "support", windows ? "analyzeHeadless.bat" : "analyzeHeadless");
                if (File.Exists(headless)) { GhidraHeadless = headless; GhidraHome = dir; }
            }
            else if (name.StartsWith("jdk") || name.StartsWith("java"))
            {
                if (File.Exists(Path.Combine(dir, "bin", windows ? "java.exe" : "java"))) JavaHome = dir;
            }
            else if (name.StartsWith("die"))
            {
                string diec = Path.Combine(dir, windows ? "diec.exe" : "diec");
                if (File.Exists(diec)) DieConsole = diec;
            }
        }
        string scripts = Path.Combine(ToolsDirectory, "ghidra_scripts");
        if (File.Exists(Path.Combine(scripts, GhidraRunner.ScriptName))) GhidraScripts = scripts;
    }

    private static IEnumerable<string> SafeDirectories(string root)
    {
        try { return Directory.GetDirectories(root); } catch { return []; }
    }

    public bool GhidraAvailable => GhidraHeadless is not null && JavaHome is not null && GhidraScripts is not null;

    public string GhidraUnavailableReason =>
        GhidraHeadless is null ? $"Ghidra was not found in {ToolsDirectory}."
        : JavaHome is null ? $"The Java runtime Ghidra needs was not found in {ToolsDirectory}."
        : GhidraScripts is null ? "The Ghidra export script is missing from the tools folder."
        : "";
}

/// <summary>Runs Detect It Easy (console) on a file and returns its raw result.</summary>
public sealed class DieRunner(ToolLocator tools, IAppLog log)
{
    public async Task<ExternalToolResult> RunAsync(string path, CancellationToken ct)
    {
        if (tools.DieConsole is null)
            return new ExternalToolResult { Tool = "Detect It Easy", Status = CollectionStatus.DataUnavailable, Detail = $"Detect It Easy (diec) was not found in {tools.ToolsDirectory}." };
        try
        {
            ToolRunResult run = await ToolRunner.RunAsync(tools.DieConsole, ["--json", path], null, null, TimeSpan.FromMinutes(3), ct).ConfigureAwait(false);
            if (run.TimedOut)
                return new ExternalToolResult { Tool = "Detect It Easy", Status = CollectionStatus.Failed, Detail = "Detect It Easy did not finish within 3 minutes." };
            string output = run.StdOut.Trim();
            if (run.ExitCode != 0 || output.Length == 0)
                return new ExternalToolResult { Tool = "Detect It Easy", Status = CollectionStatus.Failed, Detail = $"Exit code {run.ExitCode}. {Truncate(run.StdErr, 400)}" };
            int brace = output.IndexOf('{');
            if (brace > 0) output = output[brace..];
            try { using JsonDocument _ = JsonDocument.Parse(output); }
            catch (JsonException)
            {
                return new ExternalToolResult { Tool = "Detect It Easy", Status = CollectionStatus.Failed, Detail = "Output was not valid JSON.", Output = Truncate(output, 4000) };
            }
            return new ExternalToolResult { Tool = "Detect It Easy", Status = CollectionStatus.Success, Output = output };
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            log.Warn("die", "Detect It Easy failed", new { path }, ex);
            var (status, detail) = Collect.Classify(ex);
            return new ExternalToolResult { Tool = "Detect It Easy", Status = status, Detail = detail };
        }
    }

    /// <summary>One line per detection, taken from the JSON output ("type: name(version)[info]").</summary>
    public static List<string> Summarize(string? json)
    {
        var lines = new List<string>();
        if (string.IsNullOrWhiteSpace(json)) return lines;
        try
        {
            using JsonDocument doc = JsonDocument.Parse(json);
            if (!doc.RootElement.TryGetProperty("detects", out JsonElement detects) || detects.ValueKind != JsonValueKind.Array) return lines;
            foreach (JsonElement detect in detects.EnumerateArray())
            {
                if (!detect.TryGetProperty("values", out JsonElement values) || values.ValueKind != JsonValueKind.Array) continue;
                foreach (JsonElement value in values.EnumerateArray())
                {
                    string type = value.TryGetProperty("type", out JsonElement t) ? t.GetString() ?? "" : "";
                    string text = value.TryGetProperty("string", out JsonElement s) ? s.GetString() ?? "" : "";
                    if (text.Length == 0 && value.TryGetProperty("name", out JsonElement n)) text = n.GetString() ?? "";
                    if (text.Length > 0) lines.Add(type.Length > 0 && !text.StartsWith(type, StringComparison.OrdinalIgnoreCase) ? $"{type}: {text}" : text);
                }
            }
        }
        catch (JsonException) { }
        return lines;
    }

    private static string Truncate(string value, int max) => value.Length <= max ? value : value[..max] + "…";
}

public sealed record GhidraExport(CollectionStatus Status, string Detail, string? OutputDirectory, int FunctionCount, int DecompiledCount, int FilesWritten, List<string> Notes);

/// <summary>Runs Ghidra's headless analyzer on a copy-free, read-only import and exports function lists and pseudocode.</summary>
public sealed class GhidraRunner(ToolLocator tools, IAppLog log)
{
    public const string ScriptName = "ExportRobRunAnalysis.java";

    public async Task<GhidraExport> RunAsync(string binaryPath, string outputDirectory, int maxDecompiledFunctions, TimeSpan timeout, IProgress<ProgressUpdate>? progress, CancellationToken ct)
    {
        if (!tools.GhidraAvailable)
            return new GhidraExport(CollectionStatus.DataUnavailable, tools.GhidraUnavailableReason, null, 0, 0, 0, []);

        Directory.CreateDirectory(outputDirectory);
        string project = Path.Combine(Path.GetTempPath(), "RobRunAnalyzer", "ghidra-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(project);
        try
        {
            var args = new List<string>
            {
                project, "rra",
                "-import", binaryPath,
                "-scriptPath", tools.GhidraScripts!,
                "-postScript", ScriptName, outputDirectory, maxDecompiledFunctions.ToString(),
                "-deleteProject",
                "-analysisTimeoutPerFile", ((int)Math.Max(60, timeout.TotalSeconds * 0.6)).ToString(),
            };
            var env = new Dictionary<string, string> { ["JAVA_HOME"] = tools.JavaHome! };
            string file = tools.GhidraHeadless!;
            string? raw = null;
            if (OperatingSystem.IsWindows())
            {
                // A .bat file is started through the command interpreter; /s keeps the quoting of each part intact.
                raw = "/d /s /c \"" + string.Join(" ", new[] { file }.Concat(args).Select(a => "\"" + a.TrimEnd('\\') + "\"")) + "\"";
                file = Environment.GetEnvironmentVariable("ComSpec") ?? "cmd.exe";
            }
            progress?.Report(new("Source recovery", $"Ghidra is analysing {Path.GetFileName(binaryPath)} (this can take several minutes)…"));
            ToolRunResult run = await ToolRunner.RunAsync(file, args, project, env, timeout, ct,
                line => { if (line.Contains("RRA:", StringComparison.Ordinal)) progress?.Report(new("Source recovery", line[(line.IndexOf("RRA:", StringComparison.Ordinal) + 4)..].Trim())); },
                raw).ConfigureAwait(false);

            string summaryPath = Path.Combine(outputDirectory, "ghidra-summary.json");
            if (!File.Exists(summaryPath))
            {
                string reason = run.TimedOut
                    ? $"Ghidra did not finish within {timeout.TotalMinutes:0} minutes."
                    : $"Ghidra exited with code {run.ExitCode} without producing a summary. {Tail(run.StdErr.Length > 0 ? run.StdErr : run.StdOut)}";
                log.Warn("ghidra", "Ghidra produced no summary", new { binaryPath, run.ExitCode, run.TimedOut });
                return new GhidraExport(CollectionStatus.Failed, reason, outputDirectory, 0, 0, 0, []);
            }
            using JsonDocument doc = JsonDocument.Parse(await File.ReadAllTextAsync(summaryPath, ct).ConfigureAwait(false));
            JsonElement root = doc.RootElement;
            int functions = root.TryGetProperty("functionCount", out JsonElement f) ? f.GetInt32() : 0;
            int decompiled = root.TryGetProperty("decompiledCount", out JsonElement d) ? d.GetInt32() : 0;
            var notes = new List<string>();
            if (root.TryGetProperty("language", out JsonElement lang)) notes.Add("Ghidra language: " + lang.GetString());
            if (root.TryGetProperty("compiler", out JsonElement comp)) notes.Add("Ghidra compiler specification: " + comp.GetString());
            if (root.TryGetProperty("decompileFailures", out JsonElement fails) && fails.GetInt32() > 0) notes.Add($"{fails.GetInt32()} function(s) could not be decompiled.");
            if (functions > decompiled) notes.Add($"Pseudocode was written for {decompiled} of {functions} functions (limit {maxDecompiledFunctions}; thunks and external stubs are skipped).");
            if (run.TimedOut) notes.Add("Ghidra reached the time limit; output is partial.");
            int files = Directory.EnumerateFiles(outputDirectory, "*", SearchOption.AllDirectories).Count();
            return new GhidraExport(CollectionStatus.Success, $"{functions} functions listed, {decompiled} with pseudocode.", outputDirectory, functions, decompiled, files, notes);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            log.Warn("ghidra", "Ghidra run failed", new { binaryPath }, ex);
            var (status, detail) = Collect.Classify(ex);
            return new GhidraExport(status, detail, outputDirectory, 0, 0, 0, []);
        }
        finally
        {
            try { Directory.Delete(project, recursive: true); } catch { /* temporary project; best effort */ }
        }
    }

    private static string Tail(string text)
    {
        string t = text.Trim();
        return t.Length <= 600 ? t : "…" + t[^600..];
    }
}

/// <summary>
/// Reads the file table of a .NET single-file bundle (a documented archive layout appended to the host)
/// and extracts the managed assemblies so they can be decompiled. Nothing is decrypted or bypassed.
/// </summary>
public static class DotNetBundleReader
{
    private static readonly byte[] Signature =
    [
        0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
        0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
    ];

    public sealed record Entry(string RelativePath, long Offset, long Size, long CompressedSize, byte Type);

    public static List<Entry>? ReadEntries(byte[] data)
    {
        int signature = data.AsSpan().IndexOf(Signature);
        if (signature < 8) return null;
        long headerOffset = BitConverter.ToInt64(data, signature - 8);
        if (headerOffset <= 0 || headerOffset >= data.Length - 12) return null;
        try
        {
            using var reader = new BinaryReader(new MemoryStream(data, writable: false), Encoding.UTF8);
            reader.BaseStream.Position = headerOffset;
            uint major = reader.ReadUInt32();
            reader.ReadUInt32();
            int count = reader.ReadInt32();
            if (major is 0 or > 20 || count is < 0 or > 100000) return null;
            reader.ReadString(); // bundle id
            if (major >= 2) reader.BaseStream.Position += 8 * 4 + 8; // deps.json and runtimeconfig locations, flags
            var entries = new List<Entry>(count);
            for (int i = 0; i < count; i++)
            {
                long offset = reader.ReadInt64();
                long size = reader.ReadInt64();
                long compressed = major >= 6 ? reader.ReadInt64() : 0;
                byte type = reader.ReadByte();
                string path = reader.ReadString();
                if (offset < 0 || size < 0 || offset > data.Length) return null;
                entries.Add(new Entry(path, offset, size, compressed, type));
            }
            return entries;
        }
        catch (Exception ex) when (ex is EndOfStreamException or IOException or ArgumentException) { return null; }
    }

    public static byte[] ReadEntry(byte[] data, Entry entry)
    {
        if (entry.CompressedSize == 0)
            return data.AsSpan((int)entry.Offset, (int)entry.Size).ToArray();
        using var source = new MemoryStream(data, (int)entry.Offset, (int)entry.CompressedSize, writable: false);
        using var deflate = new DeflateStream(source, CompressionMode.Decompress);
        byte[] result = new byte[entry.Size];
        deflate.ReadExactly(result);
        return result;
    }

    /// <summary>Writes the bundle's managed assemblies (type 1) to a work folder and returns their paths.</summary>
    public static List<string> ExtractAssemblies(string bundlePath, string workDirectory)
    {
        byte[] data;
        using (FileStream fs = Hasher.OpenRead(bundlePath))
        {
            data = new byte[fs.Length];
            fs.ReadExactly(data);
        }
        List<Entry>? entries = ReadEntries(data);
        var written = new List<string>();
        if (entries is null) return written;
        Directory.CreateDirectory(workDirectory);
        foreach (Entry entry in entries.Where(e => e.Type == 1))
        {
            string name = TextUtil.SafeFileName(TextUtil.FileName(entry.RelativePath));
            string target = Path.Combine(workDirectory, name);
            File.WriteAllBytes(target, ReadEntry(data, entry));
            written.Add(target);
        }
        return written;
    }
}

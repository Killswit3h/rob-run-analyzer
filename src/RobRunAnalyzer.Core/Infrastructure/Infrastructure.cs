using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Core.Infrastructure;

public static class Json
{
    public static readonly JsonSerializerOptions Options = Create(indented: true);
    public static readonly JsonSerializerOptions Compact = Create(indented: false);

    private static JsonSerializerOptions Create(bool indented) => new()
    {
        WriteIndented = indented,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() },
    };

    public static string Serialize<T>(T value) => JsonSerializer.Serialize(value, Options);
    public static T? Deserialize<T>(string json) => JsonSerializer.Deserialize<T>(json, Options);
}

/// <summary>Maps exceptions to collection statuses so a failure is never recorded as success.</summary>
public static class Collect
{
    public static (CollectionStatus Status, string Detail) Classify(Exception ex) => ex switch
    {
        OperationCanceledException => (CollectionStatus.Failed, "Cancelled."),
        UnauthorizedAccessException or SecurityException => (CollectionStatus.AccessDenied, ex.Message),
        Win32Exception { NativeErrorCode: 5 } => (CollectionStatus.AccessDenied, ex.Message),
        FileNotFoundException or DirectoryNotFoundException => (CollectionStatus.NoDataFound, ex.Message),
        PlatformNotSupportedException or NotSupportedException => (CollectionStatus.DataUnavailable, ex.Message),
        IOException io when (io.HResult & 0xFFFF) is 5 => (CollectionStatus.AccessDenied, ex.Message),
        IOException io when (io.HResult & 0xFFFF) is 32 or 33 => (CollectionStatus.DataUnavailable, "File is locked by another process: " + ex.Message),
        _ => (CollectionStatus.Failed, ex.GetType().Name + ": " + ex.Message),
    };

    public static Collected<T> Try<T>(Func<T?> read, string? emptyDetail = null)
    {
        try
        {
            T? value = read();
            return value is null || value is string { Length: 0 }
                ? Collected<T>.None(emptyDetail)
                : Collected<T>.Ok(value);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            var (status, detail) = Classify(ex);
            return new Collected<T>(default, status, detail);
        }
    }
}

public static class Hasher
{
    /// <summary>Opens files read-only with full sharing so nothing is locked or modified.</summary>
    public static FileStream OpenRead(string path) =>
        new(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 16, FileOptions.SequentialScan);

    public static Collected<string> Sha256(string path, CancellationToken ct = default)
    {
        try
        {
            using FileStream fs = OpenRead(path);
            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[1 << 16];
            int read;
            while ((read = fs.Read(buffer, 0, buffer.Length)) > 0)
            {
                ct.ThrowIfCancellationRequested();
                sha.AppendData(buffer, 0, read);
            }
            return Collected<string>.Ok(Convert.ToHexString(sha.GetHashAndReset()).ToLowerInvariant());
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            var (status, detail) = Collect.Classify(ex);
            return new Collected<string>(null, status, detail);
        }
    }

    public static string Sha256Text(string text) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text))).ToLowerInvariant();
}

public enum LogLevel { Debug, Info, Warning, Error }

/// <summary>Structured (JSON lines) logger. One line per event.</summary>
public interface IAppLog
{
    void Write(LogLevel level, string area, string message, object? data = null, Exception? ex = null);
}

public static class AppLogExtensions
{
    public static void Info(this IAppLog log, string area, string message, object? data = null) => log.Write(LogLevel.Info, area, message, data);
    public static void Warn(this IAppLog log, string area, string message, object? data = null, Exception? ex = null) => log.Write(LogLevel.Warning, area, message, data, ex);
    public static void Error(this IAppLog log, string area, string message, Exception? ex = null, object? data = null) => log.Write(LogLevel.Error, area, message, data, ex);
}

public sealed class NullLog : IAppLog
{
    public static readonly NullLog Instance = new();
    public void Write(LogLevel level, string area, string message, object? data = null, Exception? ex = null) { }
}

public sealed class JsonLinesLog : IAppLog, IDisposable
{
    private readonly object _gate = new();
    private readonly StreamWriter _writer;
    public string FilePath { get; }
    public event Action<string>? LineWritten;

    public JsonLinesLog(string directory, string prefix = "analyzer")
    {
        Directory.CreateDirectory(directory);
        FilePath = Path.Combine(directory, $"{prefix}-{DateTime.UtcNow:yyyyMMdd}.jsonl");
        _writer = new StreamWriter(new FileStream(FilePath, FileMode.Append, FileAccess.Write, FileShare.ReadWrite)) { AutoFlush = true };
    }

    public void Write(LogLevel level, string area, string message, object? data = null, Exception? ex = null)
    {
        string line = JsonSerializer.Serialize(new
        {
            ts = DateTime.UtcNow.ToString("o"),
            level = level.ToString(),
            area,
            message,
            data,
            error = ex is null ? null : ex.GetType().Name + ": " + ex.Message,
        }, Json.Compact);
        lock (_gate) { _writer.WriteLine(line); }
        LineWritten?.Invoke(line);
    }

    public void Dispose() { lock (_gate) { _writer.Dispose(); } }
}

public sealed record ToolRunResult(int ExitCode, string StdOut, string StdErr, bool TimedOut, TimeSpan Duration);

/// <summary>Runs the analyzer's own bundled tools. Never used to start a discovered application.</summary>
public static class ToolRunner
{
    public static async Task<ToolRunResult> RunAsync(
        string fileName,
        IEnumerable<string> arguments,
        string? workingDirectory,
        IDictionary<string, string>? environment,
        TimeSpan timeout,
        CancellationToken ct,
        Action<string>? onOutputLine = null,
        string? rawArguments = null)
    {
        var psi = new ProcessStartInfo(fileName)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WorkingDirectory = workingDirectory ?? Path.GetDirectoryName(fileName) ?? "",
        };
        if (rawArguments is not null) psi.Arguments = rawArguments;
        else foreach (string a in arguments) psi.ArgumentList.Add(a);
        if (environment is not null)
            foreach (var kv in environment) psi.Environment[kv.Key] = kv.Value;

        var sw = Stopwatch.StartNew();
        using var process = new Process { StartInfo = psi, EnableRaisingEvents = true };
        var stdout = new StringBuilder();
        var stderr = new StringBuilder();
        const int cap = 4 * 1024 * 1024;
        process.OutputDataReceived += (_, e) =>
        {
            if (e.Data is null) return;
            lock (stdout) { if (stdout.Length < cap) stdout.AppendLine(e.Data); }
            onOutputLine?.Invoke(e.Data);
        };
        process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is null) return;
            lock (stderr) { if (stderr.Length < cap) stderr.AppendLine(e.Data); }
            onOutputLine?.Invoke(e.Data);
        };
        process.Start();
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();
        if (OperatingSystem.IsWindows())
        {
            IntPtr job = EnsureToolJob();
            if (job != IntPtr.Zero) AssignProcessToJobObject(job, process.Handle);
        }

        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);
        bool timedOut = false;
        try
        {
            await process.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch { /* already gone */ }
            try { await process.WaitForExitAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false); } catch { }
            ct.ThrowIfCancellationRequested();
            timedOut = true;
        }
        return new ToolRunResult(timedOut ? -1 : process.ExitCode, stdout.ToString(), stderr.ToString(), timedOut, sw.Elapsed);
    }

    /// <summary>
    /// One job object for the analyzer's whole lifetime, flagged KILL_ON_JOB_CLOSE. Every tool
    /// process (and its children — Ghidra's cmd -> java tree inherits the job) dies with the
    /// analyzer even when the analyzer is force-killed, so a leftover elevated java.exe can't
    /// hold tools\ghidra\...\Public_Release.jar open and block a reinstall with error 32.
    /// The handle is never closed by design; the OS closes it when the analyzer exits.
    /// </summary>
    private static IntPtr _toolJob;
    private static readonly object JobGate = new();

    private static IntPtr EnsureToolJob()
    {
        lock (JobGate)
        {
            if (_toolJob != IntPtr.Zero) return _toolJob;
            IntPtr job = CreateJobObject(IntPtr.Zero, null);
            if (job == IntPtr.Zero) return IntPtr.Zero;
            var limits = new JobObjectBasicLimitInformation { LimitFlags = 0x2000 /* JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE */ };
            int len = Marshal.SizeOf<JobObjectBasicLimitInformation>();
            IntPtr buf = Marshal.AllocHGlobal(len);
            try
            {
                Marshal.StructureToPtr(limits, buf, false);
                SetInformationJobObject(job, 0 /* JobObjectBasicLimitInformation */, buf, (uint)len);
            }
            finally { Marshal.FreeHGlobal(buf); }
            _toolJob = job;
            return _toolJob;
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateJobObject(IntPtr jobAttributes, string? name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(IntPtr job, int infoClass, IntPtr info, uint length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

    [StructLayout(LayoutKind.Sequential)]
    private struct JobObjectBasicLimitInformation
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }
}

public sealed record ProgressUpdate(string Stage, string Message, double? Fraction = null);

public static class TextUtil
{
    /// <summary>Lower-case letters and digits only: "Rob Run" and "RobRun.exe" both contain "robrun".</summary>
    public static string Normalize(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        var sb = new StringBuilder(value.Length);
        foreach (char c in value)
            if (char.IsLetterOrDigit(c)) sb.Append(char.ToLowerInvariant(c));
        return sb.ToString();
    }

    public static bool IsUnder(string? path, string? directory)
    {
        if (string.IsNullOrWhiteSpace(path) || string.IsNullOrWhiteSpace(directory)) return false;
        string p = Canonical(path);
        string d = Canonical(directory);
        if (d.Length == 0) return false;
        if (!d.EndsWith('\\')) d += "\\";
        return p.StartsWith(d, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Path comparison form that works for Windows paths on any host OS (tests run on other systems).</summary>
    public static string Canonical(string path) => path.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');

    public static string FileName(string path)
    {
        string p = Canonical(path);
        int i = p.LastIndexOf('\\');
        return i < 0 ? p : p[(i + 1)..];
    }

    /// <summary>Folder part of a path, keeping the path's own separators (works for Windows paths on any host).</summary>
    public static string? DirectoryOf(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        string p = path.Trim().Trim('"').TrimEnd('\\', '/');
        int i = Math.Max(p.LastIndexOf('\\'), p.LastIndexOf('/'));
        return i <= 0 ? null : p[..i];
    }

    /// <summary>Joins path parts with the separator the base path already uses.</summary>
    public static string Combine(string directory, params string[] parts)
    {
        char separator = directory.Contains('\\') || !directory.Contains('/') ? '\\' : '/';
        if (!directory.Contains('\\') && !directory.Contains('/')) separator = Path.DirectorySeparatorChar;
        string result = directory.TrimEnd('\\', '/');
        foreach (string part in parts) result += separator + part;
        return result;
    }

    public static string Stem(string path)
    {
        string name = FileName(path);
        int dot = name.LastIndexOf('.');
        return dot <= 0 ? name : name[..dot];
    }

    public static string SafeFileName(string value)
    {
        var sb = new StringBuilder(value.Length);
        foreach (char c in value)
            sb.Append(char.IsLetterOrDigit(c) || c is '.' or '-' or '_' ? c : '_');
        string s = sb.ToString().Trim('.', '_');
        if (s.Length > 80) s = s[..80];
        return s.Length == 0 ? "item" : s;
    }
}

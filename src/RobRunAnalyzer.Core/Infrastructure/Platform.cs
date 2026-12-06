using System.Diagnostics;
using System.Runtime.InteropServices;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Core.Infrastructure;

/// <summary>Enumerates running processes. The Windows implementation uses documented, read-only APIs.</summary>
public interface IProcessSource
{
    ProcessSnapshot Capture(CancellationToken ct);
}

public sealed record ProcessSnapshot(List<ProcessRecord> Processes, List<Limitation> Limitations);

public interface IInstalledAppSource
{
    Collected<List<InstalledApp>> Capture(CancellationToken ct);
}

public interface ISignatureVerifier
{
    SignatureInfo Verify(string path);
}

public interface ISystemInfoSource
{
    SystemInfo Capture();
}

/// <summary>File-system access used by discovery and inventory; replaceable in tests.</summary>
public interface IFileProbe
{
    bool FileExists(string path);
    bool DirectoryExists(string path);
    string? ReadSmallText(string path, int maxBytes = 64 * 1024);
}

public sealed class RealFileProbe : IFileProbe
{
    public bool FileExists(string path) { try { return File.Exists(path); } catch { return false; } }
    public bool DirectoryExists(string path) { try { return Directory.Exists(path); } catch { return false; } }

    public string? ReadSmallText(string path, int maxBytes = 64 * 1024)
    {
        try
        {
            using FileStream fs = Hasher.OpenRead(path);
            byte[] buffer = new byte[(int)Math.Min(maxBytes, fs.Length)];
            int read = fs.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            return System.Text.Encoding.UTF8.GetString(buffer, 0, read);
        }
        catch { return null; }
    }
}

public sealed class NoSignatureVerifier : ISignatureVerifier
{
    public SignatureInfo Verify(string path) => SignatureInfo.NotChecked;
}

public sealed class BasicSystemInfoSource(bool isElevated = false) : ISystemInfoSource
{
    public SystemInfo Capture() => new()
    {
        MachineArchitecture = RuntimeInformation.OSArchitecture.ToString(),
        OsDescription = RuntimeInformation.OSDescription,
        OsVersion = Environment.OSVersion.VersionString,
        ProcessorCount = Environment.ProcessorCount,
        IsElevated = isElevated,
        AnalyzerVersion = typeof(BasicSystemInfoSource).Assembly.GetName().Version?.ToString() ?? "",
        CapturedUtc = DateTime.UtcNow,
        TimeZone = TimeZoneInfo.Local.Id,
    };
}

/// <summary>Reads file metadata (size, dates, version resource, hash, signature) without modifying the file.</summary>
public sealed class FileIdentityReader(ISignatureVerifier signatures)
{
    private readonly Dictionary<string, FileIdentity> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();

    public FileIdentity Read(string path, CancellationToken ct = default, bool hash = true, bool verifySignature = true)
    {
        long size;
        DateTime lastWrite;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists)
                return new FileIdentity { Path = path, Status = CollectionStatus.NoDataFound, StatusDetail = "File does not exist." };
            size = info.Length;
            lastWrite = info.LastWriteTimeUtc;
        }
        catch (Exception ex)
        {
            var (status, detail) = Collect.Classify(ex);
            return new FileIdentity { Path = path, Status = status, StatusDetail = detail };
        }

        string key = $"{path}|{size}|{lastWrite.Ticks}|{hash}|{verifySignature}";
        lock (_gate) { if (_cache.TryGetValue(key, out FileIdentity? cached)) return cached; }

        Collected<string> sha = hash ? Hasher.Sha256(path, ct) : Collected<string>.Unavailable("Hashing was not requested for this file.");
        FileVersionInfo? version = null;
        try { version = FileVersionInfo.GetVersionInfo(path); } catch { /* not every file has version data */ }

        SignatureInfo signature;
        if (!verifySignature) signature = new SignatureInfo(SignatureState.NotChecked, Detail: "Not requested.");
        else
        {
            try { signature = signatures.Verify(path); }
            catch (Exception ex) { signature = new SignatureInfo(SignatureState.Error, Detail: ex.Message); }
        }

        var identity = new FileIdentity
        {
            Path = path,
            Size = size,
            LastWriteUtc = lastWrite,
            Sha256 = sha,
            Signature = signature,
            FileVersion = Clean(version?.FileVersion),
            ProductVersion = Clean(version?.ProductVersion),
            ProductName = Clean(version?.ProductName),
            CompanyName = Clean(version?.CompanyName),
            FileDescription = Clean(version?.FileDescription),
            OriginalFilename = Clean(version?.OriginalFilename),
            Architecture = Binary.PeQuick.Architecture(path),
            Status = sha.Status is CollectionStatus.Success or CollectionStatus.DataUnavailable ? CollectionStatus.Success : sha.Status,
            StatusDetail = sha.Status == CollectionStatus.Success ? null : sha.Detail,
        };
        lock (_gate) { _cache[key] = identity; }
        return identity;
    }

    private static string? Clean(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}

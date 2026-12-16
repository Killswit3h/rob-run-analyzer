using System.Text;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Core.Analysis;

/// <summary>One region of a process's address space, with the raw State and Protect values Windows reports.</summary>
public readonly record struct MemoryRegion(ulong BaseAddress, ulong Size, uint State, uint Protect);

/// <summary>Read-only access to one process's memory. Error codes are Win32 error codes; 0 means the call worked.</summary>
public interface IProcessMemoryReader
{
    int Query(ulong address, out MemoryRegion region);
    int Read(ulong address, byte[] buffer, int count);
}

public sealed record MemoryScanResult
{
    public long BytesRead { get; init; }
    public long BytesUnreadable { get; init; }
    /// <summary>True when the scan was stopped before it reached the end of the process's memory.</summary>
    public bool Interrupted { get; init; }
    /// <summary>Win32 error that stopped the listing of memory regions early; 0 when the listing reached the end.</summary>
    public int QueryError { get; init; }
    /// <summary>The last Win32 error from a failed read; 0 when every read worked.</summary>
    public int ReadError { get; init; }

    /// <summary>Turns the scan into a status. "Nothing found" is used only when all readable memory was really checked.</summary>
    public (CollectionStatus Status, string Detail) Describe(int matches)
    {
        var gaps = new List<string>();
        if (QueryError != 0) gaps.Add($"Windows stopped listing the program's memory (error {QueryError})");
        if (BytesUnreadable > 0) gaps.Add($"{BytesUnreadable:N0} byte(s) could not be read (error {ReadError})");
        if (Interrupted) gaps.Add("the check ran out of time or was stopped before it finished");
        string gapText = gaps.Count == 0 ? "" : " The check is incomplete: " + string.Join("; ", gaps) + ".";

        if (matches > 0)
            return (CollectionStatus.Success, $"{matches} match(es) in {BytesRead:N0} byte(s) read." + gapText);
        if (gaps.Count == 0 && BytesRead > 0)
            return (CollectionStatus.NoDataFound, $"None of the listed names were found in {BytesRead:N0} byte(s) read.");
        if (gaps.Count == 0)
            return (CollectionStatus.Failed, "No readable memory was found, so nothing was checked.");

        const int accessDenied = 5;
        CollectionStatus status = QueryError == accessDenied || ReadError == accessDenied ? CollectionStatus.AccessDenied
            : QueryError != 0 || BytesUnreadable > 0 ? CollectionStatus.Failed
            : CollectionStatus.DataUnavailable;
        return (status, $"No match in the {BytesRead:N0} byte(s) read, but that does not mean the names are absent." + gapText);
    }
}

/// <summary>Looks for ASCII names in the readable memory of a process. It only reads.</summary>
public static class MemoryTextScanner
{
    public const uint Commit = 0x1000;
    public const uint Guard = 0x100;
    // READONLY, READWRITE, WRITECOPY, EXECUTE_READ, EXECUTE_READWRITE, EXECUTE_WRITECOPY
    private const uint ReadableMask = 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80;
    private const int EndOfAddressSpace = 87; // ERROR_INVALID_PARAMETER: VirtualQueryEx was asked past the last address
    private const int ChunkSize = 64 * 1024;
    private const int PageSize = 4096;

    /// <summary>Guard pages are skipped on purpose: touching one changes how the program behaves.</summary>
    public static bool IsReadable(MemoryRegion region) =>
        region.State == Commit && (region.Protect & Guard) == 0 && (region.Protect & ReadableMask) != 0;

    /// <param name="found">Called with the name and the size of the block it was found in, once per position.</param>
    public static MemoryScanResult Scan(IProcessMemoryReader reader, IReadOnlyCollection<string> names, Action<string, int> found, CancellationToken stop)
    {
        (string Name, byte[] Bytes)[] patterns = names.Where(n => n.Length > 0).Distinct().Select(n => (n, Encoding.ASCII.GetBytes(n))).ToArray();
        int overlap = patterns.Length == 0 ? 0 : patterns.Max(p => p.Bytes.Length) - 1;
        var chunk = new byte[ChunkSize];
        var window = new byte[overlap + ChunkSize]; // end of the previous block + the new block
        long bytesRead = 0, unreadable = 0;
        int queryError = 0, readError = 0;
        bool anyRegion = false;

        ulong address = 0;
        while (!stop.IsCancellationRequested)
        {
            int error = reader.Query(address, out MemoryRegion region);
            if (error != 0)
            {
                // Running past the end is the normal finish, but only after at least one region was listed.
                if (error != EndOfAddressSpace || !anyRegion) queryError = error;
                break;
            }
            anyRegion = true;
            if (IsReadable(region)) ScanRegion(region);
            ulong next = region.BaseAddress + region.Size;
            if (next <= address) break;
            address = next;
        }
        return new MemoryScanResult
        {
            BytesRead = bytesRead, BytesUnreadable = unreadable, QueryError = queryError, ReadError = readError,
            Interrupted = stop.IsCancellationRequested,
        };

        void ScanRegion(MemoryRegion region)
        {
            int tail = 0;
            for (ulong offset = 0; offset < region.Size && !stop.IsCancellationRequested;)
            {
                int count = (int)Math.Min(ChunkSize, region.Size - offset);
                int error = reader.Read(region.BaseAddress + offset, chunk, count);
                if (error == 0)
                {
                    tail = Search(count, tail);
                    offset += (ulong)count;
                    continue;
                }

                // One bad page fails the whole block, so retry page by page and skip only what is really unreadable.
                readError = error;
                bool anyPage = false;
                for (int done = 0; done < count && !stop.IsCancellationRequested;)
                {
                    int size = Math.Min(PageSize, count - done);
                    int pageError = reader.Read(region.BaseAddress + offset + (ulong)done, chunk, size);
                    if (pageError == 0) { tail = Search(size, tail); anyPage = true; }
                    else { readError = pageError; unreadable += size; tail = 0; }
                    done += size;
                }
                offset += (ulong)count;
                if (!anyPage)
                {
                    // Nothing in this block could be read (the program probably closed): do not retry every page of a huge region.
                    unreadable += (long)(region.Size - offset);
                    return;
                }
            }
        }

        int Search(int count, int tail)
        {
            bytesRead += count;
            chunk.AsSpan(0, count).CopyTo(window.AsSpan(tail));
            ReadOnlySpan<byte> data = window.AsSpan(0, tail + count);
            foreach ((string name, byte[] bytes) in patterns)
            {
                // Start where a match must end inside the new block, so a position is never reported twice.
                int from = Math.Max(0, tail - bytes.Length + 1);
                while (from < data.Length && data[from..].IndexOf(bytes) is >= 0 and var at)
                {
                    found(name, count);
                    from += at + 1;
                }
            }
            int keep = Math.Min(overlap, data.Length);
            window.AsSpan(data.Length - keep, keep).CopyTo(window);
            return keep;
        }
    }
}

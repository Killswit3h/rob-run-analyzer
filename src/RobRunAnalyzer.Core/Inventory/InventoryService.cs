using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Core.Inventory;

public sealed record InventoryOptions
{
    public int MaxFiles { get; init; } = 20000;
    public int MaxDepth { get; init; } = 12;
    /// <summary>Files larger than this are listed with size and dates but not hashed.</summary>
    public long MaxHashBytes { get; init; } = 2L * 1024 * 1024 * 1024;
    /// <summary>Folders that hold many unrelated things. An executable found directly in one is inventoried alone.</summary>
    public List<string> SharedFolders { get; init; } = [];
    /// <summary>Per-user application-data roots searched for a folder named after the application.</summary>
    public List<string> AppDataRoots { get; init; } = [];
}

/// <summary>Lists the files of an approved application. Read-only: nothing is opened for writing, moved or executed.</summary>
public sealed class InventoryService(FileIdentityReader files, IAppLog log)
{
    private static readonly HashSet<string> ConfigExtensions = new(StringComparer.OrdinalIgnoreCase)
    { ".cfg", ".conf", ".config", ".yaml", ".yml", ".toml", ".properties", ".settings", ".reg", ".plist" };

    private static readonly HashSet<string> LibraryExtensions = new(StringComparer.OrdinalIgnoreCase)
    { ".pyd", ".so", ".jar", ".ocx", ".node", ".lib", ".a" };

    public static string Categorize(string extension) => extension.ToLowerInvariant() switch
    {
        ".exe" => "EXE",
        ".dll" => "DLL",
        ".sys" => "SYS",
        ".json" => "JSON",
        ".xml" => "XML",
        ".ini" => "INI",
        ".dat" => "DAT",
        var e when ConfigExtensions.Contains(e) => "Configuration",
        var e when LibraryExtensions.Contains(e) => "Supporting library",
        ".pdb" => "Debug symbols",
        _ => "Other",
    };

    public ApplicationInventory Inventory(Candidate candidate, InventoryOptions options, IProgress<ProgressUpdate>? progress, CancellationToken ct)
    {
        var limitations = new List<Limitation>();
        var errors = new List<InventoryError>();
        var roots = new List<string>();
        var looseFiles = new List<string>();

        string? exe = candidate.ExecutablePath;
        string? exeDirectory = TextUtil.DirectoryOf(exe);
        if (candidate.Installed?.InstallLocation is { Length: > 3 } install && Directory.Exists(install) && !IsShared(install, options))
            roots.Add(install);

        if (exe is not null && exeDirectory is not null)
        {
            if (IsShared(exeDirectory, options))
            {
                looseFiles.Add(exe);
                limitations.Add(new Limitation("Inventory scope", CollectionStatus.DataUnavailable,
                    $"The executable is directly inside a shared folder ({exeDirectory}). To avoid collecting unrelated personal files, only the executable and its loaded modules outside Windows were inventoried, not the folder."));
                if (candidate.Process?.Modules.Value is { } modules)
                    looseFiles.AddRange(modules.Select(m => m.Path)
                        .Where(p => !TextUtil.Canonical(p).Contains(@":\Windows\", StringComparison.OrdinalIgnoreCase)));
            }
            else if (!roots.Any(r => TextUtil.IsUnder(exe, r)))
            {
                roots.Add(exeDirectory);
            }
        }

        // Application-data folders named after the product, company or executable.
        var names = new[] { candidate.Process?.File?.ProductName, candidate.Process?.File?.CompanyName, exe is null ? null : TextUtil.Stem(exe), candidate.Installed?.DisplayName }
            .Where(n => !string.IsNullOrWhiteSpace(n) && n!.Length >= 3 && n.IndexOfAny(Path.GetInvalidFileNameChars()) < 0)
            .Select(n => n!.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        foreach (string appData in options.AppDataRoots)
            foreach (string name in names)
            {
                string folder = Path.Combine(appData, name);
                try
                {
                    if (Directory.Exists(folder) && !roots.Any(r => TextUtil.IsUnder(folder, r) || TextUtil.Canonical(r).Equals(TextUtil.Canonical(folder), StringComparison.OrdinalIgnoreCase)))
                        roots.Add(folder);
                }
                catch (Exception ex)
                {
                    var (status, detail) = Collect.Classify(ex);
                    errors.Add(new InventoryError(folder, status, detail));
                }
            }

        if (roots.Count == 0 && looseFiles.Count == 0)
        {
            return new ApplicationInventory
            {
                CandidateId = candidate.Id,
                DisplayName = candidate.DisplayName,
                Status = exe is null ? CollectionStatus.DataUnavailable : CollectionStatus.NoDataFound,
                Limitations = [new Limitation("Inventory", exe is null ? CollectionStatus.DataUnavailable : CollectionStatus.NoDataFound,
                    exe is null ? "The application's executable path is not known, so there is no installation folder to inventory." : "No installation folder could be found for this application.")],
            };
        }

        var paths = new List<(string Root, string Path)>();
        bool truncated = false;
        foreach (string root in roots)
        {
            ct.ThrowIfCancellationRequested();
            truncated |= Walk(root, root, 0, options, paths, errors, ct);
        }
        foreach (string loose in looseFiles.Distinct(StringComparer.OrdinalIgnoreCase))
            paths.Add((TextUtil.DirectoryOf(loose) ?? "", loose));

        var result = new List<InventoryFile>(paths.Count);
        var firstByHash = new Dictionary<string, string>(StringComparer.Ordinal);
        int i = 0;
        foreach (var (root, path) in paths)
        {
            ct.ThrowIfCancellationRequested();
            i++;
            if (i % 25 == 0)
                progress?.Report(new("Inventory", $"{candidate.DisplayName}: reading file {i} of {paths.Count}", (double)i / paths.Count));

            string extension = Path.GetExtension(path);
            bool isBinary = extension.Equals(".exe", StringComparison.OrdinalIgnoreCase) || extension.Equals(".dll", StringComparison.OrdinalIgnoreCase) || extension.Equals(".sys", StringComparison.OrdinalIgnoreCase);
            long length = 0;
            try { length = new FileInfo(path).Length; } catch { /* reported by Read below */ }
            FileIdentity identity = files.Read(path, ct, hash: length <= options.MaxHashBytes, verifySignature: isBinary);
            if (identity.Status != CollectionStatus.Success)
                errors.Add(new InventoryError(path, identity.Status, identity.StatusDetail ?? "File could not be read."));
            else if (length <= options.MaxHashBytes && identity.Sha256.Status is (CollectionStatus.AccessDenied or CollectionStatus.Failed))
                errors.Add(new InventoryError(path, identity.Sha256.Status, "The file is listed but its contents could not be read for hashing: " + (identity.Sha256.Detail ?? "no detail")));

            string? duplicateOf = null;
            if (identity.Sha256.Value is { } hash && identity.Size > 0)
            {
                if (firstByHash.TryGetValue(hash, out string? first)) duplicateOf = first;
                else firstByHash[hash] = path;
            }
            result.Add(new InventoryFile
            {
                File = identity,
                Root = root,
                RelativePath = root.Length > 0 && path.StartsWith(root, StringComparison.OrdinalIgnoreCase) ? path[root.Length..].TrimStart('\\', '/') : Path.GetFileName(path),
                Category = Categorize(extension),
                Extension = extension.ToLowerInvariant(),
                DuplicateOf = duplicateOf,
            });
        }

        if (truncated)
            limitations.Add(new Limitation("Inventory size", CollectionStatus.DataUnavailable,
                $"The inventory stopped at the limit of {options.MaxFiles} files or {options.MaxDepth} folder levels; the listing is incomplete."));
        int denied = errors.Count(e => e.Status == CollectionStatus.AccessDenied);
        if (denied > 0)
            limitations.Add(new Limitation("Inventory access", CollectionStatus.AccessDenied, $"{denied} file(s) or folder(s) could not be read because access was denied."));

        log.Info("inventory", "Inventory finished", new { candidate = candidate.DisplayName, files = result.Count, errors = errors.Count, truncated });
        return new ApplicationInventory
        {
            CandidateId = candidate.Id,
            DisplayName = candidate.DisplayName,
            Roots = roots,
            Files = result,
            Errors = errors,
            Limitations = limitations,
            Truncated = truncated,
            Status = result.Count == 0
                ? (errors.Count > 0 ? errors[0].Status : CollectionStatus.NoDataFound)
                : CollectionStatus.Success,
        };
    }

    private static bool IsShared(string directory, InventoryOptions options)
    {
        string d = TextUtil.Canonical(directory);
        if (d.Length <= 3) return true; // a drive root
        return options.SharedFolders.Any(s => TextUtil.Canonical(s).Equals(d, StringComparison.OrdinalIgnoreCase));
    }

    /// <returns>True when the walk was cut short by a limit.</returns>
    private static bool Walk(string root, string directory, int depth, InventoryOptions options, List<(string, string)> paths, List<InventoryError> errors, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (depth > options.MaxDepth) return true;
        bool truncated = false;
        try
        {
            foreach (string file in Directory.EnumerateFiles(directory))
            {
                if (paths.Count >= options.MaxFiles) return true;
                paths.Add((root, file));
            }
            foreach (string sub in Directory.EnumerateDirectories(directory))
            {
                try
                {
                    // Junctions and symbolic links are not followed: they can lead outside the application.
                    if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0)
                    {
                        errors.Add(new InventoryError(sub, CollectionStatus.DataUnavailable, "Link or junction; not followed."));
                        continue;
                    }
                }
                catch (Exception ex)
                {
                    var (status, detail) = Collect.Classify(ex);
                    errors.Add(new InventoryError(sub, status, detail));
                    continue;
                }
                truncated |= Walk(root, sub, depth + 1, options, paths, errors, ct);
                if (paths.Count >= options.MaxFiles) return true;
            }
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            var (status, detail) = Collect.Classify(ex);
            errors.Add(new InventoryError(directory, status, detail));
        }
        return truncated;
    }

    /// <summary>Re-hashes inventoried files and reports any that changed or disappeared during the analysis.</summary>
    public IntegrityCheck VerifyIntegrity(ApplicationInventory inventory, CancellationToken ct)
    {
        var changed = new List<string>();
        var missing = new List<string>();
        int checkedCount = 0;
        int failed = 0;
        foreach (InventoryFile file in inventory.Files)
        {
            ct.ThrowIfCancellationRequested();
            if (file.File.Sha256.Value is not { } original) continue;
            if (!File.Exists(file.File.Path)) { missing.Add(file.File.Path); continue; }
            Collected<string> now = Hasher.Sha256(file.File.Path, ct);
            if (now.Value is null) { failed++; continue; }
            checkedCount++;
            if (!string.Equals(now.Value, original, StringComparison.Ordinal)) changed.Add(file.File.Path);
        }
        string detail = changed.Count == 0 && missing.Count == 0
            ? $"All {checkedCount} hashed files had the same SHA-256 at the end of the analysis as at the start."
            : $"{changed.Count} file(s) changed and {missing.Count} disappeared during the analysis. The analyzer opens files read-only, so the change was made by another program (often the application itself updating its configuration).";
        if (failed > 0) detail += $" {failed} file(s) could not be re-read for verification.";
        return new IntegrityCheck
        {
            Status = checkedCount == 0 && inventory.Files.Count > 0 ? CollectionStatus.Failed : CollectionStatus.Success,
            FilesChecked = checkedCount,
            Changed = changed,
            Missing = missing,
            Detail = detail,
        };
    }
}

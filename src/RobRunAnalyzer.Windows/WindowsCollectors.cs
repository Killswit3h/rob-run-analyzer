using System.ComponentModel;
using System.Diagnostics;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Windows;

public static class Elevation
{
    public static bool IsElevated()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static string CurrentUser()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        return identity.Name;
    }
}

public sealed class WindowsSystemInfoSource : ISystemInfoSource
{
    public SystemInfo Capture() => new()
    {
        MachineArchitecture = RuntimeInformation.OSArchitecture.ToString(),
        OsDescription = RuntimeInformation.OSDescription,
        OsVersion = Environment.OSVersion.VersionString,
        ProcessorCount = Environment.ProcessorCount,
        IsElevated = Elevation.IsElevated(),
        AnalyzerVersion = typeof(WindowsSystemInfoSource).Assembly.GetName().Version?.ToString() ?? "",
        CapturedUtc = DateTime.UtcNow,
        TimeZone = TimeZoneInfo.Local.Id,
    };
}

/// <summary>Running processes from WMI (Win32_Process), the tool-help snapshot, PSAPI module lists and EnumWindows.</summary>
public sealed class WindowsProcessSource(IAppLog log) : IProcessSource
{
    private sealed record Basic(int Pid, int ParentPid, string Name, string? Path, string? CommandLine, DateTime? StartUtc, int SessionId, bool FromWmi);

    public ProcessSnapshot Capture(CancellationToken ct)
    {
        var limitations = new List<Limitation>();
        List<Basic> basics;
        try
        {
            basics = FromWmi(ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.Warn("process", "WMI process query failed; using the tool-help snapshot", null, ex);
            limitations.Add(new Limitation("Process command lines", Collect.Classify(ex).Status,
                "The WMI process query failed (" + ex.Message + "). Processes were listed from the tool-help snapshot, which has no command lines."));
            basics = FromToolhelp();
        }

        Dictionary<int, List<WindowRecord>> windows;
        try { windows = WindowEnumerator.Capture().GroupBy(w => w.Pid).ToDictionary(g => g.Key, g => g.ToList()); }
        catch (Exception ex)
        {
            windows = [];
            limitations.Add(new Limitation("Windows", CollectionStatus.Failed, "Top-level windows could not be enumerated: " + ex.Message));
        }

        bool elevated = Elevation.IsElevated();
        var result = new List<ProcessRecord>(basics.Count);
        int modulesDenied = 0;
        foreach (Basic b in basics)
        {
            ct.ThrowIfCancellationRequested();
            Collected<string> path;
            string architecture = "Unknown";
            DateTime? start = b.StartUtc;
            bool openDenied = false;

            IntPtr handle = b.Pid is 0 or 4 ? IntPtr.Zero : Native.OpenProcess(Native.PROCESS_QUERY_LIMITED_INFORMATION, false, b.Pid);
            int openError = handle == IntPtr.Zero ? Marshal.GetLastWin32Error() : 0;
            string? queried = null;
            if (handle != IntPtr.Zero)
            {
                try
                {
                    var buffer = new StringBuilder(1024);
                    uint size = (uint)buffer.Capacity;
                    if (Native.QueryFullProcessImageNameW(handle, 0, buffer, ref size)) queried = buffer.ToString(0, (int)size);
                    if (Native.IsWow64Process2(handle, out ushort processMachine, out ushort nativeMachine))
                        architecture = MachineName(processMachine == 0 ? nativeMachine : processMachine);
                    if (start is null && Native.GetProcessTimes(handle, out long creation, out _, out _, out _) && creation > 0)
                        start = DateTime.FromFileTimeUtc(creation);
                }
                finally { Native.CloseHandle(handle); }
            }
            else openDenied = openError == 5;

            string? exe = b.Path ?? queried;
            if (exe is not null) path = Collected<string>.Ok(exe);
            else if (b.Pid is 0 or 4) path = Collected<string>.Unavailable("System pseudo-process; it has no executable file.");
            else if (openDenied) path = Collected<string>.Denied("Windows denied access to this process (protected or owned by another account)." + (elevated ? "" : " Running as administrator may expose it."));
            else if (openError == 87) path = Collected<string>.None("The process exited while it was being read.");
            else path = Collected<string>.Unavailable("Windows did not report an executable path (error " + openError + ").");

            Collected<string> commandLine =
                !string.IsNullOrEmpty(b.CommandLine) ? Collected<string>.Ok(b.CommandLine)
                : !b.FromWmi ? Collected<string>.Unavailable("Command lines are not available from the fallback process listing.")
                : b.Pid is 0 or 4 ? Collected<string>.Unavailable("System pseudo-process.")
                : openDenied || exe is null ? Collected<string>.Denied("Windows did not expose the command line of this protected process." + (elevated ? "" : " Running as administrator may expose it."))
                : Collected<string>.Unavailable("Windows returned no command line for this process (it belongs to another account, or has none)." + (elevated ? "" : " Running as administrator may expose it."));

            Collected<List<ModuleRecord>> modules = b.Pid is 0 or 4
                ? Collected<List<ModuleRecord>>.Unavailable("System pseudo-process.")
                : ReadModules(b.Pid);
            if (modules.Status == CollectionStatus.AccessDenied) modulesDenied++;

            result.Add(new ProcessRecord
            {
                Pid = b.Pid,
                ParentPid = b.ParentPid,
                Name = b.Name,
                ExecutablePath = path,
                CommandLine = commandLine,
                StartTimeUtc = start,
                Architecture = architecture,
                SessionId = b.SessionId,
                Modules = modules,
                Windows = windows.GetValueOrDefault(b.Pid) ?? [],
            });
        }

        if (modulesDenied > 0)
            limitations.Add(new Limitation("Loaded modules", CollectionStatus.AccessDenied,
                $"The module list of {modulesDenied} process(es) could not be read because Windows denied access (protected processes, other accounts, or anti-cheat protection). No attempt was made to get around this."));
        if (!elevated)
            limitations.Add(new Limitation("Privileges", CollectionStatus.DataUnavailable,
                "The analyzer is running without administrator rights. Command lines and module lists of processes owned by other accounts are not visible."));
        return new ProcessSnapshot(result, limitations);
    }

    private static List<Basic> FromWmi(CancellationToken ct)
    {
        var list = new List<Basic>();
        using var searcher = new ManagementObjectSearcher("SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate, SessionId FROM Win32_Process");
        using ManagementObjectCollection results = searcher.Get();
        foreach (ManagementBaseObject item in results)
        {
            ct.ThrowIfCancellationRequested();
            using (item)
            {
                DateTime? start = null;
                if (item["CreationDate"] is string created && created.Length > 0)
                {
                    try { start = ManagementDateTimeConverter.ToDateTime(created).ToUniversalTime(); } catch (ArgumentOutOfRangeException) { }
                }
                list.Add(new Basic(
                    Convert.ToInt32(item["ProcessId"]),
                    Convert.ToInt32(item["ParentProcessId"]),
                    item["Name"] as string ?? "",
                    item["ExecutablePath"] as string,
                    item["CommandLine"] as string,
                    start,
                    item["SessionId"] is null ? 0 : Convert.ToInt32(item["SessionId"]),
                    FromWmi: true));
            }
        }
        if (list.Count == 0) throw new InvalidOperationException("WMI returned no processes.");
        return list;
    }

    internal static List<(int Pid, int ParentPid, string Name)> ToolhelpSnapshot()
    {
        var list = new List<(int, int, string)>();
        IntPtr snapshot = Native.CreateToolhelp32Snapshot(Native.TH32CS_SNAPPROCESS, 0);
        if (snapshot == Native.INVALID_HANDLE_VALUE) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var entry = new Native.PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<Native.PROCESSENTRY32W>() };
            if (!Native.Process32FirstW(snapshot, ref entry)) return list;
            do { list.Add(((int)entry.th32ProcessID, (int)entry.th32ParentProcessID, entry.szExeFile)); }
            while (Native.Process32NextW(snapshot, ref entry));
        }
        finally { Native.CloseHandle(snapshot); }
        return list;
    }

    private static List<Basic> FromToolhelp() =>
        ToolhelpSnapshot().Select(p => new Basic(p.Pid, p.ParentPid, p.Name, null, null, null, 0, FromWmi: false)).ToList();

    internal static Collected<List<ModuleRecord>> ReadModules(int pid)
    {
        try
        {
            using Process process = Process.GetProcessById(pid);
            var modules = new List<ModuleRecord>();
            foreach (ProcessModule module in process.Modules)
            {
                using (module)
                    modules.Add(new ModuleRecord(module.ModuleName ?? "", module.FileName ?? ""));
            }
            return modules.Count == 0 ? Collected<List<ModuleRecord>>.None("The process reported no modules.") : Collected<List<ModuleRecord>>.Ok(modules);
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 5)
        {
            return Collected<List<ModuleRecord>>.Denied("Windows denied access to this process's module list.");
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 299)
        {
            return Collected<List<ModuleRecord>>.Unavailable("The module list could be read only partially (the process is starting, exiting, or of a different architecture).");
        }
        catch (ArgumentException)
        {
            return Collected<List<ModuleRecord>>.None("The process exited before its modules were read.");
        }
        catch (InvalidOperationException)
        {
            return Collected<List<ModuleRecord>>.None("The process exited before its modules were read.");
        }
        catch (Exception ex)
        {
            var (status, detail) = Collect.Classify(ex);
            return new Collected<List<ModuleRecord>>(null, status, detail);
        }
    }

    internal static string MachineName(ushort machine) => machine switch
    {
        0x8664 => "x64",
        0x014c => "x86",
        0xAA64 => "ARM64",
        0x01c4 or 0x01c0 => "ARM",
        _ => "Unknown",
    };
}

public static class WindowEnumerator
{
    public static List<WindowRecord> Capture()
    {
        var list = new List<WindowRecord>();
        Native.EnumWindows((hwnd, _) =>
        {
            Native.GetWindowThreadProcessId(hwnd, out uint pid);
            var title = new StringBuilder(512);
            Native.GetWindowTextW(hwnd, title, title.Capacity);
            var cls = new StringBuilder(256);
            Native.GetClassNameW(hwnd, cls, cls.Capacity);
            uint style = unchecked((uint)Native.GetWindowLongPtr(hwnd, Native.GWL_STYLE).ToInt64());
            uint ex = unchecked((uint)Native.GetWindowLongPtr(hwnd, Native.GWL_EXSTYLE).ToInt64());
            Native.GetWindowRect(hwnd, out Native.RECT rect);
            bool visible = Native.IsWindowVisible(hwnd);
            // Invisible, untitled helper windows are noise; visible windows and titled ones are kept.
            if (!visible && title.Length == 0) return true;
            list.Add(new WindowRecord
            {
                Handle = hwnd.ToInt64(),
                Pid = (int)pid,
                Title = title.ToString(),
                ClassName = cls.ToString(),
                OwnerHandle = Native.GetWindow(hwnd, Native.GW_OWNER).ToInt64(),
                Style = style,
                ExStyle = ex,
                Rect = new WindowRect(rect.Left, rect.Top, rect.Right, rect.Bottom),
                Visible = visible,
                TopMost = (ex & Native.WS_EX_TOPMOST) != 0,
                Layered = (ex & Native.WS_EX_LAYERED) != 0,
                ClickThrough = (ex & Native.WS_EX_TRANSPARENT) != 0,
                ToolWindow = (ex & Native.WS_EX_TOOLWINDOW) != 0,
                NoActivate = (ex & Native.WS_EX_NOACTIVATE) != 0,
            });
            return true;
        }, IntPtr.Zero);
        return list;
    }
}

/// <summary>Authenticode verification with WinVerifyTrust: embedded signatures first, then the Windows catalog store.</summary>
public sealed class WindowsSignatureVerifier : ISignatureVerifier
{
    public SignatureInfo Verify(string path)
    {
        int embedded = VerifyFile(path);
        if (embedded == 0)
            return WithCertificate(SignatureState.Valid, path, "Embedded Authenticode signature verified.");
        if (embedded is Native.TRUST_E_NOSIGNATURE or Native.TRUST_E_SUBJECT_FORM_UNKNOWN or Native.TRUST_E_PROVIDER_UNKNOWN)
        {
            SignatureInfo? catalog = VerifyCatalog(path);
            return catalog ?? new SignatureInfo(SignatureState.Unsigned, Detail: "No embedded signature and no matching Windows catalog entry.");
        }
        return WithCertificate(SignatureState.Invalid, path, $"A signature is present but did not verify (0x{embedded:X8}: {new Win32Exception(embedded).Message}).");
    }

    private static SignatureInfo WithCertificate(SignatureState state, string signedFile, string detail)
    {
        try
        {
            using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(signedFile));
            return new SignatureInfo(state, certificate.GetNameInfo(X509NameType.SimpleName, false), certificate.Subject, certificate.Issuer, certificate.Thumbprint, detail);
        }
        catch (Exception ex)
        {
            return new SignatureInfo(state, Detail: detail + " The signing certificate could not be read: " + ex.Message);
        }
    }

    private static int VerifyFile(string path)
    {
        var fileInfo = new Native.WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<Native.WINTRUST_FILE_INFO>(), pcwszFilePath = path };
        IntPtr filePtr = Marshal.AllocHGlobal(Marshal.SizeOf<Native.WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, filePtr, false);
            return Verify(Native.WTD_CHOICE_FILE, filePtr);
        }
        finally
        {
            Marshal.DestroyStructure<Native.WINTRUST_FILE_INFO>(filePtr);
            Marshal.FreeHGlobal(filePtr);
        }
    }

    private static int Verify(uint choice, IntPtr info)
    {
        var data = new Native.WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<Native.WINTRUST_DATA>(),
            dwUIChoice = Native.WTD_UI_NONE,
            fdwRevocationChecks = Native.WTD_REVOKE_NONE,
            dwUnionChoice = choice,
            pInfo = info,
            dwStateAction = Native.WTD_STATEACTION_VERIFY,
            // No network access: revocation lists are not downloaded.
            dwProvFlags = Native.WTD_CACHE_ONLY_URL_RETRIEVAL | Native.WTD_REVOCATION_CHECK_NONE,
        };
        int result = Native.WinVerifyTrust(IntPtr.Zero, Native.WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);
        data.dwStateAction = Native.WTD_STATEACTION_CLOSE;
        Native.WinVerifyTrust(IntPtr.Zero, Native.WINTRUST_ACTION_GENERIC_VERIFY_V2, ref data);
        return result;
    }

    private static SignatureInfo? VerifyCatalog(string path)
    {
        foreach (string? algorithm in new[] { "SHA256", null })
        {
            if (!Native.CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr.Zero, algorithm, IntPtr.Zero, 0)) continue;
            try
            {
                byte[] hash;
                using (FileStream fs = Hasher.OpenRead(path))
                {
                    uint size = 0;
                    Native.CryptCATAdminCalcHashFromFileHandle2(admin, fs.SafeFileHandle.DangerousGetHandle(), ref size, null, 0);
                    if (size == 0) continue;
                    hash = new byte[size];
                    if (!Native.CryptCATAdminCalcHashFromFileHandle2(admin, fs.SafeFileHandle.DangerousGetHandle(), ref size, hash, 0)) continue;
                }
                IntPtr catalog = Native.CryptCATAdminEnumCatalogFromHash(admin, hash, (uint)hash.Length, 0, IntPtr.Zero);
                if (catalog == IntPtr.Zero) continue;
                try
                {
                    var info = new Native.CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<Native.CATALOG_INFO>() };
                    if (!Native.CryptCATCatalogInfoFromContext(catalog, ref info, 0)) continue;
                    var catalogInfo = new Native.WINTRUST_CATALOG_INFO
                    {
                        cbStruct = (uint)Marshal.SizeOf<Native.WINTRUST_CATALOG_INFO>(),
                        pcwszCatalogFilePath = info.wszCatalogFile,
                        pcwszMemberTag = Convert.ToHexString(hash),
                        pcwszMemberFilePath = path,
                        hCatAdmin = admin,
                    };
                    IntPtr ptr = Marshal.AllocHGlobal(Marshal.SizeOf<Native.WINTRUST_CATALOG_INFO>());
                    try
                    {
                        Marshal.StructureToPtr(catalogInfo, ptr, false);
                        int result = Verify(Native.WTD_CHOICE_CATALOG, ptr);
                        string where = "Signed through the Windows catalog " + Path.GetFileName(info.wszCatalogFile) + ".";
                        return result == 0
                            ? WithCertificate(SignatureState.Valid, info.wszCatalogFile, where)
                            : WithCertificate(SignatureState.Invalid, info.wszCatalogFile, where + $" The catalog signature did not verify (0x{result:X8}).");
                    }
                    finally
                    {
                        Marshal.DestroyStructure<Native.WINTRUST_CATALOG_INFO>(ptr);
                        Marshal.FreeHGlobal(ptr);
                    }
                }
                finally { Native.CryptCATAdminReleaseCatalogContext(admin, catalog, 0); }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return new SignatureInfo(SignatureState.Error, Detail: "The file could not be opened for catalog verification: " + ex.Message);
            }
            finally { Native.CryptCATAdminReleaseContext(admin, 0); }
        }
        return null;
    }
}

/// <summary>Installed-application metadata: uninstall registry entries and Start Menu shortcuts. Read-only.</summary>
public sealed class WindowsInstalledAppSource(IAppLog log) : IInstalledAppSource
{
    public Collected<List<InstalledApp>> Capture(CancellationToken ct)
    {
        var apps = new List<InstalledApp>();
        var problems = new List<string>();
        const string uninstall = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
        foreach (var (hive, view, label) in new[]
                 {
                     (RegistryHive.LocalMachine, RegistryView.Registry64, "HKLM"),
                     (RegistryHive.LocalMachine, RegistryView.Registry32, "HKLM (32-bit)"),
                     (RegistryHive.CurrentUser, RegistryView.Default, "HKCU"),
                 })
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using RegistryKey root = RegistryKey.OpenBaseKey(hive, view);
                using RegistryKey? key = root.OpenSubKey(uninstall, writable: false);
                if (key is null) continue;
                foreach (string name in key.GetSubKeyNames())
                {
                    try
                    {
                        using RegistryKey? entry = key.OpenSubKey(name, writable: false);
                        if (entry?.GetValue("DisplayName") is not string display || display.Length == 0) continue;
                        if (entry.GetValue("SystemComponent") is int and 1) continue;
                        string? icon = (entry.GetValue("DisplayIcon") as string)?.Split(',')[0].Trim('"');
                        apps.Add(new InstalledApp
                        {
                            Source = "UninstallRegistry",
                            DisplayName = display,
                            Publisher = entry.GetValue("Publisher") as string,
                            InstallLocation = (entry.GetValue("InstallLocation") as string)?.Trim('"').TrimEnd('\\') is { Length: > 0 } location ? location : null,
                            Version = entry.GetValue("DisplayVersion") as string,
                            Key = $@"{label}\{uninstall}\{name}",
                            TargetPath = icon is not null && icon.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? icon : null,
                        });
                    }
                    catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
                    {
                        problems.Add($"{label}\\{name}: {ex.Message}");
                    }
                }
            }
            catch (Exception ex)
            {
                problems.Add($"{label}: {ex.Message}");
            }
        }

        try { apps.AddRange(StartMenuShortcuts(ct)); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.Warn("installed", "Start Menu shortcuts could not be read", null, ex);
            problems.Add("Start Menu shortcuts: " + ex.Message);
        }

        if (apps.Count == 0)
            return problems.Count > 0
                ? Collected<List<InstalledApp>>.Fail(string.Join(" | ", problems.Take(5)))
                : Collected<List<InstalledApp>>.None("No installed-application entries were found.");
        return new Collected<List<InstalledApp>>(apps, CollectionStatus.Success, problems.Count > 0 ? $"{problems.Count} entries could not be read." : null);
    }

    private static List<InstalledApp> StartMenuShortcuts(CancellationToken ct)
    {
        var roots = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu),
            Environment.GetFolderPath(Environment.SpecialFolder.StartMenu),
        }.Where(r => !string.IsNullOrEmpty(r) && Directory.Exists(r)).ToList();

        var result = new List<InstalledApp>();
        Exception? failure = null;
        // The shell shortcut object is a single-threaded COM object, so it is used on its own STA thread.
        var thread = new Thread(() =>
        {
            try
            {
                Type? shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType is null) throw new InvalidOperationException("The Windows shortcut reader (WScript.Shell) is not available.");
                dynamic shell = Activator.CreateInstance(shellType)!;
                try
                {
                    foreach (string root in roots)
                    {
                        foreach (string link in Directory.EnumerateFiles(root, "*.lnk", new System.IO.EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, MaxRecursionDepth = 6 }).Take(3000))
                        {
                            if (ct.IsCancellationRequested) return;
                            try
                            {
                                dynamic shortcut = shell.CreateShortcut(link);
                                string target = shortcut.TargetPath ?? "";
                                if (target.Length == 0 || !target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) continue;
                                result.Add(new InstalledApp
                                {
                                    Source = "StartMenu",
                                    DisplayName = Path.GetFileNameWithoutExtension(link),
                                    TargetPath = target,
                                    InstallLocation = Path.GetDirectoryName(target),
                                    Key = link,
                                });
                            }
                            catch (COMException) { /* an unreadable shortcut is skipped */ }
                        }
                    }
                }
                finally { Marshal.FinalReleaseComObject(shell); }
            }
            catch (Exception ex) { failure = ex; }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.IsBackground = true;
        thread.Start();
        thread.Join();
        ct.ThrowIfCancellationRequested();
        if (failure is not null && result.Count == 0) throw failure;
        return result;
    }
}

public static class WindowsPaths
{
    public static string DataRoot => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "RobRunAnalyzer");
    public static string Database => Path.Combine(DataRoot, "analyzer.db");
    public static string Logs => Path.Combine(DataRoot, "Logs");
    public static string Recovered => Path.Combine(DataRoot, "Recovered");
    public static string DefaultReports => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), "RobRunAnalyzer", "Reports");

    /// <summary>Folders that hold many unrelated things; an executable found directly in one is inventoried alone.</summary>
    public static List<string> SharedFolders()
    {
        var folders = new List<string>();
        foreach (Environment.SpecialFolder special in new[]
                 {
                     Environment.SpecialFolder.UserProfile, Environment.SpecialFolder.DesktopDirectory, Environment.SpecialFolder.MyDocuments,
                     Environment.SpecialFolder.MyPictures, Environment.SpecialFolder.MyMusic, Environment.SpecialFolder.MyVideos,
                     Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86, Environment.SpecialFolder.CommonProgramFiles,
                     Environment.SpecialFolder.Windows, Environment.SpecialFolder.System, Environment.SpecialFolder.SystemX86,
                     Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolder.ApplicationData, Environment.SpecialFolder.CommonApplicationData,
                     Environment.SpecialFolder.CommonDesktopDirectory, Environment.SpecialFolder.CommonDocuments,
                 })
        {
            string path = Environment.GetFolderPath(special);
            if (!string.IsNullOrEmpty(path)) folders.Add(path);
        }
        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrEmpty(profile))
        {
            folders.Add(Path.Combine(profile, "Downloads"));
            folders.Add(Path.Combine(profile, "OneDrive"));
            folders.Add(Path.Combine(profile, "AppData", "LocalLow"));
            folders.Add(Path.Combine(profile, "AppData", "Local", "Temp"));
            folders.Add(Path.Combine(profile, "AppData", "Local", "Programs"));
        }
        folders.Add(Path.GetTempPath());
        return folders.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static List<string> AppDataRoots()
    {
        var roots = new List<string>
        {
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        };
        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrEmpty(profile)) roots.Add(Path.Combine(profile, "AppData", "LocalLow"));
        return roots.Where(r => !string.IsNullOrEmpty(r)).ToList();
    }
}

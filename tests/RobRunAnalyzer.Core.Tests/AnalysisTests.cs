using System.IO.Compression;
using System.Text;
using RobRunAnalyzer.Core.Analysis;
using RobRunAnalyzer.Core.Binary;
using RobRunAnalyzer.Core.Discovery;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Inventory;
using RobRunAnalyzer.Core.Models;
using RobRunAnalyzer.Core.Recovery;
using RobRunAnalyzer.Core.Reporting;
using RobRunAnalyzer.Core.Storage;
using RobRunAnalyzer.Fixtures;

namespace RobRunAnalyzer.Core.Tests;

internal sealed class Harness : IDisposable
{
    public TempDir Temp { get; } = new();
    public SyntheticScenario Scenario { get; }
    public AnalyzerStore Store { get; }
    public InventoryService Inventory { get; }
    public string RecoveryRoot => Path.Combine(Temp.Path, "recovered");

    public Harness()
    {
        Scenario = SyntheticScenario.Create(Path.Combine(Temp.Path, "machine"));
        Store = new AnalyzerStore(Path.Combine(Temp.Path, "db", "analyzer.db"));
        Inventory = new InventoryService(new FileIdentityReader(new NoSignatureVerifier()), NullLog.Instance);
    }

    public DiscoveryResult Discover() => Scenario.Engine().Run(new DiscoveryOptions(), null, CancellationToken.None);

    public AnalysisEngine Engine(IRuntimeMonitor? monitor = null)
    {
        var tools = new ToolLocator(Path.Combine(Temp.Path, "no-tools"));
        return new AnalysisEngine(
            Inventory, new PeAnalyzer(), new DieRunner(tools, NullLog.Instance),
            new SourceRecoveryService(new ManagedDecompiler(NullLog.Instance), new GhidraRunner(tools, NullLog.Instance), NullLog.Instance),
            monitor ?? new ScriptedRuntimeMonitor(Scenario.ScriptedEvents), Store, NullLog.Instance);
    }

    public AnalysisOptions Options => new() { RecoveryOutputRoot = RecoveryRoot, MonitoringDuration = TimeSpan.FromMilliseconds(50) };

    public AnalysisResult ApprovedSession()
    {
        DiscoveryResult discovery = Discover();
        discovery.Candidates.Single(c => c.Pid == SyntheticScenario.HelperPid).Decision = OwnerDecision.Approved;
        return AnalysisEngine.NewSession(discovery);
    }

    public void Dispose() { Store.Dispose(); Temp.Dispose(); }
}

public class FileInventoryTests
{
    [Fact]
    public void Inventory_lists_every_file_with_category_hash_and_metadata()
    {
        using var h = new Harness();
        Candidate helper = h.Discover().Candidates.Single(c => c.Pid == SyntheticScenario.HelperPid);
        ApplicationInventory inv = h.Inventory.Inventory(helper, new InventoryOptions(), null, CancellationToken.None);

        Assert.Equal(CollectionStatus.Success, inv.Status);
        Assert.Equal([h.Scenario.HelperDirectory], inv.Roots);
        Assert.Equal(5, inv.Files.Count);
        Assert.Equal("EXE", inv.Files.Single(f => f.RelativePath == "OverlayHelper.exe").Category);
        InventoryFile dll = inv.Files.Single(f => f.RelativePath == "render_core.dll");
        Assert.Equal("DLL", dll.Category);
        Assert.Equal("x64", dll.File.Architecture);
        Assert.Equal(64, dll.File.Sha256.Value!.Length);
        Assert.NotNull(dll.File.LastWriteUtc);
        Assert.Equal("JSON", inv.Files.Single(f => f.RelativePath == "settings.json").Category);
        Assert.Equal("OverlayHelper", inv.Files.Single(f => f.RelativePath == "OverlayHelper.exe").File.ProductName ?? "OverlayHelper");
    }

    [Fact]
    public void Duplicate_files_are_detected_by_hash()
    {
        using var h = new Harness();
        Candidate helper = h.Discover().Candidates.Single(c => c.Pid == SyntheticScenario.HelperPid);
        ApplicationInventory inv = h.Inventory.Inventory(helper, new InventoryOptions(), null, CancellationToken.None);
        InventoryFile duplicate = Assert.Single(inv.Files, f => f.DuplicateOf is not null);
        Assert.StartsWith("readme", Path.GetFileName(duplicate.File.Path));
        Assert.StartsWith("readme", Path.GetFileName(duplicate.DuplicateOf!));
    }

    [Fact]
    public void Executable_in_a_shared_folder_is_inventoried_alone()
    {
        using var h = new Harness();
        string downloads = Directory.CreateDirectory(Path.Combine(h.Temp.Path, "Downloads")).FullName;
        File.WriteAllText(Path.Combine(downloads, "tax-return.txt"), "personal");
        string exe = Path.Combine(downloads, "tool.exe");
        File.WriteAllBytes(exe, SyntheticBinaries.NativePe());
        var candidate = new Candidate { Id = "exe:test", DisplayName = "tool.exe", Kind = "Process", ExecutablePath = exe };

        ApplicationInventory inv = h.Inventory.Inventory(candidate, new InventoryOptions { SharedFolders = [downloads] }, null, CancellationToken.None);
        Assert.Equal([exe], inv.Files.Select(f => f.File.Path));
        Assert.Empty(inv.Roots);
        Assert.Contains(inv.Limitations, l => l.Area == "Inventory scope");
    }

    [Fact]
    public void Inventory_never_modifies_the_files_it_reads()
    {
        using var h = new Harness();
        var before = Directory.GetFiles(h.Scenario.HelperDirectory).ToDictionary(f => f, f => (File.GetLastWriteTimeUtc(f), Hasher.Sha256(f).Value));
        Candidate helper = h.Discover().Candidates.Single(c => c.Pid == SyntheticScenario.HelperPid);
        ApplicationInventory inv = h.Inventory.Inventory(helper, new InventoryOptions(), null, CancellationToken.None);
        var after = Directory.GetFiles(h.Scenario.HelperDirectory).ToDictionary(f => f, f => (File.GetLastWriteTimeUtc(f), Hasher.Sha256(f).Value));
        Assert.Equal(before, after);
        Assert.Equal(CollectionStatus.Success, h.Inventory.VerifyIntegrity(inv, CancellationToken.None).Status);
    }

    [Fact]
    public void File_limit_marks_the_inventory_as_truncated()
    {
        using var h = new Harness();
        Candidate helper = h.Discover().Candidates.Single(c => c.Pid == SyntheticScenario.HelperPid);
        ApplicationInventory inv = h.Inventory.Inventory(helper, new InventoryOptions { MaxFiles = 2 }, null, CancellationToken.None);
        Assert.True(inv.Truncated);
        Assert.Equal(2, inv.Files.Count);
        Assert.Contains(inv.Limitations, l => l.Area == "Inventory size");
    }
}

public class HashingTests
{
    [Fact]
    public void Sha256_matches_a_known_vector()
    {
        using var temp = new TempDir();
        string file = Path.Combine(temp.Path, "abc.txt");
        File.WriteAllText(file, "abc", new UTF8Encoding(false));
        Assert.Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", Hasher.Sha256(file).Value);
    }

    [Fact]
    public void Missing_file_is_reported_as_no_data_not_success()
    {
        Collected<string> result = Hasher.Sha256(Path.Combine(Path.GetTempPath(), "rra-does-not-exist-" + Guid.NewGuid()));
        Assert.Equal(CollectionStatus.NoDataFound, result.Status);
        Assert.Null(result.Value);
    }

    [Fact]
    public void Integrity_check_reports_changed_and_missing_files()
    {
        using var h = new Harness();
        Candidate helper = h.Discover().Candidates.Single(c => c.Pid == SyntheticScenario.HelperPid);
        ApplicationInventory inv = h.Inventory.Inventory(helper, new InventoryOptions(), null, CancellationToken.None);
        File.AppendAllText(Path.Combine(h.Scenario.HelperDirectory, "settings.json"), " ");
        File.Delete(Path.Combine(h.Scenario.HelperDirectory, "readme-copy.txt"));

        IntegrityCheck check = h.Inventory.VerifyIntegrity(inv, CancellationToken.None);
        Assert.Equal([Path.Combine(h.Scenario.HelperDirectory, "settings.json")], check.Changed);
        Assert.Equal([Path.Combine(h.Scenario.HelperDirectory, "readme-copy.txt")], check.Missing);
    }
}

public class BinaryIdentificationTests
{
    private static BinaryReport Analyze(string path) => new PeAnalyzer().Analyze(path);

    [Fact]
    public void Native_binary_is_identified_with_imports_and_architecture()
    {
        using var h = new Harness();
        BinaryReport report = Analyze(Path.Combine(h.Scenario.HelperDirectory, "render_core.dll"));
        Assert.Equal(CollectionStatus.Success, report.Status);
        Assert.Equal(BinaryKind.NativeCpp, report.PrimaryKind);
        Assert.Equal("x64", report.Architecture);
        Assert.Equal("PE32+ (64-bit)", report.Format);
        ImportedLibrary user32 = report.Imports.Single(i => i.Name == "USER32.dll");
        Assert.Equal(["CreateWindowExW", "SetLayeredWindowAttributes", "SendInput", "GetAsyncKeyState"], user32.Functions);
        Assert.Contains("Direct3D 11", report.Frameworks);
        Assert.Contains(report.Frameworks, f => f.Contains("ImGui"));
        Assert.Contains(report.Runtime, r => r.Contains("VCRUNTIME140"));
    }

    [Fact]
    public void Managed_binary_is_identified_with_metadata()
    {
        using var h = new Harness();
        BinaryReport report = Analyze(h.Scenario.HelperExe);
        Assert.Equal(BinaryKind.DotNetManaged, report.PrimaryKind);
        Assert.Equal("OverlayHelper", report.Managed!.AssemblyName);
        Assert.Contains("OverlayHelper.Core", report.Managed.Namespaces);
        Assert.Contains("ReadProcessMemory", report.Managed.PInvokeFunctions);
        Assert.Contains("user32.dll", report.Managed.PInvokeModules);
        Assert.True(report.Managed.TypeCount >= 3);
    }

    [Fact]
    public void Unity_il2cpp_game_is_identified_from_its_layout()
    {
        using var h = new Harness();
        BinaryReport report = Analyze(h.Scenario.GameExe);
        Assert.Equal(BinaryKind.UnityIl2Cpp, report.PrimaryKind);
        Assert.Contains(report.Kinds, k => k.Kind == BinaryKind.UnityIl2Cpp && k.Evidence.Contains("global-metadata.dat"));
    }

    [Fact]
    public void Unity_mono_game_is_identified_from_its_layout()
    {
        using var temp = new TempDir();
        string exe = Path.Combine(temp.Path, "game.exe");
        File.WriteAllBytes(exe, SyntheticBinaries.NativePe([new("UnityPlayer.dll", "UnityMain")]));
        File.WriteAllBytes(Path.Combine(temp.Path, "UnityPlayer.dll"), SyntheticBinaries.NativePe(dll: true));
        Directory.CreateDirectory(Path.Combine(temp.Path, "game_Data", "Managed"));
        Directory.CreateDirectory(Path.Combine(temp.Path, "MonoBleedingEdge"));
        Assert.Equal(BinaryKind.UnityMono, Analyze(exe).PrimaryKind);
    }

    [Fact]
    public void An_external_program_is_not_called_unity_just_because_the_game_is()
    {
        using var h = new Harness();
        Assert.DoesNotContain(Analyze(h.Scenario.NotePalExe).Kinds, k => k.Kind is BinaryKind.UnityIl2Cpp or BinaryKind.UnityMono);
        Assert.DoesNotContain(Analyze(h.Scenario.HelperExe).Kinds, k => k.Kind is BinaryKind.UnityIl2Cpp or BinaryKind.UnityMono);
    }

    [Theory]
    [InlineData("Go build ID: \"abc\"", BinaryKind.Go)]
    [InlineData("/rustc/1234abcd/library/std/src/panicking.rs", BinaryKind.Rust)]
    [InlineData("NUITKA_ONEFILE_PARENT", BinaryKind.PythonPackaged)]
    [InlineData("AU3!EA06", BinaryKind.AutoIt)]
    [InlineData("launch4j", BinaryKind.Java)]
    public void Toolchain_markers_identify_other_program_kinds(string marker, BinaryKind expected)
    {
        using var temp = new TempDir();
        string exe = Path.Combine(temp.Path, "app.exe");
        File.WriteAllBytes(exe, SyntheticBinaries.NativePe([new("KERNEL32.dll", "ExitProcess")], markers: [marker]));
        Assert.Equal(expected, Analyze(exe).PrimaryKind);
    }

    [Fact]
    public void PyInstaller_package_is_identified_by_its_archive_magic()
    {
        using var temp = new TempDir();
        string exe = Path.Combine(temp.Path, "tool.exe");
        byte[] pe = SyntheticBinaries.NativePe([new("KERNEL32.dll", "ExitProcess")]);
        File.WriteAllBytes(exe, [.. pe, (byte)'M', (byte)'E', (byte)'I', 0x0C, 0x0B, 0x0A, 0x0B, 0x0E, 0, 0, 0, 0]);
        BinaryReport report = Analyze(exe);
        Assert.Equal(BinaryKind.PythonPackaged, report.PrimaryKind);
    }

    [Fact]
    public void Packed_section_names_are_reported_as_protection_without_any_unpacking()
    {
        using var temp = new TempDir();
        string exe = Path.Combine(temp.Path, "packed.exe");
        File.WriteAllBytes(exe, SyntheticBinaries.NativePe(textSectionName: "UPX0"));
        BinaryReport report = Analyze(exe);
        Assert.Contains(report.ProtectionHints, p => p.Contains("UPX"));
        Assert.Contains(report.Limitations, l => l.Contains("No unpacking or protection bypass was attempted"));
    }

    [Fact]
    public void Non_executable_file_is_reported_as_not_a_portable_executable()
    {
        using var temp = new TempDir();
        string file = Path.Combine(temp.Path, "notes.dll");
        File.WriteAllText(file, "this is not a program");
        BinaryReport report = Analyze(file);
        Assert.Equal(BinaryKind.NotPortableExecutable, report.PrimaryKind);
        Assert.Equal(CollectionStatus.Success, report.Status);
    }

    [Fact]
    public void Truncated_executable_is_reported_as_failed_not_successful()
    {
        using var temp = new TempDir();
        string file = Path.Combine(temp.Path, "broken.exe");
        File.WriteAllBytes(file, SyntheticBinaries.NativePe().AsSpan(0, 150).ToArray());
        BinaryReport report = Analyze(file);
        Assert.NotEqual(CollectionStatus.Success, report.Status);
    }

    [Fact]
    public void Dotnet_single_file_bundle_table_is_read_and_assemblies_extracted()
    {
        using var temp = new TempDir();
        byte[] assembly = SyntheticBinaries.ManagedAssembly("Inner", "public class Inner { public int Value => 42; }", executable: false);
        byte[] signature = [0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32, 0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae];
        var ms = new MemoryStream();
        var w = new BinaryWriter(ms, Encoding.UTF8);
        w.Write(new byte[64]);
        long headerOffsetSlot = ms.Position;
        w.Write(0L);
        w.Write(signature);
        long assemblyOffset = ms.Position;
        w.Write(assembly);
        long header = ms.Position;
        w.Write(6u); w.Write(0u); w.Write(1); w.Write("bundleid");
        w.Write(0L); w.Write(0L); w.Write(0L); w.Write(0L); w.Write(0UL);
        w.Write(assemblyOffset); w.Write((long)assembly.Length); w.Write(0L); w.Write((byte)1); w.Write("Inner.dll");
        byte[] data = ms.ToArray();
        BitConverter.GetBytes(header).CopyTo(data, headerOffsetSlot);
        string bundle = Path.Combine(temp.Path, "bundle.exe");
        File.WriteAllBytes(bundle, data);

        List<string> extracted = DotNetBundleReader.ExtractAssemblies(bundle, Path.Combine(temp.Path, "out"));
        string inner = Assert.Single(extracted);
        Assert.Equal(assembly, File.ReadAllBytes(inner));
    }
}

public class SourceRecoveryTests
{
    [Fact]
    public void Managed_assembly_is_reconstructed_by_the_real_decompiler_and_labelled()
    {
        using var h = new Harness();
        string output = Path.Combine(h.Temp.Path, "decompiled");
        BinaryRecovery recovery = new ManagedDecompiler(NullLog.Instance).Decompile(h.Scenario.HelperExe, output, TimeSpan.FromMinutes(5), CancellationToken.None);

        Assert.Equal(CollectionStatus.Success, recovery.Status);
        Assert.True(recovery.FilesWritten >= 2);
        string[] files = Directory.GetFiles(output, "*.cs", SearchOption.AllDirectories);
        string settings = File.ReadAllText(files.Single(f => Path.GetFileName(f) == "Settings.cs"));
        Assert.StartsWith("// RECONSTRUCTED SOURCE", settings);
        Assert.Contains("NOT the original source", settings);
        Assert.Contains("class Settings", settings);
        Assert.Contains("TargetProcess", settings);
        Assert.All(files, f => Assert.StartsWith("// RECONSTRUCTED SOURCE", File.ReadAllText(f)));
        Assert.Contains("OverlayHelper.Core", recovery.Namespaces);
    }

    [Fact]
    public void A_file_that_is_not_an_assembly_is_reported_as_failed_and_nothing_is_invented()
    {
        using var h = new Harness();
        string output = Path.Combine(h.Temp.Path, "decompiled");
        BinaryRecovery recovery = new ManagedDecompiler(NullLog.Instance).Decompile(h.Scenario.NotePalExe, output, TimeSpan.FromMinutes(1), CancellationToken.None);
        Assert.NotEqual(CollectionStatus.Success, recovery.Status);
        Assert.Equal(0, recovery.FilesWritten);
        Assert.Empty(Directory.Exists(output) ? Directory.GetFiles(output, "*.cs", SearchOption.AllDirectories) : []);
    }

    [Fact]
    public async Task Recovery_classifies_managed_reconstruction_as_class_2_and_reports_missing_ghidra_honestly()
    {
        using var h = new Harness();
        AnalysisResult result = await h.Engine().RunAsync(h.ApprovedSession(), h.Options, null, null, CancellationToken.None);
        RecoveryResult recovery = Assert.Single(result.Recovery);

        Assert.Equal(RecoveryClassification.ManagedReconstruction, recovery.Classification);
        Assert.Contains("not the original source", recovery.Explanation);
        BinaryRecovery native = recovery.Binaries.Single(b => b.Path.EndsWith("render_core.dll"));
        Assert.Equal("NativePseudocode", native.Method);
        Assert.Equal(CollectionStatus.DataUnavailable, native.Status); // Ghidra is not present in the test environment
        Assert.Contains("Ghidra was not found", native.Detail);
        Assert.Equal(0, native.DecompiledFunctionCount);
    }

    [Fact]
    public async Task Native_only_application_without_ghidra_is_class_4_not_a_claimed_reconstruction()
    {
        using var h = new Harness();
        DiscoveryResult discovery = h.Discover();
        discovery.Candidates.Single(c => c.Pid == SyntheticScenario.CrashPid).Decision = OwnerDecision.Approved;
        AnalysisResult result = await h.Engine().RunAsync(AnalysisEngine.NewSession(discovery), h.Options, null, null, CancellationToken.None);
        RecoveryResult recovery = Assert.Single(result.Recovery);
        Assert.Equal(RecoveryClassification.PartialMetadataOrSymbols, recovery.Classification);
        Assert.DoesNotContain(recovery.Binaries, b => b.Status == CollectionStatus.Success);
    }

    [Fact]
    public async Task Duplicate_candidates_sharing_one_id_are_analysed_once_and_recovery_does_not_throw()
    {
        using var h = new Harness();
        DiscoveryResult discovery = h.Discover();
        Candidate helper = discovery.Candidates.Single(c => c.Pid == SyntheticScenario.HelperPid);
        helper.Decision = OwnerDecision.Approved;

        // The same executable under a second PID shares the candidate Id (crashpad children do this).
        // When both rows were approved the application was inventoried and analysed twice, and
        // Source recovery threw "An item with the same key has already been added".
        Candidate twin = helper with { Pid = SyntheticScenario.HelperPid + 1, Process = null };
        twin.Decision = OwnerDecision.Approved;
        discovery.Candidates.Add(twin);

        AnalysisResult result = await h.Engine().RunAsync(AnalysisEngine.NewSession(discovery), h.Options, null, null, CancellationToken.None);

        Assert.Single(result.Inventories);
        Assert.Single(result.Recovery);
        Assert.Equal(result.Binaries.Count, result.Binaries.Select(b => b.Path).Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }

    [Fact]
    public async Task RecoverAsync_tolerates_duplicate_binary_reports_for_the_same_path()
    {
        using var h = new Harness();
        Candidate helper = h.Discover().Candidates.Single(c => c.Pid == SyntheticScenario.HelperPid);
        ApplicationInventory inv = h.Inventory.Inventory(helper, new InventoryOptions(), null, CancellationToken.None);
        var pe = new PeAnalyzer();
        List<BinaryReport> reports = inv.Files
            .Where(f => f.Category is "EXE" or "DLL" && f.File.Status == CollectionStatus.Success)
            .Select(f => pe.Analyze(f.File.Path))
            .ToList();
        Assert.NotEmpty(reports);

        var tools = new ToolLocator(Path.Combine(h.Temp.Path, "no-tools"));
        var recovery = new SourceRecoveryService(new ManagedDecompiler(NullLog.Instance), new GhidraRunner(tools, NullLog.Instance), NullLog.Instance);
        RecoveryResult result = await recovery.RecoverAsync(helper, inv, [.. reports, .. reports], new RecoveryOptions(), h.RecoveryRoot, null, CancellationToken.None);

        Assert.Equal(result.Binaries.Count, result.Binaries.Select(b => b.Path).Distinct(StringComparer.OrdinalIgnoreCase).Count());
    }
}

public class IndicatorTests
{
    [Fact]
    public async Task Indicators_separate_observations_from_hypotheses_and_never_copy_setting_values()
    {
        using var h = new Harness();
        AnalysisResult result = await h.Engine().RunAsync(h.ApprovedSession(), h.Options, null, null, CancellationToken.None);

        var esp = result.Indicators.Where(i => i.Section == "ESP").ToList();
        var input = result.Indicators.Where(i => i.Section == "Input").ToList();
        Assert.Contains(esp, i => i.Verified && i.Category == "Separate overlay windows" && i.Statement.Contains("click-through"));
        Assert.Contains(esp, i => i.Verified && i.Category == "Graphics-related dependencies" && i.Statement.Contains("Direct3D 11"));
        Assert.Contains(esp, i => i.Verified && i.Category == "Relevant configuration files" && i.Statement.Contains("espBoxes"));
        Assert.Contains(esp, i => !i.Verified && i.Category == "Hypothesis");
        Assert.Contains(input, i => i.Verified && i.Statement.Contains("SendInput"));
        Assert.Contains(input, i => i.Verified && i.Category == "Relevant configuration files" && i.Statement.Contains("hotkey"));
        Assert.Contains(input, i => !i.Verified);
        Assert.All(result.Indicators.Where(i => i.Category == "Hypothesis"), i => Assert.False(i.Verified));

        string all = Json.Serialize(result.Indicators);
        Assert.DoesNotContain("SYNTHETIC-VALUE-NOT-TO-BE-COPIED", all);
        Assert.DoesNotContain("licenseKey", all);
    }

    [Theory]
    [InlineData("espEnabled", "esp", true)]
    [InlineData("esp_boxes", "esp", true)]
    [InlineData("response", "esp", false)]
    [InlineData("aimKey", "aim", true)]
    [InlineData("claim", "aim", false)]
    [InlineData("AimFov", "fov", true)]
    public void Short_keywords_match_only_at_word_boundaries(string key, string word, bool expected)
    {
        var method = typeof(IndicatorBuilder).GetMethod("ContainsWord", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Static)!;
        Assert.Equal(expected, (bool)method.Invoke(null, [key, word])!);
    }
}

public class ReportGenerationTests
{
    [Fact]
    public async Task Report_folder_contains_every_required_file_and_all_sixteen_sections()
    {
        using var h = new Harness();
        AnalysisResult result = await h.Engine().RunAsync(h.ApprovedSession(), h.Options, null, null, CancellationToken.None);
        string reports = Path.Combine(h.Temp.Path, "RobRunAnalyzer", "Reports");
        ReportOutput output = new ReportWriter(NullLog.Instance).Write(result, reports, h.Store.ReadAudit(), new DateTime(2026, 1, 15, 18, 30, 5));

        Assert.Equal(Path.Combine(reports, "2026-01-15_18-30-05"), output.Directory);
        foreach (string required in ReportWriter.RequiredFiles)
        {
            var info = new FileInfo(Path.Combine(output.Directory, required));
            Assert.True(info.Exists, required + " is missing");
            Assert.True(info.Length > 0, required + " is empty");
        }
        string html = File.ReadAllText(output.SummaryPath);
        for (int i = 1; i <= 16; i++) Assert.Contains($"id=\"s{i}\"", html);
        Assert.Contains("ESP architecture indicators", html);
        Assert.Contains("Input and targeting architecture indicators", html);
        Assert.Contains("Collection limitations", html);
        Assert.Contains("OverlayHelper.exe", html);
        Assert.DoesNotContain("SAMPLE REPORT", html); // only synthetic sample runs carry the banner

        string decompilation = File.ReadAllText(Path.Combine(output.Directory, "decompilation-report.html"));
        Assert.Contains("reconstructed output", decompilation);
        Assert.NotEmpty(Directory.GetFiles(Path.Combine(output.Directory, "reconstructed"), "Settings.cs", SearchOption.AllDirectories));

        string files = File.ReadAllText(Path.Combine(output.Directory, "files.csv"));
        Assert.Contains("render_core.dll", files);
        string network = File.ReadAllText(Path.Combine(output.Directory, "network.csv"));
        Assert.Contains("192.0.2.10:443", network);
        string hashes = File.ReadAllText(Path.Combine(output.Directory, "hashes.csv"));
        Assert.Contains(Hasher.Sha256(h.Scenario.HelperExe).Value!, hashes);

        // Every JSON file parses.
        foreach (string json in Directory.GetFiles(output.Directory, "*.json"))
            using (System.Text.Json.JsonDocument.Parse(File.ReadAllText(json))) { }

        // The manifest's hashes match the files.
        foreach (string line in File.ReadAllLines(Path.Combine(output.Directory, "report-manifest.csv")).Skip(1).Take(10))
        {
            string[] parts = line.Split(',');
            Assert.Equal(parts[0], Hasher.Sha256(Path.Combine(output.Directory, parts[1])).Value);
        }
    }

    [Fact]
    public void Discovery_only_report_says_what_was_not_run_instead_of_inventing_it()
    {
        using var h = new Harness();
        AnalysisResult result = AnalysisEngine.NewSession(h.Discover());
        ReportOutput output = new ReportWriter(NullLog.Instance).Write(result, Path.Combine(h.Temp.Path, "r"), []);
        string html = File.ReadAllText(output.SummaryPath);
        Assert.Contains("Run-time monitoring was not run", html);
        Assert.Contains("Source recovery was not run", html);
        Assert.Contains("No application was inventoried", html);
        Assert.Contains("\"status\": \"NotRun\"", File.ReadAllText(Path.Combine(output.Directory, "runtime-events.json")));
        Assert.Single(File.ReadAllLines(Path.Combine(output.Directory, "files.csv")));
    }

    [Fact]
    public async Task Report_can_be_exported_as_a_zip_archive()
    {
        using var h = new Harness();
        AnalysisResult result = await h.Engine().RunAsync(h.ApprovedSession(), h.Options, null, null, CancellationToken.None);
        ReportOutput output = new ReportWriter(NullLog.Instance).Write(result, Path.Combine(h.Temp.Path, "r"), h.Store.ReadAudit());
        string zip = ReportWriter.ExportZip(output.Directory);
        using ZipArchive archive = ZipFile.OpenRead(zip);
        var names = archive.Entries.Select(e => e.FullName.Replace('\\', '/')).ToList();
        foreach (string required in ReportWriter.RequiredFiles)
            Assert.Contains(names, n => n.EndsWith("/" + required));
    }

    [Fact]
    public void Synthetic_flag_puts_a_banner_on_the_report()
    {
        using var h = new Harness();
        AnalysisResult result = AnalysisEngine.NewSession(h.Discover() with { SyntheticData = true });
        ReportOutput output = new ReportWriter(NullLog.Instance).Write(result, Path.Combine(h.Temp.Path, "r"), []);
        Assert.Contains("SAMPLE REPORT - SYNTHETIC DATA", File.ReadAllText(output.SummaryPath));
        Assert.Contains("\"synthetic\": true", File.ReadAllText(Path.Combine(output.Directory, "findings.json")));
    }

    [Theory]
    [InlineData("plain", "plain")]
    [InlineData("a,b", "\"a,b\"")]
    [InlineData("say \"hi\"", "\"say \"\"hi\"\"\"")]
    [InlineData("=HYPERLINK(\"x\")", "\"'=HYPERLINK(\"\"x\"\")\"")]
    [InlineData("@cmd", "'@cmd")]
    public void Csv_cells_are_quoted_and_formulas_neutralised(string input, string expected) =>
        Assert.Equal(expected, Csv.Escape(input));

    [Fact]
    public void Html_report_escapes_text_taken_from_the_machine()
    {
        using var h = new Harness();
        DiscoveryResult discovery = h.Discover();
        var hostile = discovery.Candidates[1] with { DisplayName = "<script>alert(1)</script>", Classification = Classification.PotentiallyRelated };
        discovery.Candidates[1] = hostile;
        ReportOutput output = new ReportWriter(NullLog.Instance).Write(AnalysisEngine.NewSession(discovery), Path.Combine(h.Temp.Path, "r"), []);
        string html = File.ReadAllText(output.SummaryPath);
        Assert.DoesNotContain("<script>alert(1)</script>", html);
        Assert.Contains("&lt;script&gt;alert(1)&lt;/script&gt;", html);
    }
}

public class PermissionDeniedTests
{
    [Fact]
    public void Exceptions_map_to_the_right_collection_status()
    {
        Assert.Equal(CollectionStatus.AccessDenied, Collect.Classify(new UnauthorizedAccessException("no")).Status);
        Assert.Equal(CollectionStatus.AccessDenied, Collect.Classify(new System.ComponentModel.Win32Exception(5)).Status);
        Assert.Equal(CollectionStatus.NoDataFound, Collect.Classify(new FileNotFoundException("gone")).Status);
        Assert.Equal(CollectionStatus.DataUnavailable, Collect.Classify(new PlatformNotSupportedException()).Status);
        Assert.Equal(CollectionStatus.Failed, Collect.Classify(new InvalidDataException("bad")).Status);
        Assert.Equal(CollectionStatus.AccessDenied, Collect.Try<string>(() => throw new UnauthorizedAccessException()).Status);
        Assert.Equal(CollectionStatus.NoDataFound, Collect.Try(() => "").Status);
        Assert.Equal(CollectionStatus.Success, Collect.Try(() => "value").Status);
    }

    [Fact]
    public void Unreadable_file_or_folder_is_recorded_as_an_error_and_never_as_success()
    {
        using var h = new Harness();
        string blockedDir = Directory.CreateDirectory(Path.Combine(h.Scenario.HelperDirectory, "locked")).FullName;
        string blockedFile = Path.Combine(blockedDir, "secret.dat");
        File.WriteAllText(blockedFile, "data");
        Candidate helper = h.Discover().Candidates.Single(c => c.Pid == SyntheticScenario.HelperPid);

        FileStream? exclusive = null;
        try
        {
            if (OperatingSystem.IsWindows())
                exclusive = new FileStream(blockedFile, FileMode.Open, FileAccess.ReadWrite, FileShare.None); // sharing violation for every other reader
            else
                File.SetUnixFileMode(blockedDir, UnixFileMode.None); // permission denied

            ApplicationInventory inv = h.Inventory.Inventory(helper, new InventoryOptions(), null, CancellationToken.None);
            InventoryError error = Assert.Single(inv.Errors);
            Assert.NotEqual(CollectionStatus.Success, error.Status);
            if (!OperatingSystem.IsWindows())
            {
                Assert.Equal(CollectionStatus.AccessDenied, error.Status);
                Assert.Contains(inv.Limitations, l => l.Status == CollectionStatus.AccessDenied);
                Assert.DoesNotContain(inv.Files, f => f.File.Path == blockedFile);
            }
            else
            {
                InventoryFile entry = inv.Files.Single(f => f.File.Path == blockedFile);
                Assert.NotEqual(CollectionStatus.Success, entry.File.Sha256.Status);
                Assert.Null(entry.File.Sha256.Value);
            }
            Assert.Equal(CollectionStatus.Success, inv.Status); // the rest of the inventory is still good
            Assert.Equal(5, inv.Files.Count(f => !f.File.Path.StartsWith(blockedDir)));
        }
        finally { exclusive?.Dispose(); }
    }

    [Fact]
    public void Failed_installed_app_collection_is_a_limitation_not_an_empty_success()
    {
        using var h = new Harness();
        DiscoveryResult result = h.Scenario.Engine(installed: Collected<List<InstalledApp>>.Denied("Registry access denied (synthetic)."))
            .Run(new DiscoveryOptions(), null, CancellationToken.None);
        Assert.Equal(CollectionStatus.AccessDenied, result.InstalledApps.Status);
        Assert.Contains(result.Limitations, l => l.Area == "Installed applications" && l.Status == CollectionStatus.AccessDenied);
    }

    [Fact]
    public async Task Unavailable_runtime_monitor_is_reported_as_unavailable()
    {
        using var h = new Harness();
        AnalysisResult result = await h.Engine(new UnavailableRuntimeMonitor()).RunAsync(h.ApprovedSession(), h.Options, null, null, CancellationToken.None);
        Assert.Equal(CollectionStatus.DataUnavailable, result.Runtime!.Status);
        Assert.Contains(ReportWriter.AllLimitations(result), l => l.Area == "Run-time monitoring" && l.Status == CollectionStatus.DataUnavailable);
    }
}

public class InterruptedCollectionTests
{
    [Fact]
    public async Task Analysis_refuses_to_run_without_owner_approval()
    {
        using var h = new Harness();
        AnalysisResult session = AnalysisEngine.NewSession(h.Discover()); // nothing approved
        await Assert.ThrowsAsync<InvalidOperationException>(() => h.Engine().RunAsync(session, h.Options, null, null, CancellationToken.None));
    }

    [Fact]
    public async Task Approving_only_in_the_id_list_is_not_enough()
    {
        using var h = new Harness();
        DiscoveryResult discovery = h.Discover();
        Candidate helper = discovery.Candidates.Single(c => c.Pid == SyntheticScenario.HelperPid);
        var session = new AnalysisResult { SessionId = "forged", StartedUtc = DateTime.UtcNow, Discovery = discovery, ApprovedCandidateIds = [helper.Id] };
        await Assert.ThrowsAsync<InvalidOperationException>(() => h.Engine().RunAsync(session, h.Options, null, null, CancellationToken.None));
    }

    [Fact]
    public async Task Stopping_keeps_finished_stages_and_marks_the_run_as_stopped()
    {
        using var h = new Harness();
        using var cts = new CancellationTokenSource();
        // The monitor runs "forever"; the static stages finish, then the owner presses Stop.
        var monitor = new ScriptedRuntimeMonitor(h.Scenario.ScriptedEvents, TimeSpan.FromMinutes(10));
        var progress = new InlineProgress(p => { if (p.Stage == AnalysisEngine.StageRuntime) cts.Cancel(); });

        AnalysisResult result = await h.Engine(monitor).RunAsync(h.ApprovedSession(), h.Options, progress, null, cts.Token);

        Assert.True(result.Cancelled);
        Assert.Contains(AnalysisEngine.StageInventory, result.CompletedStages);
        Assert.Contains(AnalysisEngine.StageBinary, result.CompletedStages);
        Assert.Contains(AnalysisEngine.StageRecovery, result.CompletedStages);
        Assert.DoesNotContain(AnalysisEngine.StageIntegrity, result.CompletedStages);
        Assert.NotEmpty(result.Inventories);
        Assert.True(result.Runtime!.StoppedEarly);
        Assert.NotEmpty(result.Indicators); // documented from what was collected
        Assert.Contains(result.Limitations, l => l.Detail.Contains("was stopped during"));
        Assert.Null(h.Store.FindInterruptedSession()); // a deliberate stop is not an interruption
    }

    [Fact]
    public async Task Cancelling_during_inventory_reports_no_stage_as_complete()
    {
        using var h = new Harness();
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        AnalysisResult result = await h.Engine().RunAsync(h.ApprovedSession(), h.Options, null, null, cts.Token);
        Assert.True(result.Cancelled);
        Assert.DoesNotContain(AnalysisEngine.StageInventory, result.CompletedStages);
        Assert.Empty(result.Inventories);
        Assert.Empty(result.Recovery);
    }

    [Fact]
    public async Task Interrupted_session_is_found_and_resumed_from_the_last_finished_stage()
    {
        using var h = new Harness();
        AnalysisResult first = await h.Engine().RunAsync(h.ApprovedSession(), h.Options, null, null, CancellationToken.None);
        Assert.False(first.Cancelled);

        // Simulate a crash after the binary stage: the saved state has two finished stages and is still "running".
        AnalysisResult crashed = Json.Deserialize<AnalysisResult>(Json.Serialize(first))!;
        crashed.CompletedStages = [AnalysisEngine.StageInventory, AnalysisEngine.StageBinary];
        crashed.Recovery = [];
        crashed.Runtime = null;
        crashed.Indicators = [];
        crashed.FinishedUtc = null;
        h.Store.SaveSession(crashed, "running", AnalysisEngine.StageBinary);

        SessionRow interrupted = Assert.IsType<SessionRow>(h.Store.FindInterruptedSession());
        Assert.Equal(AnalysisEngine.StageBinary, interrupted.Stage);
        AnalysisResult loaded = h.Store.LoadSession(interrupted.Id)!;
        Assert.Equal(OwnerDecision.Approved, loaded.Discovery.Candidates.Single(c => c.Pid == SyntheticScenario.HelperPid).Decision);

        int inventoryRuns = 0;
        var progress = new InlineProgress(p => { if (p.Stage == AnalysisEngine.StageInventory) inventoryRuns++; });
        AnalysisResult resumed = await h.Engine().RunAsync(loaded, h.Options, progress, null, CancellationToken.None);

        Assert.Equal(0, inventoryRuns); // finished stages are not repeated
        Assert.Equal(6, resumed.CompletedStages.Count);
        Assert.NotEmpty(resumed.Recovery);
        Assert.NotNull(resumed.Runtime);
        Assert.Null(h.Store.FindInterruptedSession());
    }

    private sealed class InlineProgress(Action<ProgressUpdate> action) : IProgress<ProgressUpdate>
    {
        public void Report(ProgressUpdate value) => action(value);
    }
}

public class StoreTests
{
    [Fact]
    public void Consent_decisions_settings_and_audit_are_persisted()
    {
        using var temp = new TempDir();
        string db = Path.Combine(temp.Path, "a.db");
        var candidate = new Candidate { Id = "exe:1", DisplayName = "x.exe", Kind = "Process", ExecutablePath = @"C:\x\x.exe" };
        using (var store = new AnalyzerStore(db))
        {
            Assert.Null(store.ConsentGivenUtc());
            store.RecordConsent(@"PC\owner");
            store.SaveDecision(candidate, OwnerDecision.Approved);
            store.SaveDecision(candidate, OwnerDecision.Rejected);
            store.SaveSettings(new AppSettings { MonitoringSeconds = 300, GameNameHints = ["Rob Run", "RobRun"] });
        }
        using (var store = new AnalyzerStore(db))
        {
            Assert.NotNull(store.ConsentGivenUtc());
            Assert.Equal(OwnerDecision.Rejected, store.LoadDecisions()["exe:1"]);
            Assert.Equal(300, store.LoadSettings().MonitoringSeconds);
            List<AuditEntry> audit = store.ReadAudit();
            Assert.Contains(audit, a => a.Action == "consent.granted");
            Assert.Contains(audit, a => a.Action == "candidate.approved");
            Assert.Contains(audit, a => a.Action == "candidate.rejected");
            store.RevokeConsent();
            Assert.Null(store.ConsentGivenUtc());
        }
    }

    [Fact]
    public async Task Analysis_writes_an_audit_trail_of_what_it_collected()
    {
        using var h = new Harness();
        await h.Engine().RunAsync(h.ApprovedSession(), h.Options, null, null, CancellationToken.None);
        var actions = h.Store.ReadAudit().Select(a => a.Action).ToHashSet();
        Assert.Superset(new HashSet<string> { "analysis.start", "inventory.start", "inventory.finish", "binary.finish", "recovery.finish", "runtime.start", "runtime.finish", "integrity.check", "analysis.finish" }, actions);
    }
}

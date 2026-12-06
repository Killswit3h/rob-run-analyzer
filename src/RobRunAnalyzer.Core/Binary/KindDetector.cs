using System.Reflection.PortableExecutable;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Core.Binary;

/// <summary>
/// Decides what kind of program a PE file is, from its own bytes and the files beside it.
/// Every finding carries the observation it rests on. Nothing here depends on the game's technology.
/// </summary>
public static class KindDetector
{
    private static readonly byte[] DotNetBundleSignature =
    [
        0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
        0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
    ];

    private static readonly byte[] PyInstallerMagic = [(byte)'M', (byte)'E', (byte)'I', 0x0C, 0x0B, 0x0A, 0x0B, 0x0E];

    public static BinaryReport Apply(BinaryReport report, byte[] data, PEHeaders headers, IFileProbe probe)
    {
        var kinds = new List<KindFinding>();
        var runtime = new List<string>();
        var compiler = new List<string>(report.Compiler);
        var frameworks = new List<string>();
        var protection = new List<string>();
        var markers = new List<string>();
        ReadOnlySpan<byte> span = data;

        string directory = TextUtil.DirectoryOf(report.Path) ?? "";
        string stem = TextUtil.Stem(report.Path);
        string fileName = TextUtil.FileName(report.Path);
        bool Sibling(string relative) => directory.Length > 0 && probe.FileExists(TextUtil.Combine(directory, relative));
        bool SiblingDir(string relative) => directory.Length > 0 && probe.DirectoryExists(TextUtil.Combine(directory, relative));
        bool Imports(string prefix) => report.Imports.Any(i => i.Name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));
        bool Marker(string text, bool anyEncoding = true)
        {
            bool found = anyEncoding ? ByteSearch.Contains(data, text) : ByteSearch.ContainsAscii(data, text);
            if (found) markers.Add(text);
            return found;
        }

        // ----- Drivers -----
        if (headers.PEHeader!.Subsystem == Subsystem.Native || fileName.EndsWith(".sys", StringComparison.OrdinalIgnoreCase))
            kinds.Add(new KindFinding(BinaryKind.Driver, $"PE subsystem is {headers.PEHeader.Subsystem}" + (Imports("ntoskrnl") ? " and the file imports ntoskrnl.exe." : ".")));

        // ----- .NET -----
        if (report.Managed is not null)
        {
            kinds.Add(new KindFinding(BinaryKind.DotNetManaged, "The file has a CLR header and readable .NET metadata."));
            runtime.Add(report.Managed.TargetFramework is { } tf ? $".NET ({tf})" : ".NET (target framework attribute not present)");
        }
        else
        {
            bool bundle = span.IndexOf(DotNetBundleSignature) >= 0;
            bool hostConfig = Sibling(stem + ".runtimeconfig.json") || Sibling(stem + ".deps.json");
            bool hostImports = ByteSearch.ContainsAscii(span, "hostfxr") || ByteSearch.ContainsUtf16(span, "hostfxr");
            if (bundle && hostImports)
            {
                kinds.Add(new KindFinding(BinaryKind.DotNetHost, "Native .NET single-file host: the .NET bundle signature and hostfxr references are present. Managed assemblies are embedded in the file."));
                runtime.Add(".NET (single-file bundle)");
            }
            else if (hostConfig && Sibling(stem + ".dll"))
            {
                kinds.Add(new KindFinding(BinaryKind.DotNetHost, $"Native .NET application host: {stem}.dll and {stem}.runtimeconfig.json or .deps.json are beside it. The program code is in {stem}.dll."));
                runtime.Add(".NET (application host)");
            }
        }

        // ----- Unity -----
        bool unityPlayerBeside = Sibling("UnityPlayer.dll");
        bool dataDir = SiblingDir(stem + "_Data");
        bool isUnityPlayerDll = fileName.Equals("UnityPlayer.dll", StringComparison.OrdinalIgnoreCase);
        bool isGameAssembly = fileName.Equals("GameAssembly.dll", StringComparison.OrdinalIgnoreCase);
        if (isGameAssembly || (unityPlayerBeside && dataDir))
        {
            bool il2cppMetadata = dataDir && probe.FileExists(TextUtil.Combine(directory, stem + "_Data", "il2cpp_data", "Metadata", "global-metadata.dat"));
            bool gameAssembly = isGameAssembly || Sibling("GameAssembly.dll");
            bool monoManaged = dataDir && probe.DirectoryExists(TextUtil.Combine(directory, stem + "_Data", "Managed"));
            bool monoRuntime = SiblingDir("MonoBleedingEdge") || SiblingDir("Mono");
            if (gameAssembly || il2cppMetadata)
            {
                kinds.Add(new KindFinding(BinaryKind.UnityIl2Cpp,
                    "Unity player layout with IL2CPP: " + Join(
                        unityPlayerBeside ? "UnityPlayer.dll beside the executable" : null,
                        gameAssembly ? "GameAssembly.dll present" : null,
                        il2cppMetadata ? "il2cpp_data/Metadata/global-metadata.dat present" : null)));
                runtime.Add("Unity (IL2CPP scripting backend)");
            }
            else if (monoManaged || monoRuntime)
            {
                kinds.Add(new KindFinding(BinaryKind.UnityMono,
                    "Unity player layout with Mono: " + Join(
                        "UnityPlayer.dll beside the executable",
                        monoManaged ? $"{stem}_Data/Managed folder present" : null,
                        monoRuntime ? "Mono runtime folder present" : null)));
                runtime.Add("Unity (Mono scripting backend)");
            }
            else
            {
                frameworks.Add("Unity player layout (UnityPlayer.dll and a _Data folder) with no scripting backend identified");
            }
        }
        else if (isUnityPlayerDll)
        {
            frameworks.Add("Unity engine runtime library");
        }

        // ----- Python -----
        bool pythonDll = report.Imports.Any(i => IsPythonDll(i.Name));
        if (span.IndexOf(PyInstallerMagic) >= 0)
        {
            kinds.Add(new KindFinding(BinaryKind.PythonPackaged, "PyInstaller archive magic (\"MEI\\x0c\\x0b\\x0a\\x0b\\x0e\") is present in the file."));
            runtime.Add("Python (PyInstaller bootloader)");
        }
        else if (Marker("NUITKA_ONEFILE_PARENT") || Marker("__nuitka_binary_dir"))
        {
            kinds.Add(new KindFinding(BinaryKind.PythonPackaged, "Nuitka marker strings are present."));
            runtime.Add("Python (compiled with Nuitka)");
        }
        else if (report.Resources.Any(r => r.Contains("PYTHONSCRIPT", StringComparison.OrdinalIgnoreCase)))
        {
            kinds.Add(new KindFinding(BinaryKind.PythonPackaged, "py2exe PYTHONSCRIPT resource is present."));
            runtime.Add("Python (py2exe)");
        }
        else if (pythonDll && (Sibling("library.zip") || SiblingDir("lib")) && Marker("cx_Freeze"))
        {
            kinds.Add(new KindFinding(BinaryKind.PythonPackaged, "cx_Freeze marker and a Python DLL import are present."));
            runtime.Add("Python (cx_Freeze)");
        }
        else if (pythonDll && !fileName.StartsWith("python", StringComparison.OrdinalIgnoreCase))
        {
            frameworks.Add("Embeds the Python runtime (imports " + report.Imports.First(i => IsPythonDll(i.Name)).Name + ")");
        }

        // ----- Java -----
        bool jvmImport = Imports("jvm.dll") || Imports("jli.dll");
        if (Marker("launch4j", anyEncoding: false) || Marker("Launch4j"))
        {
            kinds.Add(new KindFinding(BinaryKind.Java, "Launch4j wrapper strings are present; the program is a Java application started through a native launcher."));
            runtime.Add("Java (Launch4j launcher)");
        }
        else if (SiblingDir("runtime") && SiblingDir("app") && probe.FileExists(TextUtil.Combine(directory, "app", stem + ".cfg")))
        {
            kinds.Add(new KindFinding(BinaryKind.Java, $"jpackage layout: app/{stem}.cfg and a bundled runtime folder are beside the launcher."));
            runtime.Add("Java (jpackage launcher)");
        }
        else if (jvmImport && !fileName.StartsWith("java", StringComparison.OrdinalIgnoreCase))
        {
            kinds.Add(new KindFinding(BinaryKind.Java, "The file imports the Java virtual machine library (jvm.dll or jli.dll)."));
            runtime.Add("Java (JNI launcher)");
        }

        // ----- Other languages and wrappers -----
        if (Marker("Go build ID:", anyEncoding: false) || Marker("go.buildinfo", anyEncoding: false) || report.Sections.Any(s => s.Name == ".symtab") && Marker("runtime.goexit", anyEncoding: false))
        {
            kinds.Add(new KindFinding(BinaryKind.Go, "Go toolchain markers (build ID or build info) are present."));
            compiler.Add("Go compiler");
        }
        if (Marker("/rustc/", anyEncoding: false) || Marker("rust_panic", anyEncoding: false) || Marker("rust_eh_personality", anyEncoding: false))
        {
            kinds.Add(new KindFinding(BinaryKind.Rust, "Rust standard-library markers (rustc source paths or panic symbols) are present."));
            compiler.Add("Rust compiler (rustc)");
        }
        if (Marker("Embarcadero Delphi", anyEncoding: false) || Marker("Borland Delphi", anyEncoding: false) || report.Resources.Any(r => r.Contains("DVCLAL") || r.Contains("PACKAGEINFO")))
        {
            kinds.Add(new KindFinding(BinaryKind.Delphi, "Delphi runtime markers (compiler string or DVCLAL/PACKAGEINFO resources) are present."));
            compiler.Add("Embarcadero/Borland Delphi");
        }
        if (Marker("AU3!EA06", anyEncoding: false) || Marker("AutoIt v3", anyEncoding: true))
        {
            kinds.Add(new KindFinding(BinaryKind.AutoIt, "AutoIt script-interpreter markers are present; the program logic is a compiled AutoIt script inside the file."));
            runtime.Add("AutoIt v3");
        }
        if (probe.FileExists(TextUtil.Combine(directory, "resources", "app.asar")) || (Sibling("chrome_100_percent.pak") && SiblingDir("resources")))
        {
            kinds.Add(new KindFinding(BinaryKind.Electron, "Electron layout: a resources folder with app.asar or Chromium .pak files is beside the executable. The program logic is JavaScript in the resources folder."));
            runtime.Add("Electron (Chromium + Node.js)");
        }
        if (Marker("Nullsoft.NSIS", anyEncoding: false) || Marker("NullsoftInst", anyEncoding: false))
            kinds.Add(new KindFinding(BinaryKind.Installer, "NSIS installer markers are present."));
        else if (Marker("Inno Setup Setup Data", anyEncoding: false))
            kinds.Add(new KindFinding(BinaryKind.Installer, "Inno Setup installer data is present."));

        // ----- Native C/C++ toolchains -----
        var crt = report.Imports
            .Where(i => IsCrt(i.Name))
            .Select(i => i.Name)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        bool mingw = Imports("libgcc_s") || Imports("libstdc++") || Imports("libwinpthread") || Marker("GCC: (", anyEncoding: false) || Marker("Mingw-w64 runtime failure", anyEncoding: false);
        bool richHeader = compiler.Any(c => c.Contains("Microsoft", StringComparison.Ordinal));
        if (mingw) compiler.Add("GCC / MinGW-w64 toolchain");
        if (Marker("clang version", anyEncoding: false)) compiler.Add("Clang/LLVM");
        if (crt.Count > 0) runtime.Add("C/C++ runtime: " + string.Join(", ", crt.Take(6)));

        bool hasManagedOrScripted = kinds.Any(k => k.Kind is BinaryKind.DotNetManaged or BinaryKind.PythonPackaged or BinaryKind.Java or BinaryKind.AutoIt or BinaryKind.Go or BinaryKind.Rust or BinaryKind.Delphi);
        if (!hasManagedOrScripted && (crt.Count > 0 || richHeader || mingw))
        {
            kinds.Add(new KindFinding(BinaryKind.NativeCpp,
                "Native code built with a C/C++ toolchain: " + Join(
                    richHeader ? "Microsoft linker Rich header" : null,
                    crt.Count > 0 ? "imports the C/C++ runtime (" + string.Join(", ", crt.Take(3)) + ")" : null,
                    mingw ? "GCC/MinGW markers" : null)));
        }

        // ----- UI / graphics frameworks (reported as dependencies, not as proof of anything) -----
        if (Imports("Qt5") || Imports("Qt6")) frameworks.Add("Qt");
        if (Marker("Dear ImGui", anyEncoding: false) || Marker("imgui.ini", anyEncoding: false)) frameworks.Add("Dear ImGui (immediate-mode GUI library)");
        if (Imports("d3d9")) frameworks.Add("Direct3D 9");
        if (Imports("d3d11")) frameworks.Add("Direct3D 11");
        if (Imports("d3d12")) frameworks.Add("Direct3D 12");
        if (Imports("dxgi")) frameworks.Add("DXGI");
        if (Imports("opengl32")) frameworks.Add("OpenGL");
        if (Imports("vulkan-1")) frameworks.Add("Vulkan");
        if (Imports("d2d1")) frameworks.Add("Direct2D");
        if (Imports("gdiplus")) frameworks.Add("GDI+");
        if (Imports("dcomp")) frameworks.Add("DirectComposition");
        if (Imports("glfw") || Marker("GLFW", anyEncoding: false) && Imports("opengl32")) frameworks.Add("GLFW");
        if (Imports("SDL2") || Imports("SDL3")) frameworks.Add("SDL");
        if (report.Managed is { } m)
        {
            if (m.References.Any(r => r.StartsWith("PresentationFramework", StringComparison.Ordinal))) frameworks.Add("WPF");
            if (m.References.Any(r => r.StartsWith("System.Windows.Forms", StringComparison.Ordinal))) frameworks.Add("Windows Forms");
            if (m.References.Any(r => r.StartsWith("UnityEngine", StringComparison.Ordinal))) frameworks.Add("References UnityEngine assemblies");
            if (m.References.Any(r => r.StartsWith("0Harmony", StringComparison.Ordinal) || r.StartsWith("MonoMod", StringComparison.Ordinal))) frameworks.Add("Runtime method-patching library (Harmony/MonoMod)");
            if (m.References.Any(r => r.StartsWith("BepInEx", StringComparison.Ordinal) || r.StartsWith("MelonLoader", StringComparison.Ordinal))) frameworks.Add("Unity mod-loader plug-in (BepInEx/MelonLoader)");
        }

        // ----- Packing / protection (reported; never bypassed) -----
        foreach (SectionInfo s in report.Sections)
        {
            string n = s.Name.ToLowerInvariant();
            if (n.StartsWith("upx")) protection.Add($"Section \"{s.Name}\" is typical of the UPX packer.");
            else if (n is ".vmp0" or ".vmp1" or ".vmp2") protection.Add($"Section \"{s.Name}\" is typical of VMProtect.");
            else if (n is ".themida" or ".winlice") protection.Add($"Section \"{s.Name}\" is typical of Themida/WinLicense.");
            else if (n is ".enigma1" or ".enigma2") protection.Add($"Section \"{s.Name}\" is typical of Enigma Protector.");
            else if (n is ".mpress1" or ".mpress2") protection.Add($"Section \"{s.Name}\" is typical of MPRESS.");
            else if (n is ".aspack" or ".adata") protection.Add($"Section \"{s.Name}\" is typical of ASPack.");
        }
        var highEntropy = report.Sections.Where(s => s.Entropy >= 7.4 && s.RawSize >= 16 * 1024 && s.Characteristics.Contains("execute")).ToList();
        if (highEntropy.Count > 0)
            protection.Add($"Executable section(s) with very high entropy ({string.Join(", ", highEntropy.Select(s => $"{s.Name}={s.Entropy:0.00}"))}); the code is probably compressed or encrypted.");
        if (report.Imports.Count <= 1 && report.Managed is null && report.Sections.Count > 0 && data.Length > 64 * 1024 && !kinds.Any(k => k.Kind == BinaryKind.Go))
            protection.Add("The import table is nearly empty for a file of this size, which usually means imports are resolved by a packer or loader at run time.");
        if (report.Managed is { ObfuscationHints.Count: > 0 } managed) protection.AddRange(managed.ObfuscationHints);

        var limitations = new List<string>(report.Limitations);
        if (protection.Count > 0)
            limitations.Add("Packing, protection or obfuscation indicators were observed. Static results for this file are incomplete. No unpacking or protection bypass was attempted.");

        BinaryKind primary = PickPrimary(kinds);
        if (kinds.Count == 0)
            kinds.Add(new KindFinding(BinaryKind.Unknown, "No toolchain or runtime could be identified from headers, imports, markers or neighbouring files."));

        return report with
        {
            PrimaryKind = primary,
            Kinds = kinds,
            Runtime = runtime.Distinct().ToList(),
            Compiler = compiler.Distinct().ToList(),
            Frameworks = frameworks.Distinct().ToList(),
            ProtectionHints = protection,
            Markers = markers.Distinct().ToList(),
            Limitations = limitations,
        };
    }

    private static readonly BinaryKind[] Priority =
    [
        BinaryKind.Driver, BinaryKind.UnityIl2Cpp, BinaryKind.UnityMono, BinaryKind.PythonPackaged, BinaryKind.Java,
        BinaryKind.Electron, BinaryKind.AutoIt, BinaryKind.DotNetManaged, BinaryKind.DotNetHost, BinaryKind.Go,
        BinaryKind.Rust, BinaryKind.Delphi, BinaryKind.Installer, BinaryKind.NativeCpp,
    ];

    private static BinaryKind PickPrimary(List<KindFinding> kinds)
    {
        foreach (BinaryKind kind in Priority)
            if (kinds.Any(k => k.Kind == kind)) return kind;
        return BinaryKind.Unknown;
    }

    private static bool IsPythonDll(string name) =>
        name.StartsWith("python", StringComparison.OrdinalIgnoreCase) && name.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) && name.Length <= 14;

    private static bool IsCrt(string name) =>
        name.StartsWith("vcruntime", StringComparison.OrdinalIgnoreCase)
        || name.StartsWith("msvcp", StringComparison.OrdinalIgnoreCase)
        || name.StartsWith("msvcr", StringComparison.OrdinalIgnoreCase)
        || name.StartsWith("ucrtbase", StringComparison.OrdinalIgnoreCase)
        || name.StartsWith("api-ms-win-crt-", StringComparison.OrdinalIgnoreCase)
        || name.Equals("msvcrt.dll", StringComparison.OrdinalIgnoreCase);

    private static string Join(params string?[] parts) => string.Join("; ", parts.Where(p => p is not null)) + ".";
}

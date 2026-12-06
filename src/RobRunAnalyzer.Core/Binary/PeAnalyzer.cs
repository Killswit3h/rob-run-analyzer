using System.Collections.Immutable;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Core.Binary;

/// <summary>Cheap header-only checks used for every file in an inventory.</summary>
public static class PeQuick
{
    public static string? Architecture(string path)
    {
        try
        {
            using FileStream fs = Hasher.OpenRead(path);
            Span<byte> head = stackalloc byte[64];
            if (fs.Read(head) < 64 || head[0] != 'M' || head[1] != 'Z') return null;
            int lfanew = BitConverter.ToInt32(head[60..64]);
            if (lfanew <= 0 || lfanew > fs.Length - 24) return null;
            fs.Position = lfanew;
            Span<byte> nt = stackalloc byte[6];
            if (fs.Read(nt) < 6 || nt[0] != 'P' || nt[1] != 'E' || nt[2] != 0 || nt[3] != 0) return null;
            return MachineName((Machine)BitConverter.ToUInt16(nt[4..6]));
        }
        catch { return null; }
    }

    public static string MachineName(Machine machine) => machine switch
    {
        Machine.Amd64 => "x64",
        Machine.I386 => "x86",
        Machine.Arm64 => "ARM64",
        Machine.Arm or Machine.ArmThumb2 => "ARM",
        Machine.IA64 => "IA64",
        _ => machine.ToString(),
    };
}

public static class ByteSearch
{
    public static bool ContainsAscii(ReadOnlySpan<byte> data, string text) =>
        text.Length > 0 && data.IndexOf(Encoding.ASCII.GetBytes(text)) >= 0;

    public static bool ContainsUtf16(ReadOnlySpan<byte> data, string text) =>
        text.Length > 0 && data.IndexOf(Encoding.Unicode.GetBytes(text)) >= 0;

    public static bool Contains(ReadOnlySpan<byte> data, string text) => ContainsAscii(data, text) || ContainsUtf16(data, text);

    /// <summary>Case-insensitive search for ASCII and UTF-16 forms by testing common casings.</summary>
    public static bool ContainsAnyCase(ReadOnlySpan<byte> data, string text)
    {
        if (text.Length == 0) return false;
        foreach (string variant in new[] { text, text.ToLowerInvariant(), text.ToUpperInvariant() }.Distinct())
            if (Contains(data, variant)) return true;
        return false;
    }
}

/// <summary>Static Portable Executable parser. Reads only; never loads or runs the file.</summary>
public sealed class PeAnalyzer
{
    public const long MaxAnalyzableSize = 768L * 1024 * 1024;
    private const int MaxFunctionsPerLibrary = 4000;
    private const int MaxExports = 20000;

    public BinaryReport Analyze(string path, CancellationToken ct = default)
    {
        byte[] data;
        long size;
        try
        {
            using FileStream fs = Hasher.OpenRead(path);
            size = fs.Length;
            if (size > MaxAnalyzableSize)
                return new BinaryReport { Path = path, Size = size, Status = CollectionStatus.DataUnavailable, StatusDetail = $"File is larger than {MaxAnalyzableSize / (1024 * 1024)} MB; static parsing was skipped." };
            data = new byte[size];
            fs.ReadExactly(data);
        }
        catch (Exception ex)
        {
            var (status, detail) = Collect.Classify(ex);
            return new BinaryReport { Path = path, Status = status, StatusDetail = detail };
        }
        ct.ThrowIfCancellationRequested();
        return AnalyzeBytes(path, data, new RealFileProbe());
    }

    public BinaryReport AnalyzeBytes(string path, byte[] data, IFileProbe probe)
    {
        string sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(data)).ToLowerInvariant();
        if (data.Length < 64 || data[0] != 'M' || data[1] != 'Z')
        {
            var nonPe = NonPeFormat(data);
            return new BinaryReport
            {
                Path = path, Size = data.Length, Sha256 = sha, Status = CollectionStatus.Success,
                Format = nonPe, PrimaryKind = BinaryKind.NotPortableExecutable,
                Kinds = [new KindFinding(BinaryKind.NotPortableExecutable, $"File does not start with an MZ header ({nonPe}).")],
            };
        }

        var limitations = new List<string>();
        try
        {
            using var pe = new PEReader(ImmutableArray.Create(data));
            PEHeaders headers = pe.PEHeaders;
            if (headers.PEHeader is null)
                return new BinaryReport { Path = path, Size = data.Length, Sha256 = sha, Status = CollectionStatus.Failed, StatusDetail = "MZ file without a readable PE optional header." };

            PEHeader opt = headers.PEHeader;
            bool is64 = opt.Magic == PEMagic.PE32Plus;
            var ctx = new PeContext(data, headers, is64);

            List<ImportedLibrary> imports = Guard(() => ReadImports(ctx), [], "import table", limitations);
            imports.AddRange(Guard(() => ReadDelayImports(ctx), [], "delay-import table", limitations));
            var (exportName, exports) = Guard(() => ReadExports(ctx), (null, []), "export table", limitations);
            List<string> resources = Guard(() => ReadResources(ctx), [], "resource table", limitations);
            List<SectionInfo> sections = ReadSections(ctx);
            DebugInfo debug = Guard(() => ReadDebug(pe, path, probe), new DebugInfo(), "debug directory", limitations);
            ManagedInfo? managed = pe.HasMetadata ? Guard(() => ReadManaged(pe), null, "CLR metadata", limitations) : null;
            List<string> compiler = Guard(() => ReadRichHeader(data, headers.PEHeaderStartOffset), [], "Rich header", limitations);

            string linker = $"{opt.MajorLinkerVersion}.{opt.MinorLinkerVersion}";
            int stamp = headers.CoffHeader.TimeDateStamp;
            DateTime? linkTime = stamp > 0x30000000 && stamp < int.MaxValue
                ? DateTimeOffset.FromUnixTimeSeconds((uint)stamp).UtcDateTime
                : null;
            if (linkTime is { } t && (t > DateTime.UtcNow.AddDays(2) || t.Year < 1995)) linkTime = null;

            var report = new BinaryReport
            {
                Path = path,
                Size = data.Length,
                Sha256 = sha,
                Status = CollectionStatus.Success,
                Format = is64 ? "PE32+ (64-bit)" : "PE32 (32-bit)",
                Architecture = PeQuick.MachineName(headers.CoffHeader.Machine),
                Subsystem = opt.Subsystem.ToString(),
                LinkTimestampUtc = linkTime,
                LinkerVersion = linker,
                Imports = imports,
                Exports = exports,
                ExportModuleName = exportName,
                Sections = sections,
                Debug = debug,
                Resources = resources,
                Managed = managed,
                HasCertificateTable = opt.CertificateTableDirectory.Size > 0,
                HasSymbols = debug.PdbFoundBesideBinary || headers.CoffHeader.NumberOfSymbols > 0,
                Compiler = compiler,
                Limitations = limitations,
            };
            if (linkTime is null && stamp != 0)
                report.Limitations.Add("The link timestamp is not a plausible date (reproducible build or modified header); it was not reported.");
            return KindDetector.Apply(report, data, headers, probe);
        }
        catch (BadImageFormatException ex)
        {
            return new BinaryReport { Path = path, Size = data.Length, Sha256 = sha, Status = CollectionStatus.Failed, StatusDetail = "Malformed PE image: " + ex.Message };
        }
    }

    private static T Guard<T>(Func<T> read, T fallback, string what, List<string> limitations)
    {
        try { return read(); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            limitations.Add($"The {what} could not be parsed ({ex.GetType().Name}); it may be malformed, packed or protected.");
            return fallback;
        }
    }

    private static string NonPeFormat(byte[] d)
    {
        if (d.Length >= 4 && d[0] == 'P' && d[1] == 'K') return "ZIP/JAR archive";
        if (d.Length >= 4 && d[0] == 0x7F && d[1] == 'E' && d[2] == 'L' && d[3] == 'F') return "ELF";
        if (d.Length >= 4 && d[0] == 0xCA && d[1] == 0xFE && d[2] == 0xBA && d[3] == 0xBE) return "Java class or Mach-O fat binary";
        if (d.Length >= 2 && d[0] == '#' && d[1] == '!') return "Script";
        return "Not a Portable Executable";
    }

    internal sealed class PeContext(byte[] data, PEHeaders headers, bool is64)
    {
        public byte[] Data { get; } = data;
        public PEHeaders Headers { get; } = headers;
        public bool Is64 { get; } = is64;

        public int Offset(int rva)
        {
            if (rva <= 0) return -1;
            int index = Headers.GetContainingSectionIndex(rva);
            if (index < 0)
                return rva < Headers.PEHeader!.SizeOfHeaders && rva < Data.Length ? rva : -1;
            SectionHeader s = Headers.SectionHeaders[index];
            int offset = s.PointerToRawData + (rva - s.VirtualAddress);
            return offset >= 0 && offset < Data.Length ? offset : -1;
        }

        public uint U32(int offset) => offset >= 0 && offset + 4 <= Data.Length ? BitConverter.ToUInt32(Data, offset) : 0;
        public ushort U16(int offset) => offset >= 0 && offset + 2 <= Data.Length ? BitConverter.ToUInt16(Data, offset) : (ushort)0;
        public ulong U64(int offset) => offset >= 0 && offset + 8 <= Data.Length ? BitConverter.ToUInt64(Data, offset) : 0;

        public string AsciiZ(int offset, int max = 512)
        {
            if (offset < 0 || offset >= Data.Length) return "";
            int end = offset;
            int limit = Math.Min(Data.Length, offset + max);
            while (end < limit && Data[end] != 0) end++;
            var sb = new StringBuilder(end - offset);
            for (int i = offset; i < end; i++)
            {
                byte b = Data[i];
                if (b is < 0x20 or > 0x7E) return sb.Length >= 2 ? sb.ToString() : "";
                sb.Append((char)b);
            }
            return sb.ToString();
        }
    }

    private static List<ImportedLibrary> ReadImports(PeContext c)
    {
        var result = new List<ImportedLibrary>();
        DirectoryEntry dir = c.Headers.PEHeader!.ImportTableDirectory;
        int offset = c.Offset(dir.RelativeVirtualAddress);
        if (dir.Size == 0 || offset < 0) return result;
        for (int i = 0; i < 2048; i++, offset += 20)
        {
            if (offset + 20 > c.Data.Length) break;
            uint originalFirstThunk = c.U32(offset);
            uint nameRva = c.U32(offset + 12);
            uint firstThunk = c.U32(offset + 16);
            if (originalFirstThunk == 0 && nameRva == 0 && firstThunk == 0) break;
            string name = c.AsciiZ(c.Offset((int)nameRva));
            if (name.Length == 0) continue;
            result.Add(new ImportedLibrary(name, ReadThunks(c, (int)(originalFirstThunk != 0 ? originalFirstThunk : firstThunk)), false));
        }
        return result;
    }

    private static List<ImportedLibrary> ReadDelayImports(PeContext c)
    {
        var result = new List<ImportedLibrary>();
        DirectoryEntry dir = c.Headers.PEHeader!.DelayImportTableDirectory;
        int offset = c.Offset(dir.RelativeVirtualAddress);
        if (dir.Size == 0 || offset < 0) return result;
        for (int i = 0; i < 1024; i++, offset += 32)
        {
            if (offset + 32 > c.Data.Length) break;
            uint attributes = c.U32(offset);
            uint nameRva = c.U32(offset + 4);
            uint nameTable = c.U32(offset + 16);
            if (nameRva == 0 && nameTable == 0) break;
            if ((attributes & 1) == 0) continue; // legacy VA-based descriptors are not resolved
            string name = c.AsciiZ(c.Offset((int)nameRva));
            if (name.Length == 0) continue;
            result.Add(new ImportedLibrary(name, ReadThunks(c, (int)nameTable), true));
        }
        return result;
    }

    private static List<string> ReadThunks(PeContext c, int thunkRva)
    {
        var functions = new List<string>();
        int offset = c.Offset(thunkRva);
        if (offset < 0) return functions;
        int step = c.Is64 ? 8 : 4;
        for (int i = 0; i < MaxFunctionsPerLibrary; i++, offset += step)
        {
            if (offset + step > c.Data.Length) break;
            ulong value = c.Is64 ? c.U64(offset) : c.U32(offset);
            if (value == 0) break;
            bool ordinal = c.Is64 ? (value & 0x8000000000000000UL) != 0 : (value & 0x80000000UL) != 0;
            if (ordinal) { functions.Add("#" + (value & 0xFFFF)); continue; }
            string name = c.AsciiZ(c.Offset((int)(value & 0x7FFFFFFF)) + 2);
            if (name.Length > 0) functions.Add(name);
        }
        return functions;
    }

    private static (string? Name, List<string> Exports) ReadExports(PeContext c)
    {
        var exports = new List<string>();
        DirectoryEntry dir = c.Headers.PEHeader!.ExportTableDirectory;
        int offset = c.Offset(dir.RelativeVirtualAddress);
        if (dir.Size == 0 || offset < 0 || offset + 40 > c.Data.Length) return (null, exports);
        string moduleName = c.AsciiZ(c.Offset((int)c.U32(offset + 12)));
        uint functionCount = c.U32(offset + 20);
        uint nameCount = c.U32(offset + 24);
        int names = c.Offset((int)c.U32(offset + 32));
        if (names >= 0)
        {
            for (int i = 0; i < Math.Min(nameCount, MaxExports); i++)
            {
                string name = c.AsciiZ(c.Offset((int)c.U32(names + i * 4)));
                if (name.Length > 0) exports.Add(name);
            }
        }
        if (functionCount > nameCount) exports.Add($"(+{functionCount - nameCount} exported by ordinal only)");
        return (moduleName.Length == 0 ? null : moduleName, exports);
    }

    private static readonly Dictionary<uint, string> ResourceTypes = new()
    {
        [1] = "Cursor", [2] = "Bitmap", [3] = "Icon", [4] = "Menu", [5] = "Dialog", [6] = "String table",
        [9] = "Accelerator", [10] = "RCDATA", [11] = "Message table", [12] = "Cursor group", [14] = "Icon group",
        [16] = "Version", [23] = "HTML", [24] = "Manifest",
    };

    private static List<string> ReadResources(PeContext c)
    {
        var result = new List<string>();
        DirectoryEntry dir = c.Headers.PEHeader!.ResourceTableDirectory;
        int root = c.Offset(dir.RelativeVirtualAddress);
        if (dir.Size == 0 || root < 0 || root + 16 > c.Data.Length) return result;

        string EntryName(uint id)
        {
            if ((id & 0x80000000) == 0) return "#" + id;
            int o = root + (int)(id & 0x7FFFFFFF);
            int length = c.U16(o);
            if (length == 0 || o + 2 + length * 2 > c.Data.Length) return "?";
            return Encoding.Unicode.GetString(c.Data, o + 2, Math.Min(length, 128) * 2);
        }

        int typeCount = c.U16(root + 12) + c.U16(root + 14);
        for (int i = 0; i < Math.Min(typeCount, 256); i++)
        {
            int entry = root + 16 + i * 8;
            if (entry + 8 > c.Data.Length) break;
            uint id = c.U32(entry);
            uint target = c.U32(entry + 4);
            string type = (id & 0x80000000) != 0 ? EntryName(id) : ResourceTypes.GetValueOrDefault(id, "Type " + id);
            var names = new List<string>();
            int count = 0;
            if ((target & 0x80000000) != 0)
            {
                int sub = root + (int)(target & 0x7FFFFFFF);
                if (sub + 16 <= c.Data.Length)
                {
                    int named = c.U16(sub + 12);
                    count = named + c.U16(sub + 14);
                    for (int n = 0; n < Math.Min(named, 12); n++)
                    {
                        int e = sub + 16 + n * 8;
                        if (e + 8 > c.Data.Length) break;
                        names.Add(EntryName(c.U32(e)));
                    }
                }
            }
            result.Add(names.Count > 0 ? $"{type}: {count} ({string.Join(", ", names)})" : $"{type}: {count}");
        }
        return result;
    }

    private static List<SectionInfo> ReadSections(PeContext c)
    {
        var result = new List<SectionInfo>();
        foreach (SectionHeader s in c.Headers.SectionHeaders)
        {
            double entropy = 0;
            if (s.PointerToRawData > 0 && s.SizeOfRawData > 0 && s.PointerToRawData + (long)s.SizeOfRawData <= c.Data.Length)
                entropy = Entropy(c.Data.AsSpan(s.PointerToRawData, s.SizeOfRawData));
            var flags = new List<string>();
            if (s.SectionCharacteristics.HasFlag(SectionCharacteristics.MemExecute)) flags.Add("execute");
            if (s.SectionCharacteristics.HasFlag(SectionCharacteristics.MemRead)) flags.Add("read");
            if (s.SectionCharacteristics.HasFlag(SectionCharacteristics.MemWrite)) flags.Add("write");
            if (s.SectionCharacteristics.HasFlag(SectionCharacteristics.ContainsCode)) flags.Add("code");
            result.Add(new SectionInfo(s.Name, s.VirtualSize, s.SizeOfRawData, Math.Round(entropy, 3), string.Join("+", flags)));
        }
        return result;
    }

    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0) return 0;
        Span<int> counts = stackalloc int[256];
        counts.Clear();
        foreach (byte b in data) counts[b]++;
        double entropy = 0;
        foreach (int count in counts)
        {
            if (count == 0) continue;
            double p = (double)count / data.Length;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    private static DebugInfo ReadDebug(PEReader pe, string path, IFileProbe probe)
    {
        ImmutableArray<DebugDirectoryEntry> entries = pe.ReadDebugDirectory();
        string? pdbPath = null, guid = null;
        int? age = null;
        var types = new List<string>();
        foreach (DebugDirectoryEntry entry in entries)
        {
            types.Add(entry.Type.ToString());
            if (entry.Type != DebugDirectoryEntryType.CodeView || pdbPath is not null) continue;
            try
            {
                CodeViewDebugDirectoryData cv = pe.ReadCodeViewDebugDirectoryData(entry);
                pdbPath = cv.Path;
                guid = cv.Guid.ToString();
                age = cv.Age;
            }
            catch (BadImageFormatException) { }
        }
        bool beside = false;
        string? directory = TextUtil.DirectoryOf(path);
        if (directory is not null)
        {
            beside = probe.FileExists(TextUtil.Combine(directory, TextUtil.Stem(path) + ".pdb"));
            if (!beside && pdbPath is not null)
                beside = probe.FileExists(TextUtil.Combine(directory, TextUtil.FileName(pdbPath)));
        }
        return new DebugInfo
        {
            HasDebugDirectory = entries.Length > 0,
            PdbPath = pdbPath,
            PdbGuid = guid,
            PdbAge = age,
            PdbFoundBesideBinary = beside,
            EntryTypes = types.Distinct().ToList(),
        };
    }

    private static readonly string[] ObfuscatorMarkers =
    [
        "ConfusedByAttribute", "DotfuscatorAttribute", "ObfuscatedByGoliath", "PoweredByAttribute", "YanoAttribute",
        "NineRays.Obfuscator", "BabelObfuscatorAttribute", "CryptoObfuscator", "ZYXDNGuarder", "EMyPID_8234_",
        "SuppressIldasmAttribute", "ObfuscatedByAgileDotNetAttribute", "Xenocode", "NETGuard", "VMProtect",
    ];

    private static ManagedInfo ReadManaged(PEReader pe)
    {
        MetadataReader md = pe.GetMetadataReader();
        string? assemblyName = null, version = null, framework = null;
        if (md.IsAssembly)
        {
            AssemblyDefinition asm = md.GetAssemblyDefinition();
            assemblyName = md.GetString(asm.Name);
            version = asm.Version.ToString();
            foreach (CustomAttributeHandle handle in asm.GetCustomAttributes())
            {
                CustomAttribute attribute = md.GetCustomAttribute(handle);
                if (AttributeTypeName(md, attribute) != "TargetFrameworkAttribute") continue;
                BlobReader blob = md.GetBlobReader(attribute.Value);
                if (blob.Length > 4 && blob.ReadUInt16() == 1) framework = blob.ReadSerializedString();
            }
        }

        var references = md.AssemblyReferences
            .Select(h => md.GetAssemblyReference(h))
            .Select(r => $"{md.GetString(r.Name)}, {r.Version}")
            .ToList();
        var resources = md.ManifestResources.Select(h => md.GetString(md.GetManifestResource(h).Name)).ToList();

        var namespaces = new SortedSet<string>(StringComparer.Ordinal);
        int types = 0, methods = 0, oddNames = 0;
        var hints = new List<string>();
        foreach (TypeDefinitionHandle handle in md.TypeDefinitions)
        {
            TypeDefinition type = md.GetTypeDefinition(handle);
            string name = md.GetString(type.Name);
            if (name == "<Module>") continue;
            types++;
            methods += type.GetMethods().Count;
            string ns = md.GetString(type.Namespace);
            if (ns.Length > 0 && namespaces.Count < 500) namespaces.Add(ns);
            if (!LooksLikeIdentifier(name)) oddNames++;
        }

        var allTypeNames = new HashSet<string>(StringComparer.Ordinal);
        foreach (TypeDefinitionHandle h in md.TypeDefinitions) allTypeNames.Add(md.GetString(md.GetTypeDefinition(h).Name));
        foreach (TypeReferenceHandle h in md.TypeReferences) allTypeNames.Add(md.GetString(md.GetTypeReference(h).Name));
        foreach (string marker in ObfuscatorMarkers)
            if (allTypeNames.Any(n => n.Contains(marker, StringComparison.OrdinalIgnoreCase)))
                hints.Add($"Type or attribute named like a known obfuscator marker: {marker}");
        if (types >= 10 && oddNames > types * 0.3)
            hints.Add($"{oddNames} of {types} type names are not ordinary identifiers, which is typical of renaming obfuscation.");

        var pinvokeModules = new SortedSet<string>(StringComparer.OrdinalIgnoreCase);
        var pinvokeFunctions = new SortedSet<string>(StringComparer.Ordinal);
        foreach (MethodDefinitionHandle handle in md.MethodDefinitions)
        {
            MethodDefinition method = md.GetMethodDefinition(handle);
            MethodImport import = method.GetImport();
            if (import.Module.IsNil) continue;
            string module = md.GetString(md.GetModuleReference(import.Module).Name);
            string function = import.Name.IsNil ? md.GetString(method.Name) : md.GetString(import.Name);
            pinvokeModules.Add(module);
            if (pinvokeFunctions.Count < 2000) pinvokeFunctions.Add(function);
        }

        return new ManagedInfo
        {
            AssemblyName = assemblyName,
            AssemblyVersion = version,
            TargetFramework = framework,
            References = references,
            Resources = resources,
            Namespaces = namespaces.ToList(),
            TypeCount = types,
            MethodCount = methods,
            PInvokeModules = pinvokeModules.ToList(),
            PInvokeFunctions = pinvokeFunctions.ToList(),
            ObfuscationHints = hints,
        };
    }

    private static string? AttributeTypeName(MetadataReader md, CustomAttribute attribute)
    {
        switch (attribute.Constructor.Kind)
        {
            case HandleKind.MemberReference:
                EntityHandle parent = md.GetMemberReference((MemberReferenceHandle)attribute.Constructor).Parent;
                if (parent.Kind == HandleKind.TypeReference) return md.GetString(md.GetTypeReference((TypeReferenceHandle)parent).Name);
                if (parent.Kind == HandleKind.TypeDefinition) return md.GetString(md.GetTypeDefinition((TypeDefinitionHandle)parent).Name);
                return null;
            case HandleKind.MethodDefinition:
                TypeDefinitionHandle declaring = md.GetMethodDefinition((MethodDefinitionHandle)attribute.Constructor).GetDeclaringType();
                return md.GetString(md.GetTypeDefinition(declaring).Name);
            default:
                return null;
        }
    }

    private static bool LooksLikeIdentifier(string name)
    {
        if (name.Length == 0) return false;
        if (name[0] == '<') return true; // compiler-generated names are normal
        foreach (char c in name)
            if (!(char.IsLetterOrDigit(c) || c is '_' or '`' or '<' or '>' or '$' or '.' or '-' or '=' or '|' or '{' or '}' or ',')) return false;
        return true;
    }

    /// <summary>Reads the Microsoft linker "Rich" header, which records the build tools that produced the objects.</summary>
    private static List<string> ReadRichHeader(byte[] data, int peHeaderOffset)
    {
        var result = new List<string>();
        int limit = Math.Min(peHeaderOffset, data.Length) - 8;
        int rich = -1;
        for (int i = 0x80; i <= limit; i += 4)
            if (data[i] == 'R' && data[i + 1] == 'i' && data[i + 2] == 'c' && data[i + 3] == 'h') { rich = i; break; }
        if (rich < 0) return result;
        uint key = BitConverter.ToUInt32(data, rich + 4);
        int start = -1;
        for (int i = rich - 4; i >= 0x40; i -= 4)
            if ((BitConverter.ToUInt32(data, i) ^ key) == 0x536E6144) { start = i; break; } // "DanS"
        if (start < 0) return result;

        var builds = new SortedSet<int>();
        for (int i = start + 16; i + 8 <= rich; i += 8)
        {
            uint compId = BitConverter.ToUInt32(data, i) ^ key;
            int build = (int)(compId & 0xFFFF);
            int product = (int)(compId >> 16);
            if (product != 0 && build != 0) builds.Add(build);
        }
        if (builds.Count == 0) return result;
        string? toolset = builds.Select(MsvcToolset).Where(t => t is not null).LastOrDefault();
        result.Add(toolset is null
            ? $"Microsoft linker Rich header present (tool builds {string.Join(", ", builds.TakeLast(6))})"
            : $"Microsoft Visual C++ toolchain, {toolset} (Rich header tool builds {string.Join(", ", builds.TakeLast(6))})");
        return result;
    }

    private static string? MsvcToolset(int build) => build switch
    {
        >= 30159 and < 40000 => "Visual Studio 2022 or later (MSVC 14.3x+)",
        >= 27508 and < 30159 => "Visual Studio 2019 (MSVC 14.2x)",
        >= 25017 and < 27508 => "Visual Studio 2017 (MSVC 14.1x)",
        >= 23026 and < 25017 => "Visual Studio 2015 (MSVC 14.0)",
        >= 21005 and < 23026 => "Visual Studio 2013 (MSVC 12.0)",
        >= 50727 and < 61031 => "Visual Studio 2012 (MSVC 11.0)",
        _ => null,
    };
}

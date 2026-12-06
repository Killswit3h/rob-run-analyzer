using System.Text;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;

namespace RobRunAnalyzer.Fixtures;

/// <summary>
/// Builds small, harmless synthetic program files for tests and the sample report.
/// The native files contain a single "return" instruction; the managed ones only declare things.
/// </summary>
public static class SyntheticBinaries
{
    public sealed record Import(string Library, params string[] Functions);

    /// <summary>A minimal, valid 64-bit Windows PE file with the given import table and embedded marker strings.</summary>
    public static byte[] NativePe(IEnumerable<Import>? imports = null, IEnumerable<string>? markers = null, bool dll = false, string textSectionName = ".text", byte[]? textFill = null, bool gui = true)
    {
        const int fileAlign = 0x200, sectionAlign = 0x1000, headersSize = 0x400;
        const int textRva = 0x1000, rdataRva = 0x2000;
        var importList = (imports ?? []).ToList();

        // ---- .rdata: import directory, thunks, names, markers ----
        var rdata = new MemoryStream();
        var w = new BinaryWriter(rdata);
        int descriptorsSize = (importList.Count + 1) * 20;
        w.Write(new byte[descriptorsSize]);
        var fixups = new List<(int DescriptorIndex, int IntRva, int IatRva, int NameRva)>();
        foreach (var (import, index) in importList.Select((x, i) => (x, i)))
        {
            // hint/name entries
            var nameRvas = new List<int>();
            foreach (string function in import.Functions)
            {
                nameRvas.Add(rdataRva + (int)rdata.Position);
                w.Write((ushort)0);
                w.Write(Encoding.ASCII.GetBytes(function));
                w.Write((byte)0);
                if (rdata.Position % 2 != 0) w.Write((byte)0);
            }
            int intRva = rdataRva + (int)rdata.Position;
            foreach (int rva in nameRvas) w.Write((ulong)rva);
            w.Write(0UL);
            int iatRva = rdataRva + (int)rdata.Position;
            foreach (int rva in nameRvas) w.Write((ulong)rva);
            w.Write(0UL);
            int nameRva = rdataRva + (int)rdata.Position;
            w.Write(Encoding.ASCII.GetBytes(import.Library));
            w.Write((byte)0);
            if (rdata.Position % 2 != 0) w.Write((byte)0);
            fixups.Add((index, intRva, iatRva, nameRva));
        }
        foreach (string marker in markers ?? [])
        {
            w.Write(Encoding.ASCII.GetBytes(marker));
            w.Write((byte)0);
        }
        byte[] rdataBytes = rdata.ToArray();
        foreach (var (index, intRva, iatRva, nameRva) in fixups)
        {
            int o = index * 20;
            BitConverter.GetBytes(intRva).CopyTo(rdataBytes, o);
            BitConverter.GetBytes(nameRva).CopyTo(rdataBytes, o + 12);
            BitConverter.GetBytes(iatRva).CopyTo(rdataBytes, o + 16);
        }
        if (rdataBytes.Length == 0) rdataBytes = new byte[16];

        byte[] text = textFill ?? [0xC3];
        int textRaw = Align(text.Length, fileAlign);
        int rdataRaw = Align(rdataBytes.Length, fileAlign);
        int sizeOfImage = Align(rdataRva + rdataBytes.Length, sectionAlign);

        var file = new MemoryStream();
        var f = new BinaryWriter(file);
        // DOS header
        f.Write((ushort)0x5A4D);
        f.Write(new byte[58]);
        f.Write(0x80); // e_lfanew
        f.Write(new byte[0x80 - 64]);
        // PE signature + COFF header
        f.Write(0x00004550);
        f.Write((ushort)0x8664);
        f.Write((ushort)2);                 // sections
        f.Write(0x65000000);                // timestamp (2023)
        f.Write(0); f.Write(0);
        f.Write((ushort)240);               // optional header size
        f.Write((ushort)(0x0022 | (dll ? 0x2000 : 0)));
        // Optional header (PE32+)
        f.Write((ushort)0x20B);
        f.Write((byte)14); f.Write((byte)30);
        f.Write(textRaw); f.Write(rdataRaw); f.Write(0);
        f.Write(textRva);                   // entry point
        f.Write(textRva);                   // base of code
        f.Write(0x140000000UL);             // image base
        f.Write(sectionAlign); f.Write(fileAlign);
        f.Write((ushort)6); f.Write((ushort)0); f.Write((ushort)0); f.Write((ushort)0); f.Write((ushort)6); f.Write((ushort)0);
        f.Write(0);
        f.Write(sizeOfImage); f.Write(headersSize);
        f.Write(0);                         // checksum
        f.Write((ushort)(gui ? 2 : 3));     // subsystem
        f.Write((ushort)0x8160);
        f.Write(0x100000UL); f.Write(0x1000UL); f.Write(0x100000UL); f.Write(0x1000UL);
        f.Write(0);
        f.Write(16);                        // data directories
        for (int i = 0; i < 16; i++)
        {
            if (i == 1 && importList.Count > 0) { f.Write(rdataRva); f.Write(descriptorsSize); }
            else { f.Write(0); f.Write(0); }
        }
        // Section table
        WriteSection(f, textSectionName, text.Length, textRva, textRaw, headersSize, 0x60000020);
        WriteSection(f, ".rdata", rdataBytes.Length, rdataRva, rdataRaw, headersSize + textRaw, 0x40000040);
        f.Write(new byte[headersSize - (int)file.Position]);
        f.Write(text); f.Write(new byte[textRaw - text.Length]);
        f.Write(rdataBytes); f.Write(new byte[rdataRaw - rdataBytes.Length]);
        return file.ToArray();
    }

    private static void WriteSection(BinaryWriter f, string name, int virtualSize, int rva, int rawSize, int rawPointer, uint characteristics)
    {
        byte[] n = new byte[8];
        Encoding.ASCII.GetBytes(name).AsSpan(0, Math.Min(8, name.Length)).CopyTo(n);
        f.Write(n);
        f.Write(virtualSize); f.Write(rva); f.Write(rawSize); f.Write(rawPointer);
        f.Write(0); f.Write(0); f.Write((ushort)0); f.Write((ushort)0);
        f.Write(characteristics);
    }

    private static int Align(int value, int alignment) => (value + alignment - 1) / alignment * alignment;

    /// <summary>Compiles C# source into a real .NET assembly with Roslyn.</summary>
    public static byte[] ManagedAssembly(string assemblyName, string source, bool executable = true)
    {
        string trusted = (string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!;
        string[] wanted = ["System.Private.CoreLib", "System.Runtime", "System.Console", "System.Runtime.InteropServices"];
        var references = trusted.Split(Path.PathSeparator)
            .Where(p => wanted.Contains(Path.GetFileNameWithoutExtension(p)))
            .Select(p => MetadataReference.CreateFromFile(p));
        var compilation = CSharpCompilation.Create(
            assemblyName,
            [CSharpSyntaxTree.ParseText(source)],
            references,
            new CSharpCompilationOptions(executable ? OutputKind.ConsoleApplication : OutputKind.DynamicallyLinkedLibrary, optimizationLevel: OptimizationLevel.Release));
        using var stream = new MemoryStream();
        var result = compilation.Emit(stream);
        if (!result.Success)
            throw new InvalidOperationException("Synthetic assembly failed to compile: " + string.Join("; ", result.Diagnostics.Where(d => d.Severity == DiagnosticSeverity.Error).Take(5)));
        return stream.ToArray();
    }

    /// <summary>A harmless stand-in for an external helper program: declarations and settings handling only.</summary>
    public const string OverlayHelperSource = """
        using System;
        using System.Runtime.InteropServices;

        namespace OverlayHelper.Core
        {
            public sealed class Settings
            {
                public bool OverlayEnabled { get; set; } = true;
                public int RefreshRate { get; set; } = 60;
                public string TargetProcess { get; set; } = "rr_client.exe";
            }

            internal static class NativeMethods
            {
                [DllImport("user32.dll")] internal static extern IntPtr FindWindowW(string cls, string title);
                [DllImport("user32.dll")] internal static extern bool SetLayeredWindowAttributes(IntPtr hwnd, uint key, byte alpha, uint flags);
                [DllImport("user32.dll")] internal static extern short GetAsyncKeyState(int key);
                [DllImport("kernel32.dll")] internal static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
                [DllImport("kernel32.dll")] internal static extern bool ReadProcessMemory(IntPtr process, IntPtr address, byte[] buffer, int size, out int read);
            }
        }

        namespace OverlayHelper
        {
            public static class Program
            {
                public static int Main(string[] args)
                {
                    var settings = new Core.Settings();
                    Console.WriteLine("Synthetic fixture for Rob Run Analyzer tests. Target: " + settings.TargetProcess);
                    return settings.OverlayEnabled ? 0 : 1;
                }
            }
        }
        """;
}

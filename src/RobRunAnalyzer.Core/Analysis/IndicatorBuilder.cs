using System.Text.Json;
using System.Text.RegularExpressions;
using System.Xml;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Core.Analysis;

/// <summary>
/// Builds the "ESP Architecture Indicators" and "Input and Targeting Architecture Indicators" sections.
/// Every line is either a verified observation (something read from a file, a window or the process list)
/// or a hypothesis, and is marked as such. Nothing here reads game memory or reproduces any behaviour.
/// </summary>
public static partial class IndicatorBuilder
{
    private static readonly (string Prefix, string Label)[] GraphicsLibraries =
    [
        ("d3d9", "Direct3D 9"), ("d3d10", "Direct3D 10"), ("d3d11", "Direct3D 11"), ("d3d12", "Direct3D 12"),
        ("dxgi", "DXGI"), ("d2d1", "Direct2D"), ("dwrite", "DirectWrite"), ("opengl32", "OpenGL"),
        ("vulkan-1", "Vulkan"), ("gdiplus", "GDI+"), ("dcomp", "DirectComposition"), ("dwmapi", "Desktop Window Manager API"),
        ("glfw", "GLFW"), ("sdl2", "SDL 2"), ("sdl3", "SDL 3"), ("d3dcompiler", "Direct3D shader compiler"),
    ];

    private static readonly string[] WindowFunctions =
    [
        "CreateWindowExA", "CreateWindowExW", "SetLayeredWindowAttributes", "UpdateLayeredWindow", "SetWindowLongA", "SetWindowLongW",
        "SetWindowLongPtrA", "SetWindowLongPtrW", "SetWindowPos", "DwmExtendFrameIntoClientArea", "DwmEnableBlurBehindWindow",
        "SetWindowDisplayAffinity", "FindWindowA", "FindWindowW", "FindWindowExW", "GetWindowRect", "GetClientRect", "ClientToScreen",
    ];

    private static readonly string[] ProcessFunctions =
    [
        "OpenProcess", "ReadProcessMemory", "WriteProcessMemory", "VirtualQueryEx", "VirtualAllocEx", "CreateRemoteThread",
        "NtReadVirtualMemory", "NtWriteVirtualMemory", "CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW",
        "Module32FirstW", "Module32NextW", "EnumProcessModules", "EnumProcessModulesEx", "GetModuleBaseNameW", "K32EnumProcessModules",
        "DeviceIoControl",
    ];

    private static readonly string[] InputFunctions =
    [
        "SendInput", "mouse_event", "keybd_event", "SetCursorPos", "GetCursorPos", "GetAsyncKeyState", "GetKeyState", "GetKeyboardState",
        "SetWindowsHookExA", "SetWindowsHookExW", "RegisterRawInputDevices", "GetRawInputData", "GetRawInputBuffer", "RegisterHotKey",
        "MapVirtualKeyW", "BlockInput", "ClipCursor",
    ];

    private static readonly (string Prefix, string Label)[] InputLibraries =
    [
        ("dinput8", "DirectInput 8"), ("xinput", "XInput (game controllers)"), ("hid.dll", "HID device API"),
        ("interception", "Interception input driver library"), ("vigemclient", "ViGEm virtual controller client"),
        ("setupapi", "Device setup API (device enumeration)"), ("winusb", "WinUSB"),
    ];

    private static readonly string[] EspKeywords = ["esp", "overlay", "box", "skeleton", "chams", "glow", "wallhack", "radar", "tracer", "snapline", "visuals", "draw", "render"];
    private static readonly string[] InputKeywords = ["aim", "fov", "smooth", "recoil", "trigger", "hotkey", "keybind", "bind", "sens", "mouse", "target", "bone", "humanize"];

    public static List<IndicatorItem> Build(
        Candidate candidate, ApplicationInventory? inventory, IReadOnlyList<BinaryReport> binaries, ProcessRecord? game)
    {
        var items = new List<IndicatorItem>();
        void Esp(string category, string statement, bool verified, string? source = null) =>
            items.Add(new IndicatorItem { Section = "ESP", Category = category, Statement = statement, Verified = verified, Source = source, CandidateId = candidate.Id });
        void Input(string category, string statement, bool verified, string? source = null) =>
            items.Add(new IndicatorItem { Section = "Input", Category = category, Statement = statement, Verified = verified, Source = source, CandidateId = candidate.Id });

        // ---------------- Windows ----------------
        ProcessRecord? process = candidate.Process;
        bool overlayWindow = false;
        if (process is not null)
        {
            WindowRecord? gameWindow = game?.Windows.Where(w => w.Visible).OrderByDescending(w => w.Rect.Area).FirstOrDefault();
            foreach (WindowRecord window in process.Windows.Where(w => w.Visible).Take(40))
            {
                var traits = new List<string>();
                if (window.TopMost) traits.Add("topmost");
                if (window.Layered) traits.Add("layered");
                if (window.ClickThrough) traits.Add("click-through (WS_EX_TRANSPARENT)");
                if (window.ToolWindow) traits.Add("tool window (hidden from the taskbar)");
                if (window.NoActivate) traits.Add("no-activate");
                string coverage = "";
                if (gameWindow is not null && gameWindow.Rect.Area > 0)
                {
                    long pct = window.Rect.IntersectionArea(gameWindow.Rect) * 100 / gameWindow.Rect.Area;
                    coverage = $"; covers {pct}% of the game window";
                    if (pct >= 50 && window.TopMost && window.Layered) overlayWindow = true;
                }
                Esp(traits.Count > 0 ? "Separate overlay windows" : "Window styles and ownership",
                    $"Window class \"{window.ClassName}\", title \"{window.Title}\", {window.Rect.Width}x{window.Rect.Height} at ({window.Rect.Left},{window.Rect.Top}); " +
                    $"style 0x{window.Style:X8}, extended style 0x{window.ExStyle:X8}" +
                    (traits.Count > 0 ? $" ({string.Join(", ", traits)})" : "") +
                    (window.OwnerHandle != 0 ? $"; owned by window 0x{window.OwnerHandle:X}" : "; no owner window") + coverage + ".",
                    verified: true, source: $"Window enumeration, PID {process.Pid}");
            }
            if (process.Windows.Count == 0)
                Esp("Separate overlay windows", "No top-level windows owned by this process were observed during discovery.", verified: true, source: $"Window enumeration, PID {process.Pid}");

            // In-process vs. separate process
            if (game is not null && game.Modules.Value is { } gameModules && inventory is not null)
            {
                var inGame = gameModules.Where(m => inventory.Roots.Any(r => TextUtil.IsUnder(m.Path, r))).ToList();
                if (inGame.Count > 0)
                    Esp("Process architecture", $"The game process has loaded {inGame.Count} module(s) from this application's folder: {string.Join(", ", inGame.Take(8).Select(m => m.Name))}.", verified: true, source: "Game process module list");
                else
                    Esp("Process architecture", "No module from this application's folder was loaded in the game process at discovery time; it ran as a separate process.", verified: true, source: "Game process module list");
            }
            Esp("Process architecture", $"Separate process \"{process.Name}\" (PID {process.Pid}, {process.Architecture}), parent PID {process.ParentPid}.", verified: true, source: "Process enumeration");
        }

        // ---------------- Binaries ----------------
        bool anyGraphics = false, anyProcessMemory = false, anyInputSynthesis = false, anyInputRead = false;
        foreach (BinaryReport binary in binaries.Where(b => b.Status == CollectionStatus.Success))
        {
            string file = Path.GetFileName(binary.Path);
            var functions = binary.Imports.SelectMany(i => i.Functions).ToHashSet(StringComparer.Ordinal);
            var libraries = binary.Imports.Select(i => i.Name).ToList();
            if (binary.Managed is { } managed)
            {
                functions.UnionWith(managed.PInvokeFunctions);
                libraries.AddRange(managed.PInvokeModules);
            }

            var graphics = GraphicsLibraries.Where(g => libraries.Any(l => l.StartsWith(g.Prefix, StringComparison.OrdinalIgnoreCase))).Select(g => g.Label).ToList();
            if (graphics.Count > 0)
            {
                anyGraphics = true;
                Esp("Graphics-related dependencies", $"{file} imports {string.Join(", ", graphics)}.", true, binary.Path);
            }
            foreach (string framework in binary.Frameworks.Where(f => f.Contains("ImGui") || f.Contains("WPF") || f.Contains("Windows Forms") || f.Contains("Qt") || f.Contains("UnityEngine") || f.Contains("Harmony") || f.Contains("mod-loader")))
                Esp("Rendering-related metadata", $"{file}: {framework}.", true, binary.Path);

            var windowApis = WindowFunctions.Where(functions.Contains).ToList();
            if (windowApis.Count > 0)
                Esp("Window styles and ownership", $"{file} imports window-management functions: {string.Join(", ", windowApis)}.", true, binary.Path);

            var processApis = ProcessFunctions.Where(functions.Contains).ToList();
            if (processApis.Count > 0)
            {
                if (processApis.Contains("ReadProcessMemory") || processApis.Contains("NtReadVirtualMemory")) anyProcessMemory = true;
                Esp("Application dependencies", $"{file} imports cross-process functions: {string.Join(", ", processApis)}.", true, binary.Path);
            }

            var inputApis = InputFunctions.Where(functions.Contains).ToList();
            if (inputApis.Count > 0)
            {
                if (inputApis.Any(f => f is "SendInput" or "mouse_event" or "keybd_event" or "SetCursorPos")) anyInputSynthesis = true;
                if (inputApis.Any(f => f is "GetAsyncKeyState" or "GetKeyState" or "SetWindowsHookExA" or "SetWindowsHookExW" or "GetRawInputData" or "RegisterHotKey")) anyInputRead = true;
                Input("Documented input-related API usage", $"{file} imports {string.Join(", ", inputApis)}.", true, binary.Path);
            }
            var inputLibraries = InputLibraries.Where(g => libraries.Any(l => l.StartsWith(g.Prefix, StringComparison.OrdinalIgnoreCase))).Select(g => g.Label).ToList();
            if (inputLibraries.Count > 0)
                Input("Input-related libraries", $"{file} imports {string.Join(", ", inputLibraries)}.", true, binary.Path);
            if (libraries.Any(l => l.StartsWith("hid.dll", StringComparison.OrdinalIgnoreCase) || l.StartsWith("setupapi", StringComparison.OrdinalIgnoreCase) || l.StartsWith("winusb", StringComparison.OrdinalIgnoreCase)))
                Input("Available input-device interfaces", $"{file} links device-interface libraries (HID / SetupAPI / WinUSB), which programs use to talk to hardware devices directly.", true, binary.Path);
            if (binary.PrimaryKind == BinaryKind.Driver)
                Input("Application architecture", $"{file} is a kernel driver file ({binary.Architecture}). It was identified from its headers only; it was not loaded or analysed in the kernel.", true, binary.Path);
        }

        BinaryReport? main = candidate.ExecutablePath is null ? null : binaries.FirstOrDefault(b => string.Equals(b.Path, candidate.ExecutablePath, StringComparison.OrdinalIgnoreCase));
        if (main is not null)
        {
            string kind = $"Main executable is {main.Architecture} {main.Format}, identified as {main.PrimaryKind}" + (main.Runtime.Count > 0 ? $" ({string.Join("; ", main.Runtime)})" : "") + ".";
            Esp("Process architecture", kind, true, main.Path);
            Input("Application architecture", kind, true, main.Path);
        }

        // ---------------- Configuration files (key names only; values are never copied) ----------------
        if (inventory is not null)
        {
            foreach (InventoryFile file in inventory.Files.Where(f => f.Category is "JSON" or "XML" or "INI" or "Configuration" && f.File.Size is > 0 and <= 512 * 1024).Take(200))
            {
                HashSet<string> keys = ReadKeyNames(file.File.Path, file.Extension);
                if (keys.Count == 0) continue;
                var esp = keys.Where(k => EspKeywords.Any(w => ContainsWord(k, w))).Take(25).ToList();
                var input = keys.Where(k => InputKeywords.Any(w => ContainsWord(k, w))).Take(25).ToList();
                if (esp.Count > 0)
                    Esp("Relevant configuration files", $"{file.RelativePath} has setting names that mention display or overlay terms: {string.Join(", ", esp)}. Values were not copied.", true, file.File.Path);
                if (input.Count > 0)
                    Input("Relevant configuration files", $"{file.RelativePath} has setting names that mention input or targeting terms: {string.Join(", ", input)}. Values were not copied.", true, file.File.Path);
            }
        }

        // ---------------- Hypotheses (always marked unverified) ----------------
        if (overlayWindow && anyGraphics)
            Esp("Hypothesis", "A topmost layered window over the game together with a graphics API dependency is consistent with drawing on a separate transparent overlay window rather than inside the game's own renderer. This was not observed directly.", false);
        if (anyProcessMemory)
            Esp("Hypothesis", "Imports of ReadProcessMemory show the program is able to read another process's memory. Which process it reads, if any, and what data, was not observed: the analyzer does not read or trace protected memory.", false);
        if (!overlayWindow && !anyGraphics && process is not null)
            Esp("Hypothesis", "No overlay-style window and no graphics dependency were observed. If this application draws anything over the game, it does so by a mechanism not visible to these checks, or it does not draw at all.", false);
        if (anyInputSynthesis)
            Input("Hypothesis", "Imports of SendInput, mouse_event, keybd_event or SetCursorPos show the program is able to generate input events. Whether, when and why it does so was not observed.", false);
        if (anyInputRead)
            Input("Hypothesis", "Imports of key-state, hook, raw-input or hot-key functions are consistent with the program reacting to keyboard or mouse buttons (for example hot keys). Ordinary applications use the same functions.", false);
        if (!items.Any(i => i.Section == "Input"))
            Input("Application architecture", "No input-related libraries, API imports or configuration names were observed for this application.", true);

        return items;
    }

    private static bool ContainsWord(string key, string word)
    {
        int index = key.IndexOf(word, StringComparison.OrdinalIgnoreCase);
        if (index < 0) return false;
        if (word.Length >= 5) return true;
        // Short terms must sit at a word boundary ("espEnabled", "aim_key"), not inside another word ("response", "claim").
        bool startOk = index == 0 || !char.IsLetter(key[index - 1]) || (char.IsLower(key[index - 1]) && char.IsUpper(key[index]));
        int end = index + word.Length;
        bool endOk = end == key.Length || !char.IsLower(key[end]);
        return startOk && endOk;
    }

    [GeneratedRegex(@"^\s*([A-Za-z_][\w .\-]{0,60}?)\s*[=:]", RegexOptions.Multiline)]
    private static partial Regex KeyLine();

    [GeneratedRegex(@"^\s*\[([^\]\r\n]{1,60})\]", RegexOptions.Multiline)]
    private static partial Regex SectionLine();

    /// <summary>Names of settings in a configuration file. Values are deliberately not returned.</summary>
    public static HashSet<string> ReadKeyNames(string path, string extension)
    {
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string text;
        try
        {
            using FileStream fs = Hasher.OpenRead(path);
            using var reader = new StreamReader(fs, detectEncodingFromByteOrderMarks: true);
            text = reader.ReadToEnd();
        }
        catch { return keys; }

        try
        {
            if (extension == ".json")
            {
                using JsonDocument doc = JsonDocument.Parse(text, new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip });
                Walk(doc.RootElement, keys, 0);
                return keys;
            }
            if (extension is ".xml" or ".config")
            {
                using var xml = XmlReader.Create(new StringReader(text), new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
                while (xml.Read() && keys.Count < 2000)
                {
                    if (xml.NodeType != XmlNodeType.Element) continue;
                    keys.Add(xml.LocalName);
                    if (xml.GetAttribute("name") is { Length: > 0 and <= 60 } name) keys.Add(name);
                    if (xml.GetAttribute("key") is { Length: > 0 and <= 60 } key) keys.Add(key);
                }
                return keys;
            }
        }
        catch (Exception ex) when (ex is JsonException or XmlException) { /* fall through to line-based parsing */ }

        foreach (Match m in SectionLine().Matches(text)) if (keys.Count < 2000) keys.Add(m.Groups[1].Value.Trim());
        foreach (Match m in KeyLine().Matches(text)) if (keys.Count < 2000) keys.Add(m.Groups[1].Value.Trim());
        return keys;
    }

    private static void Walk(JsonElement element, HashSet<string> keys, int depth)
    {
        if (depth > 12 || keys.Count >= 2000) return;
        if (element.ValueKind == JsonValueKind.Object)
            foreach (JsonProperty property in element.EnumerateObject())
            {
                if (property.Name.Length <= 60) keys.Add(property.Name);
                Walk(property.Value, keys, depth + 1);
            }
        else if (element.ValueKind == JsonValueKind.Array)
            foreach (JsonElement item in element.EnumerateArray().Take(50)) Walk(item, keys, depth + 1);
    }
}

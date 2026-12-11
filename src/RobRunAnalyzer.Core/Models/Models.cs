using System.Text.Json.Serialization;

namespace RobRunAnalyzer.Core.Models;

/// <summary>Outcome of one collection step. A step is never reported as Success when it failed.</summary>
public enum CollectionStatus
{
    Success,
    NoDataFound,
    DataUnavailable,
    AccessDenied,
    Failed,
}

/// <summary>A collected value together with how the collection went.</summary>
public sealed record Collected<T>(T? Value, CollectionStatus Status, string? Detail = null)
{
    public static Collected<T> Ok(T value) => new(value, CollectionStatus.Success);
    public static Collected<T> None(string? detail = null) => new(default, CollectionStatus.NoDataFound, detail);
    public static Collected<T> Unavailable(string detail) => new(default, CollectionStatus.DataUnavailable, detail);
    public static Collected<T> Denied(string detail) => new(default, CollectionStatus.AccessDenied, detail);
    public static Collected<T> Fail(string detail) => new(default, CollectionStatus.Failed, detail);

    [JsonIgnore]
    public bool HasValue => Status == CollectionStatus.Success && Value is not null;
}

public enum SignatureState { NotChecked, Valid, Invalid, Unsigned, Error }

public sealed record SignatureInfo(
    SignatureState State,
    string? Publisher = null,
    string? Subject = null,
    string? Issuer = null,
    string? Thumbprint = null,
    string? Detail = null)
{
    public static readonly SignatureInfo NotChecked = new(SignatureState.NotChecked, Detail: "Signature verification is not available on this platform.");
}

public sealed record FileIdentity
{
    public required string Path { get; init; }
    public long? Size { get; init; }
    public DateTime? LastWriteUtc { get; init; }
    public Collected<string> Sha256 { get; init; } = Collected<string>.None();
    public SignatureInfo Signature { get; init; } = SignatureInfo.NotChecked;
    public string? FileVersion { get; init; }
    public string? ProductVersion { get; init; }
    public string? ProductName { get; init; }
    public string? CompanyName { get; init; }
    public string? FileDescription { get; init; }
    public string? OriginalFilename { get; init; }
    public string? Architecture { get; init; }
    public CollectionStatus Status { get; init; } = CollectionStatus.Success;
    public string? StatusDetail { get; init; }
}

public sealed record ModuleRecord(string Name, string Path);

public sealed record WindowRect(int Left, int Top, int Right, int Bottom)
{
    [JsonIgnore] public int Width => Math.Max(0, Right - Left);
    [JsonIgnore] public int Height => Math.Max(0, Bottom - Top);
    [JsonIgnore] public long Area => (long)Width * Height;

    public long IntersectionArea(WindowRect other)
    {
        int w = Math.Min(Right, other.Right) - Math.Max(Left, other.Left);
        int h = Math.Min(Bottom, other.Bottom) - Math.Max(Top, other.Top);
        return w <= 0 || h <= 0 ? 0 : (long)w * h;
    }
}

public sealed record WindowRecord
{
    public long Handle { get; init; }
    public int Pid { get; init; }
    public string Title { get; init; } = "";
    public string ClassName { get; init; } = "";
    public long OwnerHandle { get; init; }
    public uint Style { get; init; }
    public uint ExStyle { get; init; }
    public WindowRect Rect { get; init; } = new(0, 0, 0, 0);
    public bool Visible { get; init; }
    public bool TopMost { get; init; }
    public bool Layered { get; init; }
    public bool ClickThrough { get; init; }
    public bool ToolWindow { get; init; }
    public bool NoActivate { get; init; }
}

public sealed record ProcessRecord
{
    public int Pid { get; init; }
    public int ParentPid { get; init; }
    public string Name { get; init; } = "";
    public Collected<string> ExecutablePath { get; init; } = Collected<string>.None();
    public Collected<string> CommandLine { get; init; } = Collected<string>.None();
    public DateTime? StartTimeUtc { get; init; }
    public string Architecture { get; init; } = "Unknown";
    public int SessionId { get; init; }
    public FileIdentity? File { get; init; }
    public Collected<List<ModuleRecord>> Modules { get; init; } = Collected<List<ModuleRecord>>.None();
    public List<WindowRecord> Windows { get; init; } = [];
}

public sealed record InstalledApp
{
    /// <summary>"UninstallRegistry" or "StartMenu".</summary>
    public required string Source { get; init; }
    public string DisplayName { get; init; } = "";
    public string? Publisher { get; init; }
    public string? InstallLocation { get; init; }
    public string? Version { get; init; }
    public string? Key { get; init; }
    public string? TargetPath { get; init; }
}

public sealed record SystemInfo
{
    public string MachineArchitecture { get; init; } = "";
    public string OsDescription { get; init; } = "";
    public string OsVersion { get; init; } = "";
    public int ProcessorCount { get; init; }
    public bool IsElevated { get; init; }
    public string AnalyzerVersion { get; init; } = "";
    public DateTime CapturedUtc { get; init; }
    public string TimeZone { get; init; } = "";
}

public sealed record Limitation(string Area, CollectionStatus Status, string Detail);

// ---------- Evidence and classification ----------

public enum EvidenceStrength { Weak, Moderate, Strong }

/// <summary>One observation supporting (or failing to support) a relationship.</summary>
public sealed record EvidenceItem
{
    public required string Code { get; init; }
    /// <summary>Independent evidence group; two items in the same group count once.</summary>
    public required string Group { get; init; }
    public required EvidenceStrength Strength { get; init; }
    public required string Summary { get; init; }
    public Dictionary<string, string> Observations { get; init; } = [];
}

public enum Classification { ConfirmedGame, PotentiallyRelated, Unrelated, Unknown }

public enum ConfidenceLevel { Unknown, Low, Medium, High }

public enum OwnerDecision { Unclassified, Approved, Rejected }

public sealed record Candidate
{
    public required string Id { get; init; }
    public required string DisplayName { get; init; }
    /// <summary>"Process" or "InstalledApplication".</summary>
    public required string Kind { get; init; }
    public string? ExecutablePath { get; init; }
    public int? Pid { get; init; }
    public ProcessRecord? Process { get; init; }
    public InstalledApp? Installed { get; init; }
    public Classification Classification { get; init; } = Classification.Unknown;
    public ConfidenceLevel Confidence { get; init; } = ConfidenceLevel.Unknown;
    public string Explanation { get; init; } = "";
    public List<EvidenceItem> Evidence { get; init; } = [];
    public List<string> ChecksPerformed { get; init; } = [];
    public List<Limitation> Limitations { get; init; } = [];
    public OwnerDecision Decision { get; set; } = OwnerDecision.Unclassified;
}

public sealed record GameIndicator(string Code, string Group, string Summary);

public sealed record GameAssessment
{
    public required ProcessRecord Process { get; init; }
    public List<GameIndicator> Indicators { get; init; } = [];
    public int RuntimeIndicatorCount { get; init; }
    public int IdentitySourceCount { get; init; }
    public bool Confirmed { get; init; }
    public bool OwnerConfirmed { get; init; }
    public string Explanation { get; init; } = "";
    public string? UnityBackend { get; init; }
}

public sealed record GameIdentification
{
    public GameAssessment? Confirmed { get; init; }
    public List<GameAssessment> Assessments { get; init; } = [];
    public string Explanation { get; init; } = "";
}

public sealed record ProcessTreeNode
{
    public int Pid { get; init; }
    public string Name { get; init; } = "";
    public string? Role { get; init; }
    public List<ProcessTreeNode> Children { get; init; } = [];
}

public sealed record DiscoveryResult
{
    public DateTime StartedUtc { get; init; }
    public DateTime FinishedUtc { get; init; }
    public SystemInfo System { get; init; } = new();
    public List<ProcessRecord> Processes { get; init; } = [];
    public List<ProcessTreeNode> ProcessTree { get; init; } = [];
    public Collected<List<InstalledApp>> InstalledApps { get; init; } = Collected<List<InstalledApp>>.None();
    public GameIdentification Game { get; init; } = new();
    public List<Candidate> Candidates { get; init; } = [];
    public List<Limitation> Limitations { get; init; } = [];
    /// <summary>True only for the synthetic sample report; real runs always write false.</summary>
    public bool SyntheticData { get; init; }
}

// ---------- Inventory ----------

public sealed record InventoryFile
{
    public required FileIdentity File { get; init; }
    public required string Root { get; init; }
    public required string RelativePath { get; init; }
    public required string Category { get; init; }
    public string Extension { get; init; } = "";
    public string? DuplicateOf { get; init; }
}

public sealed record InventoryError(string Path, CollectionStatus Status, string Detail);

public sealed record IntegrityCheck
{
    public CollectionStatus Status { get; init; }
    public int FilesChecked { get; init; }
    public List<string> Changed { get; init; } = [];
    public List<string> Missing { get; init; } = [];
    public string Detail { get; init; } = "";
}

public sealed record ApplicationInventory
{
    public required string CandidateId { get; init; }
    public required string DisplayName { get; init; }
    public List<string> Roots { get; init; } = [];
    public List<InventoryFile> Files { get; init; } = [];
    public List<InventoryError> Errors { get; init; } = [];
    public List<Limitation> Limitations { get; init; } = [];
    public bool Truncated { get; init; }
    public IntegrityCheck? Integrity { get; set; }
    public CollectionStatus Status { get; init; }
}

// ---------- Binary analysis ----------

public enum BinaryKind
{
    Unknown,
    NativeCpp,
    DotNetManaged,
    DotNetHost,
    UnityMono,
    UnityIl2Cpp,
    PythonPackaged,
    Java,
    Go,
    Rust,
    Delphi,
    AutoIt,
    Electron,
    Installer,
    Driver,
    NotPortableExecutable,
}

public sealed record KindFinding(BinaryKind Kind, string Evidence);

public sealed record ImportedLibrary(string Name, List<string> Functions, bool DelayLoaded);

public sealed record SectionInfo(string Name, int VirtualSize, int RawSize, double Entropy, string Characteristics);

public sealed record DebugInfo
{
    public bool HasDebugDirectory { get; init; }
    public string? PdbPath { get; init; }
    public string? PdbGuid { get; init; }
    public int? PdbAge { get; init; }
    public bool PdbFoundBesideBinary { get; init; }
    public List<string> EntryTypes { get; init; } = [];
}

public sealed record ManagedInfo
{
    public string? AssemblyName { get; init; }
    public string? AssemblyVersion { get; init; }
    public string? TargetFramework { get; init; }
    public List<string> References { get; init; } = [];
    public List<string> Resources { get; init; } = [];
    public List<string> Namespaces { get; init; } = [];
    public int TypeCount { get; init; }
    public int MethodCount { get; init; }
    public List<string> PInvokeModules { get; init; } = [];
    public List<string> PInvokeFunctions { get; init; } = [];
    public List<string> ObfuscationHints { get; init; } = [];
}

public sealed record ExternalToolResult
{
    public required string Tool { get; init; }
    public CollectionStatus Status { get; init; }
    public string? Version { get; init; }
    public string? Output { get; init; }
    public string? Detail { get; init; }
}

public sealed record BinaryReport
{
    public required string Path { get; init; }
    public string? Sha256 { get; init; }
    public long Size { get; init; }
    public CollectionStatus Status { get; init; }
    public string? StatusDetail { get; init; }
    public string Format { get; init; } = "Unknown";
    public string Architecture { get; init; } = "Unknown";
    public string? Subsystem { get; init; }
    public DateTime? LinkTimestampUtc { get; init; }
    public string? LinkerVersion { get; init; }
    public BinaryKind PrimaryKind { get; init; } = BinaryKind.Unknown;
    public List<KindFinding> Kinds { get; init; } = [];
    public List<string> Compiler { get; init; } = [];
    public List<string> Runtime { get; init; } = [];
    public List<string> Frameworks { get; init; } = [];
    public List<string> ProtectionHints { get; init; } = [];
    public List<ImportedLibrary> Imports { get; init; } = [];
    public List<string> Exports { get; init; } = [];
    public string? ExportModuleName { get; init; }
    public List<SectionInfo> Sections { get; init; } = [];
    public DebugInfo Debug { get; init; } = new();
    public List<string> Resources { get; init; } = [];
    public ManagedInfo? Managed { get; init; }
    public bool HasCertificateTable { get; init; }
    public bool HasSymbols { get; init; }
    public List<string> Markers { get; init; } = [];
    public List<ExternalToolResult> ExternalTools { get; init; } = [];
    public List<string> Limitations { get; init; } = [];
}

// ---------- Source recovery ----------

public enum RecoveryClassification
{
    OriginalSourceAvailable = 1,
    ManagedReconstruction = 2,
    NativePseudocode = 3,
    PartialMetadataOrSymbols = 4,
    Insufficient = 5,
}

public sealed record BinaryRecovery
{
    public required string Path { get; init; }
    /// <summary>"ManagedDecompilation", "NativePseudocode" or "None".</summary>
    public required string Method { get; init; }
    public CollectionStatus Status { get; init; }
    public string? Detail { get; init; }
    public string? OutputDirectory { get; init; }
    public int FilesWritten { get; init; }
    public int TypeCount { get; init; }
    public int MethodCount { get; init; }
    public int FunctionCount { get; init; }
    public int DecompiledFunctionCount { get; init; }
    public List<string> Namespaces { get; init; } = [];
    public List<string> Notes { get; init; } = [];
    public string? Tool { get; init; }
}

public sealed record RecoveryResult
{
    public required string CandidateId { get; init; }
    public required string DisplayName { get; init; }
    public RecoveryClassification Classification { get; init; } = RecoveryClassification.Insufficient;
    public string Explanation { get; init; } = "";
    public List<string> OriginalSourceFiles { get; init; } = [];
    public List<string> SymbolFiles { get; init; } = [];
    public List<BinaryRecovery> Binaries { get; init; } = [];
}

// ---------- Runtime memory enums (maps Win32 constants) ----------

/// <summary>Protection flags from VirtualQueryEx / MEMORY_BASIC_INFORMATION.Protect.</summary>
public enum MemoryProtection
{
    NoAccess = 0x01,
    ReadOnly = 0x02,
    WriteCopy = 0x08,
    Execute = 0x10,
    ExecuteRead = 0x40,
    ExecuteReadWrite = 0x40,
    ReadWrite = 0x04,
    Guard = 0x100,
    NoCache = 0x200,
}

/// <summary>State values from VirtualQueryEx / MEMORY_BASIC_INFORMATION.State.</summary>
public enum MemoryState
{
    Free = 0x10000,
    Commit = 0x1000,
    Reserve = 0x2000,
    Decommit = 0x4000,
}

/// <summary>Type values from VirtualQueryEx / MEMORY_BASIC_INFORMATION.Type_.</summary>
public enum MemoryType
{
    Unknown = 0,
    MemPrivate = 0x40000,
    MemImage = 0x1000000,
    MemMapped = 0x40000,
}

// ---------- Runtime ----------

public enum RuntimeEventKind
{
    ProcessStart,
    ProcessExit,
    ModuleLoad,
    FileCreate,
    FileModify,
    FileDelete,
    FileRename,
    RegistryChange,
    NetworkConnection,
    DnsQuery,
    MonitorNote,
    CheatMemoryOperation,
}

public sealed record RuntimeEvent
{
    public DateTime TimeUtc { get; init; }
    public RuntimeEventKind Kind { get; init; }
    public int Pid { get; init; }
    public string ProcessName { get; init; } = "";
    public string Subject { get; init; } = "";
    public string Detail { get; init; } = "";
    /// <summary>"ETW" or "Polling".</summary>
    public string Source { get; init; } = "";
    /// <summary>Set when Kind is CheatMemoryOperation; describes the cheat toggle or region.</summary>
    public string? CheatToggle { get; init; }
    /// <summary>Set when Kind is CheatMemoryOperation; the byte count sampled.</summary>
    public int? BytesRead { get; init; }
}

public sealed record MemoryRead(
    int TargetPid,
    string TargetProcess,
    ulong BaseAddress,
    ulong RegionSize,
    MemoryProtection Protection,
    MemoryState State,
    MemoryType Type_,
    int BytesRead,
    string? CheatToggleName = null);

public sealed record MemoryWrite(
    int TargetPid,
    string TargetProcess,
    ulong BaseAddress,
    ulong RegionSize,
    MemoryProtection Protection,
    MemoryState State,
    MemoryType Type_,
    int BytesWritten,
    string? CheatToggleName = null);

public sealed record MemoryAllocation(
    int TargetPid,
    string TargetProcess,
    ulong BaseAddress,
    ulong RegionSize,
    MemoryProtection Protection,
    MemoryState State,
    MemoryType Type_,
    uint AllocationType,
    string? CheatToggleName = null);

public sealed record RuntimeCapture
{
    public DateTime StartedUtc { get; init; }
    public DateTime FinishedUtc { get; init; }
    public string Mode { get; init; } = "";
    public CollectionStatus Status { get; init; }
    public string Detail { get; init; } = "";
    public List<RuntimeEvent> Events { get; init; } = [];
    public List<Limitation> Limitations { get; init; } = [];
    public bool StoppedEarly { get; init; }
}

// ---------- Architecture indicators ----------

public sealed record IndicatorItem
{
    /// <summary>"ESP" or "Input".</summary>
    public required string Section { get; init; }
    public required string Category { get; init; }
    public required string Statement { get; init; }
    /// <summary>True for a verified observation; false for a hypothesis drawn from observations.</summary>
    public required bool Verified { get; init; }
    public string? Source { get; init; }
    public string? CandidateId { get; init; }
}

// ---------- Whole analysis ----------

public sealed record AnalysisResult
{
    public required string SessionId { get; init; }
    public DateTime StartedUtc { get; init; }
    public DateTime? FinishedUtc { get; set; }
    public required DiscoveryResult Discovery { get; init; }
    public List<string> ApprovedCandidateIds { get; init; } = [];
    public List<ApplicationInventory> Inventories { get; set; } = [];
    public List<BinaryReport> Binaries { get; set; } = [];
    public BinaryReport? GameBinary { get; set; }
    public List<RecoveryResult> Recovery { get; set; } = [];
    public RuntimeCapture? Runtime { get; set; }
    public List<IndicatorItem> Indicators { get; set; } = [];
    public List<Limitation> Limitations { get; set; } = [];
    public List<string> CompletedStages { get; set; } = [];
    public bool Cancelled { get; set; }
}

using Microsoft.Data.Sqlite;
using RobRunAnalyzer.Core.Infrastructure;
using RobRunAnalyzer.Core.Models;

namespace RobRunAnalyzer.Core.Storage;

public sealed record AppSettings
{
    public List<string> GameNameHints { get; init; } = ["Rob Run"];
    public int MonitoringSeconds { get; init; } = 120;
    public bool ReferenceScan { get; init; } = true;
    public bool UseEtwWhenElevated { get; init; } = true;
    public bool RunDetectItEasy { get; init; } = true;
    public bool RunNativeReconstruction { get; init; } = true;
    public int MaxNativeBinaries { get; init; } = 3;
    public int MaxDecompiledFunctions { get; init; } = 4000;
    public int GhidraTimeoutMinutes { get; init; } = 45;
    public string? ReportsDirectory { get; init; }
}

public sealed record AuditEntry(long Id, DateTime TimeUtc, string Action, string Detail);

public sealed record SessionRow(string Id, DateTime StartedUtc, DateTime UpdatedUtc, string Status, string Stage);

public interface IAuditLog
{
    void Record(string action, string detail);
}

/// <summary>Local SQLite store: owner consent, candidate decisions, the audit log, settings and resumable sessions.</summary>
public sealed class AnalyzerStore : IAuditLog, IDisposable
{
    private readonly SqliteConnection _db;
    private readonly object _gate = new();

    public AnalyzerStore(string databasePath)
    {
        string? directory = Path.GetDirectoryName(databasePath);
        if (!string.IsNullOrEmpty(directory)) Directory.CreateDirectory(directory);
        _db = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = databasePath, Pooling = false }.ToString());
        _db.Open();
        Execute("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, action TEXT NOT NULL, detail TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS decisions (candidate_id TEXT PRIMARY KEY, path TEXT, display_name TEXT, decision TEXT NOT NULL, updated TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS sessions (id TEXT PRIMARY KEY, started TEXT NOT NULL, updated TEXT NOT NULL, status TEXT NOT NULL, stage TEXT NOT NULL, state TEXT NOT NULL);
            """);
    }

    private void Execute(string sql, params (string Name, object? Value)[] parameters)
    {
        lock (_gate)
        {
            using SqliteCommand command = _db.CreateCommand();
            command.CommandText = sql;
            foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
            command.ExecuteNonQuery();
        }
    }

    private List<T> Query<T>(string sql, Func<SqliteDataReader, T> map, params (string Name, object? Value)[] parameters)
    {
        lock (_gate)
        {
            using SqliteCommand command = _db.CreateCommand();
            command.CommandText = sql;
            foreach (var (name, value) in parameters) command.Parameters.AddWithValue(name, value ?? DBNull.Value);
            using SqliteDataReader reader = command.ExecuteReader();
            var rows = new List<T>();
            while (reader.Read()) rows.Add(map(reader));
            return rows;
        }
    }

    // ---- audit ----
    public void Record(string action, string detail) =>
        Execute("INSERT INTO audit (ts, action, detail) VALUES ($ts, $a, $d)", ("$ts", DateTime.UtcNow.ToString("o")), ("$a", action), ("$d", detail));

    public List<AuditEntry> ReadAudit(int limit = 5000) =>
        Query("SELECT id, ts, action, detail FROM audit ORDER BY id DESC LIMIT $n",
            r => new AuditEntry(r.GetInt64(0), DateTime.Parse(r.GetString(1), null, System.Globalization.DateTimeStyles.RoundtripKind), r.GetString(2), r.GetString(3)),
            ("$n", limit));

    // ---- consent ----
    public const string ConsentKey = "owner-consent";

    public DateTime? ConsentGivenUtc()
    {
        string? value = GetSetting(ConsentKey);
        return value is not null && DateTime.TryParse(value, null, System.Globalization.DateTimeStyles.RoundtripKind, out DateTime when) ? when : null;
    }

    public void RecordConsent(string windowsUser)
    {
        SetSetting(ConsentKey, DateTime.UtcNow.ToString("o"));
        Record("consent.granted", $"The person signed in as \"{windowsUser}\" confirmed they own or are authorised to analyse this computer and approved diagnostic collection.");
    }

    public void RevokeConsent()
    {
        Execute("DELETE FROM settings WHERE key = $k", ("$k", ConsentKey));
        Record("consent.revoked", "Authorisation was withdrawn in Settings.");
    }

    // ---- settings ----
    public string? GetSetting(string key) =>
        Query("SELECT value FROM settings WHERE key = $k", r => r.GetString(0), ("$k", key)).FirstOrDefault();

    public void SetSetting(string key, string value) =>
        Execute("INSERT INTO settings (key, value) VALUES ($k, $v) ON CONFLICT(key) DO UPDATE SET value = excluded.value", ("$k", key), ("$v", value));

    public AppSettings LoadSettings()
    {
        try { return GetSetting("app") is { } json ? Json.Deserialize<AppSettings>(json) ?? new AppSettings() : new AppSettings(); }
        catch (System.Text.Json.JsonException) { return new AppSettings(); }
    }

    public void SaveSettings(AppSettings settings) => SetSetting("app", Json.Serialize(settings));

    // ---- decisions ----
    public void SaveDecision(Candidate candidate, OwnerDecision decision)
    {
        Execute("""
            INSERT INTO decisions (candidate_id, path, display_name, decision, updated) VALUES ($id, $p, $n, $d, $u)
            ON CONFLICT(candidate_id) DO UPDATE SET decision = excluded.decision, updated = excluded.updated, path = excluded.path, display_name = excluded.display_name
            """, ("$id", candidate.Id), ("$p", candidate.ExecutablePath), ("$n", candidate.DisplayName), ("$d", decision.ToString()), ("$u", DateTime.UtcNow.ToString("o")));
        Record("candidate." + decision.ToString().ToLowerInvariant(), $"{candidate.DisplayName} ({candidate.ExecutablePath ?? "no path"})");
    }

    public Dictionary<string, OwnerDecision> LoadDecisions() =>
        Query("SELECT candidate_id, decision FROM decisions", r => (Id: r.GetString(0), Decision: Enum.TryParse(r.GetString(1), out OwnerDecision d) ? d : OwnerDecision.Unclassified))
            .ToDictionary(x => x.Id, x => x.Decision);

    // ---- sessions (interrupted-collection recovery) ----
    public void SaveSession(AnalysisResult state, string status, string stage)
    {
        Execute("""
            INSERT INTO sessions (id, started, updated, status, stage, state) VALUES ($id, $s, $u, $st, $sg, $j)
            ON CONFLICT(id) DO UPDATE SET updated = excluded.updated, status = excluded.status, stage = excluded.stage, state = excluded.state
            """, ("$id", state.SessionId), ("$s", state.StartedUtc.ToString("o")), ("$u", DateTime.UtcNow.ToString("o")), ("$st", status), ("$sg", stage),
            ("$j", System.Text.Json.JsonSerializer.Serialize(state, Json.Compact)));
    }

    /// <summary>A session still marked "running" was interrupted (crash, power loss, forced close).</summary>
    public SessionRow? FindInterruptedSession() =>
        Query("SELECT id, started, updated, status, stage FROM sessions WHERE status = 'running' ORDER BY updated DESC LIMIT 1",
            r => new SessionRow(r.GetString(0), DateTime.Parse(r.GetString(1), null, System.Globalization.DateTimeStyles.RoundtripKind), DateTime.Parse(r.GetString(2), null, System.Globalization.DateTimeStyles.RoundtripKind), r.GetString(3), r.GetString(4)))
            .FirstOrDefault();

    public AnalysisResult? LoadSession(string id)
    {
        string? json = Query("SELECT state FROM sessions WHERE id = $id", r => r.GetString(0), ("$id", id)).FirstOrDefault();
        return json is null ? null : Json.Deserialize<AnalysisResult>(json);
    }

    public void MarkSession(string id, string status) =>
        Execute("UPDATE sessions SET status = $s, updated = $u WHERE id = $id", ("$s", status), ("$u", DateTime.UtcNow.ToString("o")), ("$id", id));

    public void PruneSessions(int keep = 5) =>
        Execute("DELETE FROM sessions WHERE id NOT IN (SELECT id FROM sessions ORDER BY updated DESC LIMIT $n)", ("$n", keep));

    public void Dispose() { lock (_gate) { _db.Dispose(); } }
}

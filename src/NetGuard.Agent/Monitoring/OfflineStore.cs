using System.Text.Json;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Options;
using NetGuard.Shared;

namespace NetGuard.Agent.Monitoring;

/// <summary>
/// Coadă persistentă (SQLite) pentru telemetria care nu a putut fi trimisă: dacă serverul e
/// indisponibil sau stația e offline, loturile se salvează pe disc și se trimit la reconectare,
/// în ordine cronologică. Supraviețuiește repornirii agentului/stației. Plafonată (cele mai vechi se pierd).
/// </summary>
public sealed class OfflineStore : IDisposable
{
    private sealed record Spooled(List<ConnectionEvent> C, List<DnsQueryEvent> D);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly SqliteConnection _db;
    private readonly int _maxEvents;
    private readonly ILogger<OfflineStore> _log;
    private readonly Lock _lock = new();

    public OfflineStore(IOptions<AgentOptions> options, LocalStore _, ILogger<OfflineStore> log)
    {
        _log = log;
        _maxEvents = options.Value.OfflineQueueMaxEvents;
        var dir = options.Value.ResolvedDataDirectory;
        Directory.CreateDirectory(dir);
        _db = new SqliteConnection($"Data Source={Path.Combine(dir, "offline.db")}");
        try { _db.Open(); }
        catch (SqliteException ex)
        {
            // Fără acces la director: agentul funcționează în continuare, dar coada offline rămâne doar în memorie
            _log.LogError("Coada offline nu poate fi deschisă în {Dir} ({Message}) – folosesc o coadă în memorie (se pierde la oprire)", dir, ex.Message);
            _db.Dispose();
            _db = new SqliteConnection("Data Source=:memory:");
            _db.Open();
        }
        Exec("PRAGMA journal_mode=WAL;");
        Exec("CREATE TABLE IF NOT EXISTS spool (id INTEGER PRIMARY KEY AUTOINCREMENT, events INTEGER NOT NULL, payload TEXT NOT NULL);");
        PendingEvents = Scalar("SELECT COALESCE(SUM(events),0) FROM spool;");
        if (PendingEvents > 0) _log.LogInformation("Coadă offline: {Count} evenimente în așteptare de la rularea anterioară", PendingEvents);
    }

    public long PendingEvents { get; private set; }
    public bool HasData => PendingEvents > 0;

    public void Spill(List<ConnectionEvent> conns, List<DnsQueryEvent> dns)
    {
        var count = conns.Count + dns.Count;
        if (count == 0) return;
        lock (_lock)
        {
            using var cmd = _db.CreateCommand();
            cmd.CommandText = "INSERT INTO spool (events, payload) VALUES ($n, $p);";
            cmd.Parameters.AddWithValue("$n", count);
            cmd.Parameters.AddWithValue("$p", JsonSerializer.Serialize(new Spooled(conns, dns), Json));
            cmd.ExecuteNonQuery();
            PendingEvents += count;

            // Plafon: renunțăm la cele mai vechi loturi
            while (PendingEvents > _maxEvents)
            {
                var oldest = Scalar("SELECT id FROM spool ORDER BY id LIMIT 1;");
                var n = Scalar($"SELECT events FROM spool WHERE id = {oldest};");
                Exec($"DELETE FROM spool WHERE id = {oldest};");
                PendingEvents -= n;
                _log.LogWarning("Coada offline e plină – {N} evenimente vechi eliminate", n);
            }
        }
    }

    /// <summary>Cel mai vechi lot salvat, fără a-l șterge (se confirmă cu Ack după trimitere reușită).</summary>
    public (long Id, List<ConnectionEvent> Conns, List<DnsQueryEvent> Dns)? Peek()
    {
        lock (_lock)
        {
            using var cmd = _db.CreateCommand();
            cmd.CommandText = "SELECT id, payload FROM spool ORDER BY id LIMIT 1;";
            using var r = cmd.ExecuteReader();
            if (!r.Read()) return null;
            var id = r.GetInt64(0);
            try
            {
                var s = JsonSerializer.Deserialize<Spooled>(r.GetString(1), Json)!;
                return (id, s.C, s.D);
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "Lot offline corupt ({Id}) – eliminat", id);
                return (id, [], []);
            }
        }
    }

    public void Ack(long id, int events)
    {
        lock (_lock)
        {
            Exec($"DELETE FROM spool WHERE id = {id};");
            PendingEvents = Math.Max(0, PendingEvents - events);
        }
    }

    private void Exec(string sql)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    private long Scalar(string sql)
    {
        using var cmd = _db.CreateCommand();
        cmd.CommandText = sql;
        return Convert.ToInt64(cmd.ExecuteScalar() ?? 0);
    }

    public void Dispose() => _db.Dispose();
}

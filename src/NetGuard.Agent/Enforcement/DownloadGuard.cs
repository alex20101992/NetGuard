using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Options;
using NetGuard.Agent.Enforcement.Dns;
using NetGuard.Shared;

namespace NetGuard.Agent.Enforcement;

/// <summary>
/// Fișierele descărcate de pe internet (orice browser / program care scrie Mark-of-the-Web: Zone.Identifier cu HostUrl și
/// ReferrerUrl) sunt verificate de server: linkul de descărcare, pagina de pe care s-a descărcat și amprenta fișierului.
///  • BlockDownloads: fișierul periculos e mutat imediat în carantină (extensia NetGuard oprește și descărcarea în browser);
///  • RemoveDownloads: fișierele rămân urmărite câteva zile; dacă sursa sau fișierul sunt detectate ulterior ca periculoase
///    (scanare VirusTotal terminată, marcaj al administratorului, site devenit periculos), fișierul e mutat în carantină.
/// Carantina e în directorul de date al agentului (fișierul redenumit .ngq + metadate), de unde administratorul îl poate recupera.
/// </summary>
public sealed class DownloadGuard(UrlGuard urls, ServerClient server, IOptions<AgentOptions> options, ILogger<DownloadGuard> log) : BackgroundService
{
    /// <summary>Fișierele parțiale ale browserelor (descărcare în curs).</summary>
    private static readonly string[] Partial = [".crdownload", ".part", ".partial", ".download", ".tmp", ".opdownload", ".!ut", ".ngq"];
    private static readonly TimeSpan Settle = TimeSpan.FromSeconds(3);
    /// <summary>Cât timp după descărcare detectarea înseamnă „blocare imediată” (nu „eliminare ulterioară”).</summary>
    internal static readonly TimeSpan Initial = TimeSpan.FromMinutes(30);
    private const long MaxHash = 1L << 30;

    private readonly ConcurrentDictionary<string, DateTime> _due = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, Entry> _tracked = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, int> _noMotw = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<FileSystemWatcher> _watchers = [];
    private string? _watching;
    private bool _loaded, _dirty;
    private readonly SemaphoreSlim _gate = new(1, 1);

    /// <summary>Pentru teste: dosarele urmărite (implicit profilurile utilizatorilor).</summary>
    public Func<IEnumerable<string>>? Roots { get; set; }
    /// <summary>Pentru teste: întrebarea serverului.</summary>
    public Func<List<DownloadCheckItem>, CancellationToken, Task<List<DownloadVerdict>>>? Query { get; set; }
    /// <summary>Pentru teste: fără mesaje către utilizator.</summary>
    public bool NotifyUser { get; set; } = true;
    /// <summary>Pentru teste: re-verificarea fișierelor urmărite (implicit 10 minute).</summary>
    public TimeSpan RecheckEvery { get; set; } = TimeSpan.FromMinutes(10);

    public sealed class Entry
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N");
        public string Path { get; set; } = "";
        public string? Url { get; set; }
        public string? Referrer { get; set; }
        public string? Sha256 { get; set; }
        public long Size { get; set; }
        public DateTime LastWrite { get; set; }
        public string? User { get; set; }
        public DateTime DownloadedAt { get; set; }
        public DateTime LastCheck { get; set; }
        public bool Pending { get; set; }
    }

    private UrlCheckSettings? Settings => urls.Settings is { Enabled: true } s && (s.BlockDownloads || s.RemoveDownloads) ? s : null;
    public bool Active => Settings is not null;
    public IReadOnlyCollection<Entry> Tracked => _tracked.Values.ToList();
    private string DataDir => options.Value.ResolvedDataDirectory;
    public string QuarantineDir => Path.Combine(DataDir, "quarantine");

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await TickAsync(ct); }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) { log.LogWarning("Descărcări: {Message}", ex.Message); }
            try { await Task.Delay(TimeSpan.FromSeconds(2), ct); } catch (OperationCanceledException) { break; }
        }
        StopWatching();
    }

    /// <summary>Un pas: pornește / oprește urmărirea, examinează fișierele noi, re-verifică fișierele urmărite.</summary>
    public async Task TickAsync(CancellationToken ct)
    {
        var s = Settings;
        if (s is null) { StopWatching(); return; }
        await _gate.WaitAsync(ct);
        try
        {
            if (!_loaded) Load();
            EnsureWatching();
            var now = DateTime.UtcNow;
            var ready = _due.Where(d => d.Value <= now).Select(d => d.Key).ToList();
            var batch = new List<Entry>();
            foreach (var path in ready)
            {
                _due.TryRemove(path, out _);
                if (Examine(path) is { } e) batch.Add(e);
            }
            // Re-verificări: în curs de scanare la ~30 s; celelalte periodic, cât timp sunt urmărite
            foreach (var e in _tracked.Values)
            {
                if (batch.Contains(e)) continue;
                var age = now - e.DownloadedAt;
                var watchFor = s.RemoveDownloads ? TimeSpan.FromDays(Math.Clamp(s.DownloadWatchDays, 1, 30)) : Initial;
                if (age > watchFor || !File.Exists(e.Path)) { _tracked.TryRemove(e.Path, out _); _dirty = true; continue; }
                var every = e.Pending && age < Initial ? TimeSpan.FromSeconds(30) : RecheckEvery;
                if (now - e.LastCheck >= every) batch.Add(e);
            }
            foreach (var chunk in batch.Chunk(100)) await CheckAsync(chunk.ToList(), s, ct);
            if (_dirty) Save();
        }
        finally { _gate.Release(); }
    }

    /// <summary>Un fișier nou / redenumit / modificat: examinat după ce browserul termină de scris.</summary>
    public void Notice(string path)
    {
        if (Skip(path)) return;
        _due[path] = DateTime.UtcNow + Settle;
    }

    /// <summary>Pentru teste: examinează imediat (fără așteptarea de 3 s).</summary>
    public void NoticeNow(string path) { if (!Skip(path)) _due[path] = DateTime.MinValue; }

    private bool Skip(string path)
    {
        if (path.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase) || path.Contains(@"\$Recycle.Bin\", StringComparison.OrdinalIgnoreCase)) return true;
        if (path.StartsWith(DataDir, StringComparison.OrdinalIgnoreCase)) return true;
        var ext = Path.GetExtension(path);
        return Partial.Contains(ext, StringComparer.OrdinalIgnoreCase) || Path.GetFileName(path).StartsWith("~$", StringComparison.Ordinal);
    }

    private Entry? Examine(string path)
    {
        FileInfo fi;
        try { fi = new FileInfo(path); if (!fi.Exists || (fi.Attributes & FileAttributes.Directory) != 0) return null; }
        catch { return null; }
        var (zone, host, referrer) = ReadMotw(path);
        if (zone == 0)
        {
            // Browserul scrie marcajul „descărcat de pe internet” imediat după fișier: mai încercăm de două ori
            var tries = _noMotw.AddOrUpdate(path, 1, (_, n) => n + 1);
            if (tries <= 2 && DateTime.UtcNow - fi.CreationTimeUtc < TimeSpan.FromMinutes(2)) _due[path] = DateTime.UtcNow + TimeSpan.FromSeconds(10);
            else _noMotw.TryRemove(path, out _);
            if (_noMotw.Count > 5000) _noMotw.Clear();
            return null;
        }
        _noMotw.TryRemove(path, out _);
        if (zone < 3 || (host is null && referrer is null)) return null; // nu vine de pe internet
        if (_tracked.TryGetValue(path, out var known) && known.Size == fi.Length && known.LastWrite == fi.LastWriteTimeUtc) return null;
        var e = new Entry
        {
            Path = path, Url = host, Referrer = referrer, Size = fi.Length, LastWrite = fi.LastWriteTimeUtc, User = UserOf(path),
            DownloadedAt = known?.DownloadedAt ?? DateTime.UtcNow, Sha256 = fi.Length <= MaxHash ? Sha(path) : null
        };
        _tracked[path] = e;
        _dirty = true;
        return e;
    }

    private async Task CheckAsync(List<Entry> entries, UrlCheckSettings s, CancellationToken ct)
    {
        if (entries.Count == 0) return;
        List<DownloadVerdict> verdicts;
        try
        {
            var items = entries.Select(e => new DownloadCheckItem(e.Id, e.Path, e.Url, e.Referrer, e.Sha256, e.Size, e.User)).ToList();
            verdicts = await (Query ?? server.CheckDownloadsAsync)(items, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            log.LogDebug("Verificarea descărcărilor a eșuat: {Message}", ex.Message);
            return; // încercăm din nou la următoarea re-verificare
        }
        var now = DateTime.UtcNow;
        foreach (var e in entries)
        {
            e.LastCheck = now;
            _dirty = true;
            var v = verdicts.FirstOrDefault(x => x.Id == e.Id);
            if (v is null) continue;
            e.Pending = v.Pending;
            if (v.Verdict != DomainVerdict.Malicious_) continue;
            var late = now - e.DownloadedAt > Initial;
            if (late ? !s.RemoveDownloads : !(s.BlockDownloads || s.RemoveDownloads)) continue;
            await QuarantineAsync(e, v.Reason ?? "sursă periculoasă", late ? "removed" : "quarantined");
        }
    }

    internal async Task QuarantineAsync(Entry e, string reason, string action)
    {
        var name = Path.GetFileName(e.Path);
        string dest;
        try
        {
            Directory.CreateDirectory(QuarantineDir);
            dest = Path.Combine(QuarantineDir, $"{DateTime.Now:yyyyMMdd-HHmmss}-{e.Id[..8]}-{name}.ngq");
            File.Move(e.Path, dest);
            await File.WriteAllTextAsync(dest + ".json", JsonSerializer.Serialize(new
            {
                originalPath = e.Path, e.Url, e.Referrer, e.Sha256, e.Size, e.User, reason, action, downloadedAt = e.DownloadedAt, quarantinedAt = DateTime.UtcNow
            }, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch (Exception ex)
        {
            // Fișier deschis într-un program: încercăm din nou la următoarea re-verificare
            log.LogWarning("Fișierul periculos {Path} nu a putut fi mutat în carantină: {Message}", e.Path, ex.Message);
            e.LastCheck = DateTime.UtcNow - RecheckEvery + TimeSpan.FromMinutes(1);
            return;
        }
        _tracked.TryRemove(e.Path, out _);
        _dirty = true;
        log.LogWarning("Fișier descărcat periculos mutat în carantină ({Action}): {Path} – {Reason}", action, e.Path, reason);
        await urls.ReportDownloadAsync(new DownloadEventReport(action, name, e.Path, e.Url, e.Referrer, e.Sha256, e.Size, e.User, reason, dest, e.DownloadedAt));
        if (!NotifyUser) return;
        var text = (action == "removed"
                       ? $"Fișierul „{name}”, descărcat anterior, a fost detectat acum ca periculos și a fost eliminat."
                       : $"Fișierul „{name}” descărcat acum este periculos și a fost eliminat.") +
                   $"\n\nMotiv: {reason}\n\n" + (action == "removed" ? "Dacă l-ai deschis deja, anunță departamentul IT. " : "") +
                   "Administratorul a fost anunțat.";
        foreach (var sid in SessionsOf(e.User)) UrlGuard.Message(sid, "NetGuard – fișier periculos eliminat", text);
    }

    // ───────────────────────── Mark-of-the-Web ─────────────────────────

    /// <summary>Zona (3 = internet, 4 = nesigur), linkul de descărcare și pagina sursă, din fluxul Zone.Identifier.</summary>
    internal static (int Zone, string? Host, string? Referrer) ReadMotw(string path)
    {
        string text;
        try { text = File.ReadAllText(path + ":Zone.Identifier"); }
        catch { return (0, null, null); }
        int zone = 0; string? host = null, referrer = null;
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            var eq = line.IndexOf('=');
            if (eq <= 0) continue;
            var (k, v) = (line[..eq].Trim(), line[(eq + 1)..].Trim());
            if (k.Equals("ZoneId", StringComparison.OrdinalIgnoreCase)) int.TryParse(v, out zone);
            else if (k.Equals("HostUrl", StringComparison.OrdinalIgnoreCase)) host = Web(v);
            else if (k.Equals("ReferrerUrl", StringComparison.OrdinalIgnoreCase)) referrer = Web(v);
        }
        return (zone, host, referrer);
    }

    /// <summary>Doar linkuri web; blob:https://site/… → https://site/… (originea paginii care a generat fișierul).</summary>
    private static string? Web(string v)
    {
        if (v.StartsWith("blob:", StringComparison.OrdinalIgnoreCase)) v = v[5..];
        return v.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || v.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ? v : null;
    }

    private static string? Sha(string path)
    {
        try
        {
            using var f = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Convert.ToHexString(SHA256.HashData(f));
        }
        catch { return null; }
    }

    /// <summary>Utilizatorul după profil: C:\Users\nume\… → nume.</summary>
    private static string? UserOf(string path)
    {
        var users = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments)) is { } pub ? Path.GetDirectoryName(pub) : null;
        if (users is null || !path.StartsWith(users + "\\", StringComparison.OrdinalIgnoreCase)) return null;
        var rest = path[(users.Length + 1)..];
        var i = rest.IndexOf('\\');
        return i > 0 ? rest[..i] : null;
    }

    private static IEnumerable<int> SessionsOf(string? user)
    {
        List<SessionInfo> sessions;
        try { sessions = Monitoring.SystemSnapshot.Sessions(); }
        catch { yield break; }
        foreach (var s in sessions.Where(s => s.Id > 0 && s.User is not null &&
                     (user is null || s.User.Equals(user, StringComparison.OrdinalIgnoreCase) || s.User.EndsWith("\\" + user, StringComparison.OrdinalIgnoreCase))))
            yield return s.Id;
    }

    // ───────────────────────── Urmărirea dosarelor ─────────────────────────

    private IEnumerable<string> DefaultRoots()
    {
        var users = Path.GetDirectoryName(Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments)));
        if (users is null || !Directory.Exists(users)) yield break;
        foreach (var d in Directory.GetDirectories(users))
        {
            var n = Path.GetFileName(d);
            if (n is "Public" or "Default" or "Default User" or "All Users" || (new DirectoryInfo(d).Attributes & FileAttributes.ReparsePoint) != 0) continue;
            yield return d;
        }
    }

    private void EnsureWatching()
    {
        var roots = (Roots ?? DefaultRoots)().Where(Directory.Exists).OrderBy(r => r, StringComparer.OrdinalIgnoreCase).ToList();
        var key = string.Join('|', roots);
        if (key == _watching) return;
        StopWatching();
        foreach (var root in roots)
        {
            try
            {
                var w = new FileSystemWatcher(root)
                {
                    IncludeSubdirectories = true, InternalBufferSize = 64 * 1024,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size
                };
                w.Created += (_, e) => Notice(e.FullPath);
                w.Changed += (_, e) => Notice(e.FullPath);
                w.Renamed += (_, e) => Notice(e.FullPath);
                w.Error += (_, e) => log.LogDebug("Urmărirea descărcărilor: {Message}", e.GetException().Message);
                w.EnableRaisingEvents = true;
                _watchers.Add(w);
            }
            catch (Exception ex) { log.LogDebug("Dosarul {Root} nu poate fi urmărit: {Message}", root, ex.Message); }
        }
        _watching = key;
        log.LogInformation("Fișierele descărcate sunt verificate ({Count} profiluri urmărite)", _watchers.Count);
    }

    private void StopWatching()
    {
        if (_watching is null) return;
        foreach (var w in _watchers) w.Dispose();
        _watchers.Clear();
        _watching = null;
        _due.Clear();
    }

    // ───────────────────────── Persistență ─────────────────────────

    private string StorePath => Path.Combine(DataDir, "downloads.json");

    private void Load()
    {
        _loaded = true;
        try
        {
            if (!File.Exists(StorePath)) return;
            foreach (var e in JsonSerializer.Deserialize<List<Entry>>(File.ReadAllText(StorePath)) ?? []) _tracked[e.Path] = e;
        }
        catch (Exception ex) { log.LogDebug("Lista descărcărilor urmărite nu a putut fi citită: {Message}", ex.Message); }
    }

    private void Save()
    {
        _dirty = false;
        try
        {
            var list = _tracked.Values.OrderByDescending(e => e.DownloadedAt).Take(5000).ToList();
            Directory.CreateDirectory(DataDir);
            File.WriteAllText(StorePath, JsonSerializer.Serialize(list));
        }
        catch (Exception ex) { log.LogDebug("Lista descărcărilor urmărite nu a putut fi salvată: {Message}", ex.Message); }
    }
}

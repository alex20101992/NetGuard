using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text.Json;

namespace NetGuard.Server.Detection;

public sealed record ThreatFeed(string Name, string Url, string Category, bool Block)
{
    public string Description { get; init; } = "";
    public string Homepage { get; init; } = "";
    public string Terms { get; init; } = "";
    public string Frequency { get; init; } = "";
    /// <summary>Sursă suplimentară cu detalii per IP (ex. familia de malware), opțională.</summary>
    public string? DetailsUrl { get; init; }
    public string Slug => string.Concat(Name.Where(char.IsLetterOrDigit)).ToLowerInvariant();
}

/// <summary>Detalii publicate de sursă pentru o intrare (IP sau rețea).</summary>
public sealed record ThreatEntryInfo
{
    public string? Malware { get; init; }
    public int? Port { get; init; }
    public string? Status { get; init; }
    public string? Hostname { get; init; }
    public string? FirstSeen { get; init; }
    public string? LastOnline { get; init; }
    public string? SblId { get; init; }
    public string? Rir { get; init; }
}

public sealed record FeedStatus(string Name, string Category, int Entries, DateTime? UpdatedAt, string? Error, bool Block);

public sealed record ThreatMatch(string Feed, string Category);

/// <summary>
/// Liste publice de IP-uri/rețele malițioase, descărcate periodic de server și păstrate în cache pe disc
/// (funcționează și după repornire fără internet). Agenții nu descarcă nimic – primesc doar regulile.
/// Feed-uri implicite (gratuite, fără cheie):
///  • abuse.ch Feodo Tracker – servere C2 de botnet active
///  • Spamhaus DROP – rețele deturnate/controlate de infractori
///  • Tor Project – noduri de ieșire Tor (doar detecție, nu blocare implicită)
/// </summary>
public sealed class ThreatIntelService(IHttpClientFactory http, IConfiguration config, IWebHostEnvironment env,
    ILogger<ThreatIntelService> log) : BackgroundService
{
    public static readonly ThreatFeed[] DefaultFeeds =
    [
        new("Feodo Tracker (abuse.ch)", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", "Server C2 de botnet", true)
        {
            Description = "Servere de comandă și control (C2) ale botnet-urilor bancare și de tip loader (Emotet, QakBot, Dridex, TrickBot, " +
                          "BazarLoader, IcedID, Pikabot etc.), urmărite de abuse.ch. O stație care contactează un astfel de server e foarte " +
                          "probabil infectată. Lista de blocare conține serverele C2 active recent.",
            Homepage = "https://feodotracker.abuse.ch/", Terms = "abuse.ch – gratuit, inclusiv pentru uz comercial (vezi termenii abuse.ch)",
            Frequency = "la fiecare 5 minute la sursă", DetailsUrl = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
        },
        new("Spamhaus DROP", "https://www.spamhaus.org/drop/drop_v4.json", "Rețea deturnată / infracțională", true)
        {
            Description = "„Don't Route Or Peer”: blocuri de adrese IP deturnate sau închiriate de operațiuni profesionale de spam și " +
                          "criminalitate informatică (inclusiv găzduire „bulletproof”). Spamhaus recomandă ca acest trafic să fie oprit complet. " +
                          "Fiecare rețea are un dosar SBL la Spamhaus.",
            Homepage = "https://www.spamhaus.org/blocklists/do-not-route-or-peer/", Terms = "Spamhaus – listă gratuită; condiții pe spamhaus.org",
            Frequency = "zilnic la sursă"
        },
        new("Tor exit nodes", "https://check.torproject.org/torbulkexitlist", "Nod de ieșire Tor", false)
        {
            Description = "Adresele publice ale nodurilor de ieșire din rețeaua de anonimizare Tor. Nu sunt malițioase în sine, dar trafic " +
                          "spre/dinspre ele poate însemna ocolirea politicilor (Tor Browser) sau atacuri anonimizate. Doar detecție, nu blocare.",
            Homepage = "https://metrics.torproject.org/", Terms = "Tor Project – date publice",
            Frequency = "la fiecare oră la sursă"
        },
    ];

    private sealed class FeedData
    {
        public HashSet<IPAddress> Ips { get; set; } = [];
        public List<IPNetwork> Networks { get; set; } = [];
        public DateTime? UpdatedAt { get; set; }
        public string? Error { get; set; }
        public Dictionary<string, ThreatEntryInfo> Details { get; set; } = new(StringComparer.Ordinal);
    }

    public static ThreatFeed? FeedBySlug(string slug) => DefaultFeeds.FirstOrDefault(f => f.Slug == slug);

    /// <summary>Intrările unei surse (IP-uri și rețele) cu detaliile publicate de sursă.</summary>
    public List<(string Value, bool IsNetwork, ThreatEntryInfo? Info)> Entries(ThreatFeed feed)
    {
        if (!_feeds.TryGetValue(feed.Name, out var d)) return [];
        return d.Ips.Select(i => (i.ToString(), false, d.Details.GetValueOrDefault(i.ToString())))
            .Concat(d.Networks.Select(n => (n.ToString(), true, d.Details.GetValueOrDefault(n.ToString()))))
            .ToList();
    }

    public DateTime? UpdatedAt(ThreatFeed feed) => _feeds.TryGetValue(feed.Name, out var d) ? d.UpdatedAt : null;

    private readonly ConcurrentDictionary<string, FeedData> _feeds = new();
    private readonly ConcurrentDictionary<IPAddress, ThreatMatch?> _cache = new();

    /// <summary>Se declanșează după fiecare actualizare (pentru re-publicarea politicilor cu blocare automată).</summary>
    public event Func<Task>? Updated;

    private string CacheDir => Path.Combine(env.ContentRootPath, "threatintel");

    public IReadOnlyList<FeedStatus> Status() => DefaultFeeds.Select(f =>
    {
        var d = _feeds.GetValueOrDefault(f.Name);
        return new FeedStatus(f.Name, f.Category, (d?.Ips.Count ?? 0) + (d?.Networks.Count ?? 0), d?.UpdatedAt, d?.Error, f.Block);
    }).ToList();

    public ThreatMatch? Match(IPAddress ip)
    {
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        if (!IsPublic(ip)) return null;
        return _cache.GetOrAdd(ip, a =>
        {
            foreach (var f in DefaultFeeds)
            {
                if (!_feeds.TryGetValue(f.Name, out var d)) continue;
                if (d.Ips.Contains(a) || d.Networks.Any(n => n.Contains(a))) return new ThreatMatch(f.Name, f.Category);
            }
            return null;
        });
    }

    /// <summary>IP-urile/rețelele de blocat automat (doar feed-urile marcate Block).</summary>
    public List<string> GetBlockList() => DefaultFeeds.Where(f => f.Block)
        .SelectMany(f => _feeds.TryGetValue(f.Name, out var d)
            ? d.Ips.Select(i => i.ToString()).Concat(d.Networks.Select(n => n.ToString()))
            : [])
        .Distinct().Order().ToList();

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        if (!config.GetValue("NetGuard:ThreatIntel:Enabled", true)) return;
        LoadCache();
        var hours = config.GetValue("NetGuard:ThreatIntel:RefreshHours", 12);
        while (!ct.IsCancellationRequested)
        {
            await RefreshAsync(ct);
            await Task.Delay(TimeSpan.FromHours(hours), ct);
        }
    }

    public async Task RefreshAsync(CancellationToken ct = default)
    {
        var client = http.CreateClient("threatintel");
        foreach (var feed in DefaultFeeds)
        {
            var data = _feeds.GetOrAdd(feed.Name, _ => new FeedData());
            try
            {
                var text = await client.GetStringAsync(feed.Url, ct);
                var parsed = Parse(text);
                if (parsed.Ips.Count + parsed.Networks.Count == 0) throw new InvalidDataException("Feed gol sau format necunoscut");
                parsed.UpdatedAt = DateTime.UtcNow;
                Directory.CreateDirectory(CacheDir);
                if (feed.DetailsUrl is not null)
                {
                    try
                    {
                        var json = await client.GetStringAsync(feed.DetailsUrl, ct);
                        foreach (var kv in ParseDetails(json)) parsed.Details[kv.Key] = kv.Value;
                        await File.WriteAllTextAsync(Path.Combine(CacheDir, Slug(feed.Name) + "-details.json"), json, ct);
                    }
                    catch (Exception ex) when (!ct.IsCancellationRequested)
                    {
                        log.LogInformation("Threat intel: detaliile {Feed} nu au putut fi descărcate: {Error}", feed.Name, ex.Message);
                        foreach (var kv in data.Details) parsed.Details.TryAdd(kv.Key, kv.Value);
                    }
                }
                _feeds[feed.Name] = parsed;
                await File.WriteAllTextAsync(Path.Combine(CacheDir, Slug(feed.Name) + ".txt"), text, ct);
                log.LogInformation("Threat intel: {Feed} actualizat ({Count} intrări)", feed.Name, parsed.Ips.Count + parsed.Networks.Count);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                data.Error = ex.Message;
                log.LogWarning("Threat intel: {Feed} nu a putut fi descărcat: {Error}", feed.Name, ex.Message);
            }
        }
        _cache.Clear();
        if (Updated is not null) await Updated.Invoke();
    }

    private void LoadCache()
    {
        foreach (var feed in DefaultFeeds)
        {
            var path = Path.Combine(CacheDir, Slug(feed.Name) + ".txt");
            if (!File.Exists(path)) continue;
            try
            {
                var d = Parse(File.ReadAllText(path));
                d.UpdatedAt = File.GetLastWriteTimeUtc(path);
                var details = Path.Combine(CacheDir, Slug(feed.Name) + "-details.json");
                if (File.Exists(details))
                    foreach (var kv in ParseDetails(File.ReadAllText(details))) d.Details[kv.Key] = kv.Value;
                _feeds[feed.Name] = d;
            }
            catch (Exception ex) { log.LogWarning(ex, "Cache threat intel corupt: {Path}", path); }
        }
    }

    /// <summary>Acceptă: un IP/CIDR pe linie, comentarii (#, ;), linii "CIDR ; SBL…" și JSON-lines Spamhaus.</summary>
    private static FeedData Parse(string text)
    {
        var d = new FeedData();
        foreach (var raw in text.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] is '#' or ';') continue;
            string token;
            if (line[0] == '{')
            {
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    if (!doc.RootElement.TryGetProperty("cidr", out var c)) continue;
                    token = c.GetString() ?? "";
                    var sbl = doc.RootElement.TryGetProperty("sblid", out var sb) ? sb.GetString() : null;
                    var rir = doc.RootElement.TryGetProperty("rir", out var rr) ? rr.GetString() : null;
                    if (sbl is not null || rir is not null) d.Details[token] = new ThreatEntryInfo { SblId = sbl, Rir = rir?.ToUpperInvariant() };
                }
                catch { continue; }
            }
            else token = line.Split([';', ' ', '\t', ','], 2)[0].Trim();

            if (token.Contains('/') && IPNetwork.TryParse(token, out var net)) d.Networks.Add(net);
            else if (IPAddress.TryParse(token, out var ip)) d.Ips.Add(ip);
        }
        return d;
    }

    /// <summary>JSON-ul Feodo Tracker: ip_address, port, status, hostname, first_seen, last_online, malware.</summary>
    private static Dictionary<string, ThreatEntryInfo> ParseDetails(string json)
    {
        var result = new Dictionary<string, ThreatEntryInfo>(StringComparer.Ordinal);
        using var doc = JsonDocument.Parse(json);
        if (doc.RootElement.ValueKind != JsonValueKind.Array) return result;
        foreach (var e in doc.RootElement.EnumerateArray())
        {
            string? S(string k) => e.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
            var ip = S("ip_address");
            if (ip is null) continue;
            result[ip] = new ThreatEntryInfo
            {
                Malware = S("malware"), Status = S("status"), Hostname = S("hostname"), FirstSeen = S("first_seen"), LastOnline = S("last_online"),
                Port = e.TryGetProperty("port", out var p) && p.ValueKind == JsonValueKind.Number ? p.GetInt32() : null
            };
        }
        return result;
    }

    public static bool IsPublic(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return false;
        if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            return !(ip.IsIPv6LinkLocal || ip.IsIPv6SiteLocal || ip.IsIPv6Multicast || ip.IsIPv6UniqueLocal);
        var b = ip.GetAddressBytes();
        return !(b[0] == 10 || b[0] == 0 || b[0] >= 224 ||
                 (b[0] == 172 && b[1] >= 16 && b[1] <= 31) ||
                 (b[0] == 192 && b[1] == 168) ||
                 (b[0] == 169 && b[1] == 254) ||
                 (b[0] == 100 && b[1] >= 64 && b[1] <= 127));
    }

    private static string Slug(string s) => string.Concat(s.Where(char.IsLetterOrDigit)).ToLowerInvariant();
}

using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Services;
using NetGuard.Shared;

namespace NetGuard.Server.Detection;

public sealed class VirusTotalSettings
{
    public bool Enabled { get; set; }
    /// <summary>Cheia API (criptată cu Data Protection în baza de date; mascată în dashboard).</summary>
    public string ApiKey { get; set; } = "";
    /// <summary>true = agenții verifică înainte de deschidere și blochează; false = doar verificare în fundal + alertă.</summary>
    public bool BlockBeforeOpen { get; set; } = true;
    /// <summary>Numărul minim de motoare antivirus care trebuie să marcheze site-ul ca periculos.</summary>
    public int MinDetections { get; set; } = 2;
    /// <summary>Limitele contului (gratuit: 4 cereri/minut, 500/zi).</summary>
    public int PerMinute { get; set; } = 4;
    public int PerDay { get; set; } = 500;
    public int TimeoutMs { get; set; } = 3000;

    // ── Verificarea linkului complet (extensia de browser + linkurile deschise din programe)
    public bool UrlCheck { get; set; } = true;
    /// <summary>Linkurile necunoscute VirusTotal sunt trimise la scanare (altfel doar căutare după hash, linkul nu pleacă).</summary>
    public bool SubmitUnknownUrls { get; set; } = true;
    public int UrlWaitSeconds { get; set; } = 45;
    public bool UrlFailClosed { get; set; }
    public bool ForceInstallExtension { get; set; }
    public string ExtensionId { get; set; } = UrlTools.DefaultExtensionId;
    public string ExtensionUpdateUrl { get; set; } = UrlTools.StoreUpdateUrl;
    /// <summary>Descărcările de pe linkuri / site-uri periculoase sunt oprite sau puse imediat în carantină.</summary>
    public bool BlockDownloads { get; set; } = true;
    /// <summary>Fișierele descărcate detectate ulterior ca periculoase (sursa sau fișierul) sunt mutate în carantină.</summary>
    public bool RemoveDownloads { get; set; }
    public int DownloadWatchDays { get; set; } = 7;
    /// <summary>„all” = orice link nou; „listed” = doar linkurile deschise din UrlSourceSites (ex. e-mail web).</summary>
    public string UrlSourceMode { get; set; } = UrlTools.SourceAll;
    public List<string> UrlSourceSites { get; set; } = [];
    /// <summary>Verifică și linkurile deschise din programe (Outlook, Word, PDF, Telegram…).</summary>
    public bool UrlCheckLaunch { get; set; } = true;
}

/// <summary>
/// Reputația site-urilor prin VirusTotal (API v3). Verifică domeniul de bază (sau subdomeniul, pe platformele de găzduire
/// partajată), păstrează verdictul în baza de date pentru toată organizația și respectă limitele contului: ce nu se poate
/// verifica imediat intră într-o coadă procesată în fundal. Site-urile periculoase devin alertă și sunt blocate pe toate
/// stațiile (lista ThreatDomains din politica semnată).
/// </summary>
public sealed class VirusTotalService(IServiceScopeFactory scopes, IHttpClientFactory http, IDataProtectionProvider dp,
    IConfiguration config, ILogger<VirusTotalService> log) : BackgroundService
{
    public const string SettingsKey = "VirusTotal";
    internal readonly string ApiBase = config["NetGuard:VirusTotal:ApiBase"] ?? "https://www.virustotal.com/api/v3/";
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly IDataProtector _protector = dp.CreateProtector("NetGuard.VirusTotal.v1");

    private VirusTotalSettings _settings = new();
    private readonly ConcurrentDictionary<string, DomainVerdict> _cache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Task<DomainVerdict>> _inflight = new(StringComparer.Ordinal);
    private readonly Channel<(string Domain, Guid? AgentId)> _queue = Channel.CreateBounded<(string, Guid?)>(
        new BoundedChannelOptions(20_000) { FullMode = BoundedChannelFullMode.DropOldest });
    private readonly ConcurrentDictionary<string, byte> _queued = new(StringComparer.Ordinal);
    private readonly Channel<(string Sha256, Guid AgentId, string Path)> _files = Channel.CreateBounded<(string, Guid, string)>(
        new BoundedChannelOptions(20_000) { FullMode = BoundedChannelFullMode.DropOldest });
    private readonly ConcurrentDictionary<string, DateTime> _filesSeen = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock _quotaLock = new();
    private readonly Queue<DateTime> _minute = new();
    private int _today;
    private DateOnly _day = DateOnly.FromDateTime(DateTime.UtcNow);
    private DateTime _backoffUntil = DateTime.MinValue;

    /// <summary>Apelat când lista de site-uri periculoase se schimbă (politica trebuie republicată).</summary>
    public event Func<Task>? ThreatsChanged;

    public VirusTotalSettings Settings => _settings;
    public bool Active => _settings.Enabled && _settings.ApiKey.Length > 0;
    public int UsedToday { get { lock (_quotaLock) { RollDay(); return _today; } } }
    public int QueueLength => _queued.Count + _files.Reader.Count;

    // Domenii foarte răspândite: verificarea lor ar consuma cota fără folos
    internal static readonly HashSet<string> WellKnown = new(StringComparer.Ordinal)
    {
        "google.com", "googleapis.com", "gstatic.com", "google.ro", "google.md", "youtube.com", "ytimg.com", "ggpht.com", "gvt1.com", "gvt2.com",
        "doubleclick.net", "googlesyndication.com", "googletagmanager.com", "google-analytics.com", "googlevideo.com", "recaptcha.net",
        "microsoft.com", "microsoftonline.com", "windows.com", "windowsupdate.com", "live.com", "office.com", "office.net", "office365.com",
        "outlook.com", "bing.com", "msn.com", "skype.com", "msedge.net", "msftconnecttest.com", "msftncsi.com", "microsoftedge.com",
        "aka.ms", "visualstudio.com", "xboxlive.com", "onenote.com", "sharepointonline.com", "azure.com", "gfx.ms", "s-microsoft.com",
        "apple.com", "icloud.com", "mzstatic.com", "amazon.com", "media-amazon.com", "cloudflare.com", "cloudflare-dns.com",
        "akamai.net", "akamaiedge.net", "akamaized.net", "akamaihd.net", "edgekey.net", "edgesuite.net", "fastly.net", "cloudfront.net",
        "facebook.com", "fbcdn.net", "facebook.net", "instagram.com", "cdninstagram.com", "whatsapp.com", "whatsapp.net",
        "twitter.com", "x.com", "twimg.com", "linkedin.com", "licdn.com", "github.com", "mozilla.org", "mozilla.net", "firefox.com",
        "wikipedia.org", "wikimedia.org", "yandex.ru", "yandex.net", "mail.ru", "vk.com", "telegram.org", "zoom.us", "adobe.com",
        "digicert.com", "letsencrypt.org", "lencr.org", "globalsign.com", "sectigo.com", "usertrust.com", "verisign.com", "pki.goog",
        "gov.ro", "gov.md", "999.md", "netguard.local"
    };

    // ───────────────────────── Setări ─────────────────────────

    public async Task LoadAsync()
    {
        using var scope = scopes.CreateScope();
        var raw = await scope.ServiceProvider.GetRequiredService<SettingsStore>().GetAsync(SettingsKey);
        if (string.IsNullOrEmpty(raw)) return;
        try
        {
            var s = JsonSerializer.Deserialize<VirusTotalSettings>(raw, Json) ?? new();
            if (s.ApiKey.Length > 0) s.ApiKey = _protector.Unprotect(s.ApiKey);
            _settings = s;
        }
        catch (Exception ex) { log.LogError(ex, "Setările VirusTotal nu au putut fi citite"); }
    }

    /// <summary>Salvează setările; o cheie goală sau mascată păstrează cheia existentă.</summary>
    public async Task<string?> SaveAsync(VirusTotalSettings s)
    {
        if (s.MinDetections is < 1 or > 20) return "Pragul de detecții trebuie să fie între 1 și 20";
        if (s.PerMinute is < 1 or > 1000 || s.PerDay is < 1 or > 1_000_000) return "Limite invalide";
        if (s.TimeoutMs is < 500 or > 10_000) return "Timpul de așteptare trebuie să fie între 500 și 10000 ms";
        if (s.UrlSourceMode is not (UrlTools.SourceAll or UrlTools.SourceListed)) return "Mod de verificare a linkurilor necunoscut";
        var badSite = (s.UrlSourceSites ?? []).FirstOrDefault(x => !string.IsNullOrWhiteSpace(x) && UrlTools.NormalizeSite(x) is null);
        if (badSite is not null) return $"Site invalid în lista surselor: {badSite}";
        s.UrlSourceSites = (s.UrlSourceSites ?? []).Select(UrlTools.NormalizeSite).OfType<string>().Distinct().ToList();
        if (s.UrlSourceSites.Count > 200) return "Lista surselor are cel mult 200 de site-uri";
        if (s.UrlCheck && s.UrlSourceMode == UrlTools.SourceListed && s.UrlSourceSites.Count == 0)
            return "Adaugă cel puțin un site sursă (ex. gmail.com) sau alege „toate linkurile”";
        if (s.DownloadWatchDays is < 1 or > 30) return "Urmărirea fișierelor descărcate: între 1 și 30 de zile";
        if (s.UrlWaitSeconds is < 5 or > 120) return "Așteptarea pentru verificarea linkurilor trebuie să fie între 5 și 120 de secunde";
        s.ExtensionId = (s.ExtensionId ?? "").Trim().ToLowerInvariant();
        if (s.ExtensionId.Length == 0) s.ExtensionId = UrlTools.DefaultExtensionId;
        if (s.ExtensionId.Length != 32 || s.ExtensionId.Any(c => c is < 'a' or > 'p')) return "ID-ul extensiei are 32 de litere între a și p";
        s.ExtensionUpdateUrl = string.IsNullOrWhiteSpace(s.ExtensionUpdateUrl) ? UrlTools.StoreUpdateUrl : s.ExtensionUpdateUrl.Trim();
        if (!Uri.TryCreate(s.ExtensionUpdateUrl, UriKind.Absolute, out var upd) || upd.Scheme != "https") return "Adresa de actualizare a extensiei trebuie să fie https://…";
        var key = string.IsNullOrWhiteSpace(s.ApiKey) || s.ApiKey.Contains('•') ? _settings.ApiKey : s.ApiKey.Trim();
        if (key.Length > 0 && (key.Length != 64 || !key.All(Uri.IsHexDigit))) return "Cheia API VirusTotal are 64 de caractere hexazecimale";
        if (s.Enabled && key.Length == 0) return "Introdu cheia API VirusTotal";
        var saved = new VirusTotalSettings
        {
            Enabled = s.Enabled, ApiKey = key, BlockBeforeOpen = s.BlockBeforeOpen, MinDetections = s.MinDetections,
            PerMinute = s.PerMinute, PerDay = s.PerDay, TimeoutMs = s.TimeoutMs,
            UrlCheck = s.UrlCheck, SubmitUnknownUrls = s.SubmitUnknownUrls, UrlWaitSeconds = s.UrlWaitSeconds, UrlFailClosed = s.UrlFailClosed,
            ForceInstallExtension = s.ForceInstallExtension, ExtensionId = s.ExtensionId, ExtensionUpdateUrl = s.ExtensionUpdateUrl,
            BlockDownloads = s.BlockDownloads, RemoveDownloads = s.RemoveDownloads, DownloadWatchDays = s.DownloadWatchDays,
            UrlSourceMode = s.UrlSourceMode, UrlSourceSites = s.UrlSourceSites, UrlCheckLaunch = s.UrlCheckLaunch
        };
        using var scope = scopes.CreateScope();
        var copy = JsonSerializer.Deserialize<VirusTotalSettings>(JsonSerializer.Serialize(saved, Json), Json)!;
        copy.ApiKey = key.Length == 0 ? "" : _protector.Protect(key);
        await scope.ServiceProvider.GetRequiredService<SettingsStore>().SetAsync(SettingsKey, JsonSerializer.Serialize(copy, Json));
        _settings = saved;
        return null;
    }

    public object Masked() => new
    {
        _settings.Enabled, apiKey = _settings.ApiKey.Length == 0 ? "" : "••••••••" + _settings.ApiKey[^4..], _settings.BlockBeforeOpen,
        _settings.MinDetections, _settings.PerMinute, _settings.PerDay, _settings.TimeoutMs,
        _settings.UrlCheck, _settings.SubmitUnknownUrls, _settings.UrlWaitSeconds, _settings.UrlFailClosed,
        _settings.ForceInstallExtension, _settings.ExtensionId, _settings.ExtensionUpdateUrl, defaultExtensionId = UrlTools.DefaultExtensionId,
        _settings.BlockDownloads, _settings.RemoveDownloads, _settings.DownloadWatchDays,
        _settings.UrlSourceMode, _settings.UrlSourceSites, _settings.UrlCheckLaunch,
        sourceAliases = UrlTools.SourceAliases
    };

    // ───────────────────────── Verdict pentru agenți ─────────────────────────

    /// <summary>
    /// Verdictul pentru un nume: din cache / bază, sau (dacă mai e cotă) direct de la VirusTotal. Altfel „unknown”
    /// (agentul lasă site-ul să se deschidă) și numele intră în coada de verificare în fundal.
    /// </summary>
    public async Task<DomainVerdict> CheckAsync(string name, Guid? agentId, CancellationToken ct)
    {
        if (!Active) return new(name, DomainVerdict.Disabled, 0, 0, true);
        name = name.Trim().TrimEnd('.').ToLowerInvariant();
        if (DomainUtil.IsInternal(name) || !RuleValidator.IsValidDomain(name)) return new(name, DomainVerdict.Clean, 0, 0, true);
        var domain = DomainUtil.BaseDomain(name);
        if (WellKnown.Contains(domain)) return new(domain, DomainVerdict.Clean, 0, 0, true);
        if (await CachedAsync(domain) is { } cached) return cached;
        if (!TryTakeQuota())
        {
            Enqueue(domain, agentId);
            return new(domain, DomainVerdict.Unknown, 0, 0, false);
        }
        // O singură cerere VirusTotal per domeniu, chiar dacă mai multe stații întreabă simultan
        var task = _inflight.GetOrAdd(domain, d => QueryAndStoreAsync(d, agentId));
        try { return await task.WaitAsync(ct); }
        finally { if (task.IsCompleted) _inflight.TryRemove(domain, out _); }
    }

    /// <summary>Domeniile din telemetria DNS (mod „doar alertă” sau site-uri deschise înainte de verdict).</summary>
    public void Observe(string name, Guid agentId)
    {
        if (!Active) return;
        name = name.Trim().TrimEnd('.').ToLowerInvariant();
        if (DomainUtil.IsInternal(name) || !RuleValidator.IsValidDomain(name)) return;
        var domain = DomainUtil.BaseDomain(name);
        if (WellKnown.Contains(domain) || _cache.ContainsKey(domain)) return;
        Enqueue(domain, agentId);
    }

    private void Enqueue(string domain, Guid? agentId)
    {
        if (_queued.TryAdd(domain, 0)) _queue.Writer.TryWrite((domain, agentId));
    }

    internal async Task<DomainVerdict?> CachedAsync(string domain)
    {
        if (_cache.TryGetValue(domain, out var v)) return v with { Cached = true };
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
        var rec = await db.DomainReputations.AsNoTracking().FirstOrDefaultAsync(r => r.Domain == domain);
        if (rec is null || DateTime.UtcNow - rec.CheckedAt > Ttl(rec.Verdict)) return null;
        var verdict = new DomainVerdict(domain, rec.Verdict, rec.Malicious, rec.Total, true);
        _cache[domain] = verdict;
        return verdict;
    }

    private static TimeSpan Ttl(string verdict) => verdict switch
    {
        DomainVerdict.Clean => TimeSpan.FromDays(7),
        DomainVerdict.Unknown => TimeSpan.FromDays(1),
        _ => TimeSpan.FromDays(2) // periculos / suspect: re-verificat (site-urile curățate ies din listă)
    };

    private async Task<DomainVerdict> QueryAndStoreAsync(string domain, Guid? agentId)
    {
        try
        {
            var r = await QueryDomainAsync(domain, CancellationToken.None);
            if (r is null) return new(domain, DomainVerdict.Unknown, 0, 0, false); // limită atinsă / eroare: încercăm mai târziu
            await StoreAsync(r, agentId);
            return new(domain, r.Verdict, r.Malicious, r.Total, false);
        }
        catch (Exception ex)
        {
            log.LogWarning("VirusTotal: {Domain}: {Message}", domain, ex.Message);
            Enqueue(domain, agentId);
            return new(domain, DomainVerdict.Unknown, 0, 0, false);
        }
    }

    private sealed record VtResult(string Domain, string Verdict, int Malicious, int Suspicious, int Harmless, int Undetected, int Total,
        int Reputation, string? Categories);

    private async Task<VtResult?> QueryDomainAsync(string domain, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, ApiBase + "domains/" + Uri.EscapeDataString(domain));
        req.Headers.Add("x-apikey", _settings.ApiKey);
        using var res = await http.CreateClient("virustotal").SendAsync(req, ct);
        if (res.StatusCode == HttpStatusCode.NotFound)
            return new VtResult(domain, DomainVerdict.Unknown, 0, 0, 0, 0, 0, 0, null); // VirusTotal nu cunoaște domeniul
        if (res.StatusCode == (HttpStatusCode)429)
        {
            Backoff();
            log.LogInformation("VirusTotal: limita contului atinsă; reiau peste un minut");
            return null;
        }
        if (res.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
            throw new InvalidOperationException("cheia API VirusTotal e invalidă sau nu are drepturi");
        res.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
        var attr = doc.RootElement.GetProperty("data").GetProperty("attributes");
        var stats = attr.GetProperty("last_analysis_stats");
        int S(string k) => stats.TryGetProperty(k, out var e) ? e.GetInt32() : 0;
        int mal = S("malicious"), sus = S("suspicious"), harm = S("harmless"), und = S("undetected");
        var total = mal + sus + harm + und + S("timeout");
        var reputation = attr.TryGetProperty("reputation", out var rep) ? rep.GetInt32() : 0;
        string? categories = null;
        if (attr.TryGetProperty("categories", out var cats) && cats.ValueKind == JsonValueKind.Object)
            categories = string.Join(", ", cats.EnumerateObject().Select(c => c.Value.GetString()).Where(c => c is not null).Distinct().Take(4));
        var verdict = mal >= _settings.MinDetections ? DomainVerdict.Malicious_
            : mal > 0 || sus >= 2 ? DomainVerdict.Suspicious : DomainVerdict.Clean;
        return new VtResult(domain, verdict, mal, sus, harm, und, total, reputation, categories);
    }

    private async Task StoreAsync(VtResult r, Guid? agentId)
    {
        _cache[r.Domain] = new DomainVerdict(r.Domain, r.Verdict, r.Malicious, r.Total, true);
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
        var rec = await db.DomainReputations.FirstOrDefaultAsync(x => x.Domain == r.Domain);
        var wasMalicious = rec?.Verdict == DomainVerdict.Malicious_;
        if (rec is null) db.DomainReputations.Add(rec = new DomainReputation { Domain = r.Domain, FirstSeen = DateTime.UtcNow, FirstAgentId = agentId });
        rec.Verdict = r.Verdict; rec.Malicious = r.Malicious; rec.Suspicious = r.Suspicious; rec.Harmless = r.Harmless;
        rec.Undetected = r.Undetected; rec.Total = r.Total; rec.Reputation = r.Reputation; rec.Categories = r.Categories;
        rec.CheckedAt = DateTime.UtcNow;
        await db.SaveChangesAsync();

        if (r.Verdict == DomainVerdict.Malicious_ && !wasMalicious)
        {
            var agent = agentId is { } id ? await db.Agents.AsNoTracking().FirstOrDefaultAsync(a => a.Id == id) : null;
            await scope.ServiceProvider.GetRequiredService<AlertService>().RaiseAsync([new AlertCandidate(agentId, agent?.Hostname ?? "",
                AlertSeverity.High, "virustotal-malicious", $"Site periculos (VirusTotal): {r.Domain}",
                $"{r.Malicious} din {r.Total} motoare de securitate au marcat {r.Domain} ca periculos" +
                (r.Categories is null ? "" : $" (categorii: {r.Categories})") +
                (_settings.BlockBeforeOpen ? ". Site-ul e blocat acum pe toate stațiile." : ". Mod „doar alertă”: site-ul nu e blocat.") +
                (agent is null ? "" : $" Accesat de pe {agent.Hostname}."),
                RemoteAddress: r.Domain, DedupKey: $"vt|{r.Domain}")]);
        }
        if ((r.Verdict == DomainVerdict.Malicious_) != wasMalicious && ThreatsChanged is not null) await ThreatsChanged.Invoke();
    }

    /// <summary>Uită verdictul (ex. fals pozitiv deblocat sau re-verificare manuală).</summary>
    public async Task ForgetAsync(string domain)
    {
        _cache.TryRemove(domain, out _);
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
        var n = await db.DomainReputations.Where(r => r.Domain == domain).ExecuteDeleteAsync();
        if (n > 0 && ThreatsChanged is not null) await ThreatsChanged.Invoke();
    }

    /// <summary>Lista pentru politica agenților: site-uri periculoase verificate în ultimele 30 de zile.</summary>
    public async Task<List<ThreatDomain>> ThreatDomainsAsync(NetGuardDb db)
    {
        if (!Active || !_settings.BlockBeforeOpen) return [];
        var since = DateTime.UtcNow.AddDays(-30);
        return await db.DomainReputations.AsNoTracking()
            .Where(r => r.Verdict == DomainVerdict.Malicious_ && r.CheckedAt >= since)
            .OrderBy(r => r.Domain).Take(20_000)
            .Select(r => new ThreatDomain(r.Domain, r.Malicious, r.Total)).ToListAsync();
    }

    // ───────────────────────── Cota contului ─────────────────────────

    private void RollDay()
    {
        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        if (today != _day) { _day = today; _today = 0; }
    }

    /// <summary>Cerere făcută în afara cozii (test cheie, verificare manuală): o numărăm în cotă.</summary>
    internal void RecordUsage()
    {
        lock (_quotaLock)
        {
            RollDay();
            _minute.Enqueue(DateTime.UtcNow);
            _today++;
        }
    }

    internal void Backoff() => _backoffUntil = DateTime.UtcNow.AddMinutes(1);

    internal bool TryTakeQuota()
    {
        lock (_quotaLock)
        {
            RollDay();
            var now = DateTime.UtcNow;
            if (now < _backoffUntil || _today >= _settings.PerDay) return false;
            while (_minute.Count > 0 && now - _minute.Peek() > TimeSpan.FromMinutes(1)) _minute.Dequeue();
            if (_minute.Count >= _settings.PerMinute) return false;
            _minute.Enqueue(now);
            _today++;
            return true;
        }
    }

    // ───────────────────────── Fișiere (SHA-256) ─────────────────────────

    /// <summary>
    /// Executabil văzut pe o stație: dacă nu are semnătură validă, hash-ul intră în verificarea VirusTotal din fundal
    /// (programele semnate valid sunt rareori malware, iar cota contului gratuit e mică).
    /// </summary>
    public void ObserveFile(string? sha256, string signature, Guid agentId, string path)
    {
        if (!Active || sha256 is not { Length: 64 } || signature == "Valid") return;
        var now = DateTime.UtcNow;
        if (_filesSeen.TryGetValue(sha256, out var seen) && now - seen < TimeSpan.FromHours(12)) return;
        _filesSeen[sha256] = now;
        if (_filesSeen.Count > 100_000) _filesSeen.Clear();
        _files.Writer.TryWrite((sha256.ToUpperInvariant(), agentId, path));
    }

    /// <summary>Fișier descărcat: verificat după amprentă indiferent de semnătură (documente, arhive, scripturi).</summary>
    public void ObserveDownload(string sha256, Guid agentId, string path)
    {
        if (!Active || sha256 is not { Length: 64 }) return;
        var now = DateTime.UtcNow;
        if (_filesSeen.TryGetValue(sha256, out var seen) && now - seen < TimeSpan.FromHours(12)) return;
        _filesSeen[sha256] = now;
        _files.Writer.TryWrite((sha256.ToUpperInvariant(), agentId, path));
    }

    private static TimeSpan FileTtl(string verdict) => verdict == DomainVerdict.Clean ? TimeSpan.FromDays(30) : TimeSpan.FromDays(7);

    private async Task ProcessFileAsync((string Sha256, Guid AgentId, string Path) item, CancellationToken ct)
    {
        using (var scope = scopes.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
            var rec = await db.FileReputations.AsNoTracking().FirstOrDefaultAsync(f => f.Sha256 == item.Sha256, ct);
            if (rec is not null && DateTime.UtcNow - rec.CheckedAt < FileTtl(rec.Verdict)) return;
        }
        while (!TryTakeQuota()) await Task.Delay(TimeSpan.FromSeconds(5), ct);
        if (!Active) return;
        using var req = new HttpRequestMessage(HttpMethod.Get, ApiBase + "files/" + item.Sha256);
        req.Headers.Add("x-apikey", _settings.ApiKey);
        using var res = await http.CreateClient("virustotal").SendAsync(req, ct);
        string verdict; int mal = 0, sus = 0, total = 0; string? label = null;
        if (res.StatusCode == HttpStatusCode.NotFound) verdict = DomainVerdict.Unknown;
        else if (res.StatusCode == (HttpStatusCode)429)
        {
            _backoffUntil = DateTime.UtcNow.AddMinutes(1);
            _filesSeen.TryRemove(item.Sha256, out _);
            _files.Writer.TryWrite(item);
            return;
        }
        else
        {
            res.EnsureSuccessStatusCode();
            using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
            var attr = doc.RootElement.GetProperty("data").GetProperty("attributes");
            var stats = attr.GetProperty("last_analysis_stats");
            int S(string k) => stats.TryGetProperty(k, out var e) ? e.GetInt32() : 0;
            mal = S("malicious"); sus = S("suspicious");
            total = mal + sus + S("harmless") + S("undetected") + S("timeout") + S("type-unsupported");
            if (attr.TryGetProperty("popular_threat_classification", out var ptc) && ptc.TryGetProperty("suggested_threat_label", out var l))
                label = l.GetString();
            else if (attr.TryGetProperty("meaningful_name", out var mn)) label = mn.GetString();
            verdict = mal >= _settings.MinDetections ? DomainVerdict.Malicious_ : mal > 0 || sus >= 2 ? DomainVerdict.Suspicious : DomainVerdict.Clean;
        }
        await StoreFileAsync(item, verdict, mal, sus, total, label);
    }

    private async Task StoreFileAsync((string Sha256, Guid AgentId, string Path) item, string verdict, int mal, int sus, int total, string? label)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
        var rec = await db.FileReputations.FirstOrDefaultAsync(f => f.Sha256 == item.Sha256);
        var wasMalicious = rec?.Verdict == DomainVerdict.Malicious_;
        if (rec is null)
            db.FileReputations.Add(rec = new FileReputation { Sha256 = item.Sha256, FirstSeen = DateTime.UtcNow, FirstAgentId = item.AgentId, FirstPath = item.Path.Length > 1024 ? item.Path[..1024] : item.Path });
        rec.Verdict = verdict; rec.Malicious = mal; rec.Suspicious = sus; rec.Total = total;
        rec.Label = label is { Length: > 200 } ? label[..200] : label;
        rec.CheckedAt = DateTime.UtcNow;
        await db.SaveChangesAsync();
        if (verdict != DomainVerdict.Malicious_ || wasMalicious) return;

        // Toate stațiile pe care a fost văzut fișierul
        var seen = await db.Applications.AsNoTracking().Where(a => a.Sha256 == item.Sha256)
            .Select(a => new { a.AgentId, a.Path }).Take(50).ToListAsync();
        if (seen.Count == 0) seen.Add(new { item.AgentId, item.Path });
        var hosts = await db.Agents.AsNoTracking().ToDictionaryAsync(a => a.Id, a => a.Hostname);
        var name = System.IO.Path.GetFileName(item.Path);
        await scope.ServiceProvider.GetRequiredService<AlertService>().RaiseAsync(seen.GroupBy(s => s.AgentId).Select(g => new AlertCandidate(
            g.Key, hosts.GetValueOrDefault(g.Key) ?? "", AlertSeverity.Critical, "file-malicious",
            $"Program periculos (VirusTotal): {name}",
            $"{mal} din {total} motoare antivirus au marcat fișierul ca periculos" + (label is null ? "" : $" ({label})") +
            $".\nExecutabile: {string.Join(", ", g.Select(x => x.Path).Distinct())}\nSHA-256: {item.Sha256}" +
            "\nRecomandare: izolează stația, blochează pornirea programului și scanează calculatorul.",
            name, DedupKey: $"vtfile|{item.Sha256}|{g.Key}", Mitre: "T1204.002 User Execution: Malicious File")).ToList());
    }

    // ───────────────────────── Coada din fundal ─────────────────────────

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await LoadAsync();
        while (!ct.IsCancellationRequested)
        {
            (string Domain, Guid? AgentId) item;
            try
            {
                if (!_queue.Reader.TryRead(out item))
                {
                    // Domeniile au prioritate (verificarea înainte de deschidere); apoi fișierele
                    if (_files.Reader.TryRead(out var file))
                    {
                        try { if (Active) await ProcessFileAsync(file, ct); }
                        catch (OperationCanceledException) { break; }
                        catch (Exception ex) { log.LogWarning("VirusTotal (fișier): {Sha}: {Message}", file.Sha256, ex.Message); }
                        continue;
                    }
                    await Task.WhenAny(_queue.Reader.WaitToReadAsync(ct).AsTask(), _files.Reader.WaitToReadAsync(ct).AsTask());
                    continue;
                }
            }
            catch (OperationCanceledException) { break; }
            try
            {
                if (!Active || await CachedAsync(item.Domain) is not null) continue;
                while (!TryTakeQuota()) await Task.Delay(TimeSpan.FromSeconds(5), ct);
                if (!Active) continue;
                var r = await QueryDomainAsync(item.Domain, ct);
                if (r is null) { _queue.Writer.TryWrite(item); continue; }
                await StoreAsync(r, item.AgentId);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { log.LogWarning("VirusTotal (coadă): {Domain}: {Message}", item.Domain, ex.Message); }
            finally { _queued.TryRemove(item.Domain, out _); }
        }
    }

    // ───────────────────────── Verificarea manuală a unui link ─────────────────────────

    public sealed record UrlScan(string Url, string Status, int Malicious, int Suspicious, int Harmless, int Undetected, int Total,
        string Permalink, string? Title, string? FinalUrl, List<string> Engines);

    /// <summary>Raportul VirusTotal pentru un URL; dacă nu există, îl trimite la scanare și așteaptă rezultatul (max. ~40 s).</summary>
    public async Task<UrlScan> ScanUrlAsync(string url, CancellationToken ct)
    {
        if (_settings.ApiKey.Length == 0) throw new InvalidOperationException("Configurează cheia API VirusTotal în Integrări.");
        var client = http.CreateClient("virustotal");
        var id = Convert.ToBase64String(Encoding.UTF8.GetBytes(url)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
        var permalink = "https://www.virustotal.com/gui/url/" + Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(url))).ToLowerInvariant();

        var report = await GetJsonAsync(client, "urls/" + id, ct);
        if (report is null)
        {
            using var submit = new HttpRequestMessage(HttpMethod.Post, ApiBase + "urls")
            { Content = new FormUrlEncodedContent([new("url", url)]) };
            submit.Headers.Add("x-apikey", _settings.ApiKey);
            RecordUsage();
            using var res = await client.SendAsync(submit, ct);
            await ThrowIfErrorAsync(res);
            using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
            var analysisId = doc.RootElement.GetProperty("data").GetProperty("id").GetString()!;
            // Puține interogări: contul gratuit permite doar 4 cereri pe minut
            foreach (var wait in new[] { 15, 15 })
            {
                await Task.Delay(TimeSpan.FromSeconds(wait), ct);
                var analysis = await GetJsonAsync(client, "analyses/" + analysisId, ct);
                var attr = analysis?.RootElement.GetProperty("data").GetProperty("attributes");
                if (attr?.GetProperty("status").GetString() == "completed")
                {
                    var (m, s, h, u, t, engines) = Stats(attr.Value.GetProperty("stats"), attr.Value.TryGetProperty("results", out var rs) ? rs : null);
                    return new UrlScan(url, "scanat acum", m, s, h, u, t, permalink, null, null, engines);
                }
            }
            return new UrlScan(url, "în curs de scanare la VirusTotal – încearcă din nou peste un minut", 0, 0, 0, 0, 0, permalink, null, null, []);
        }
        var a = report.RootElement.GetProperty("data").GetProperty("attributes");
        var (mal, sus, harm, und, total, eng) = Stats(a.GetProperty("last_analysis_stats"), a.TryGetProperty("last_analysis_results", out var r2) ? r2 : null);
        var when = a.TryGetProperty("last_analysis_date", out var d) ? DateTimeOffset.FromUnixTimeSeconds(d.GetInt64()).ToLocalTime().ToString("dd.MM.yyyy HH:mm") : "?";
        return new UrlScan(url, $"raport existent (analizat {when})", mal, sus, harm, und, total, permalink,
            a.TryGetProperty("title", out var title) ? title.GetString() : null,
            a.TryGetProperty("last_final_url", out var fin) ? fin.GetString() : null, eng);
    }

    private static (int, int, int, int, int, List<string>) Stats(JsonElement stats, JsonElement? results)
    {
        int S(string k) => stats.TryGetProperty(k, out var e) ? e.GetInt32() : 0;
        var engines = new List<string>();
        if (results is { ValueKind: JsonValueKind.Object } rs)
            foreach (var e in rs.EnumerateObject())
                if (e.Value.TryGetProperty("category", out var c) && c.GetString() is "malicious" or "suspicious")
                    engines.Add($"{e.Name}: {(e.Value.TryGetProperty("result", out var r) ? r.GetString() : c.GetString())}");
        return (S("malicious"), S("suspicious"), S("harmless"), S("undetected"),
            S("malicious") + S("suspicious") + S("harmless") + S("undetected") + S("timeout"), engines);
    }

    private async Task<JsonDocument?> GetJsonAsync(HttpClient client, string path, CancellationToken ct)
    {
        RecordUsage();
        using var req = new HttpRequestMessage(HttpMethod.Get, ApiBase + path);
        req.Headers.Add("x-apikey", _settings.ApiKey);
        using var res = await client.SendAsync(req, ct);
        if (res.StatusCode == HttpStatusCode.NotFound) return null;
        await ThrowIfErrorAsync(res);
        return JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
    }

    private static async Task ThrowIfErrorAsync(HttpResponseMessage res)
    {
        if (res.IsSuccessStatusCode) return;
        var msg = res.StatusCode switch
        {
            HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden => "Cheia API VirusTotal e invalidă.",
            (HttpStatusCode)429 => "Limita contului VirusTotal a fost atinsă (cont gratuit: 4 cereri/minut, 500/zi). Încearcă mai târziu.",
            _ => $"VirusTotal a răspuns {(int)res.StatusCode}: {await res.Content.ReadAsStringAsync()}"
        };
        throw new InvalidOperationException(msg);
    }

    /// <summary>Testează cheia: cere raportul unui domeniu cunoscut.</summary>
    public async Task<string?> TestAsync(string? key, CancellationToken ct)
    {
        key = string.IsNullOrWhiteSpace(key) || key.Contains('•') ? _settings.ApiKey : key.Trim();
        if (key.Length == 0) return "Introdu cheia API";
        using var req = new HttpRequestMessage(HttpMethod.Get, ApiBase + "domains/virustotal.com");
        req.Headers.Add("x-apikey", key);
        RecordUsage();
        try
        {
            using var res = await http.CreateClient("virustotal").SendAsync(req, ct);
            await ThrowIfErrorAsync(res);
            return null;
        }
        catch (Exception ex) { return ex.Message; }
    }
}

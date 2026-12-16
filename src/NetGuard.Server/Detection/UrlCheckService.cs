using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Shared;

namespace NetGuard.Server.Detection;

/// <summary>
/// Verificarea linkului complet înainte de deschidere (extensia NetGuard din browser și linkurile deschise din programe):
///  1. baza proprie (verdicte anterioare, marcaje manuale) și reputația domeniului (site-uri periculoase cunoscute);
///  2. raportul existent la VirusTotal, căutat după SHA-256 (linkul nu pleacă de pe server);
///  3. linkurile necunoscute VirusTotal sunt trimise la scanare (dacă e permis); rezultatul vine în ~15–60 s, iar
///     agentul întreabă din nou până primește verdictul. Cota contului VirusTotal e comună cu verificarea domeniilor.
/// </summary>
public sealed class UrlCheckService(IServiceScopeFactory scopes, IHttpClientFactory http, VirusTotalService vt, ILogger<UrlCheckService> log)
    : BackgroundService
{
    /// <summary>Găzduiri unde oricine poate publica pagini: verificate chiar dacă domeniul e foarte cunoscut.</summary>
    private static readonly string[] UserContent =
    [
        "sites.google.com", "docs.google.com", "drive.google.com", "forms.gle", "script.google.com", "storage.googleapis.com",
        "firebasestorage.googleapis.com", "onedrive.live.com", "1drv.ms", "github.com", "raw.githubusercontent.com", "gist.github.com",
        "objects.githubusercontent.com", "forms.office.com", "sway.office.com", "web.app", "amazonaws.com"
    ];

    private readonly ConcurrentDictionary<string, (UrlVerdict Verdict, DateTime Until)> _cache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Task<UrlVerdict>> _inflight = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTime> _alerted = new(StringComparer.Ordinal);
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public bool Active => vt.Active && vt.Settings.UrlCheck;

    private static TimeSpan Ttl(string verdict, string source) => source == "manual" ? TimeSpan.FromDays(3650) : verdict switch
    {
        DomainVerdict.Clean => TimeSpan.FromDays(3),
        DomainVerdict.Malicious_ or DomainVerdict.Suspicious => TimeSpan.FromDays(7),
        UrlVerdict.Pending_ => TimeSpan.FromMinutes(15),
        _ => TimeSpan.FromHours(1) // necunoscut: încercăm din nou peste o oră
    };

    /// <param name="reuseRecord">true = re-verificare (fișiere descărcate urmărite): verdictul din bază, fără o nouă interogare VirusTotal.</param>
    public async Task<UrlVerdict> CheckAsync(string rawUrl, Guid agentId, string hostname, string source, string? user, string? browser, CancellationToken ct,
        bool reuseRecord = false)
    {
        var url = UrlTools.Normalize(rawUrl);
        if (url is null) return new(rawUrl, DomainVerdict.Clean, 0, 0, "nu e un link web", false, "local");
        if (!Active) return new(url, DomainVerdict.Disabled, 0, 0, null, false, "dezactivat");
        var host = UrlTools.Host(url)!;
        if (DomainUtil.IsInternal(host)) return new(url, DomainVerdict.Clean, 0, 0, "rețea internă", false, "local");
        var hash = UrlTools.Hash(url);

        UrlVerdict verdict;
        if (_cache.TryGetValue(hash, out var c) && c.Until > DateTime.UtcNow) verdict = c.Verdict;
        else
        {
            var task = reuseRecord ? ResolveAsync(url, hash, host, true) : _inflight.GetOrAdd(hash, _ => ResolveAsync(url, hash, host));
            try { verdict = await task.WaitAsync(ct); }
            finally { if (task.IsCompleted) _inflight.TryRemove(hash, out _); }
        }
        // Site devenit periculos după verificarea linkului (reputația domeniului are prioritate; nu și față de un marcaj „sigur”)
        if (verdict.Verdict != DomainVerdict.Malicious_ && verdict.Source != "manual")
        {
            var baseDomain = DomainUtil.BaseDomain(host);
            if (await vt.CachedAsync(baseDomain) is { Verdict: DomainVerdict.Malicious_ } d)
                verdict = new UrlVerdict(url, DomainVerdict.Malicious_, d.Malicious, d.Total, $"site periculos: {baseDomain}", false, "domeniu");
        }
        if (!reuseRecord) await TouchAsync(hash, agentId, user, source, verdict);
        if (verdict.Verdict == DomainVerdict.Malicious_ && source != "download") await AlertAsync(verdict, agentId, hostname, source, user, browser);
        return verdict;
    }

    private async Task<UrlVerdict> ResolveAsync(string url, string hash, string host, bool reuseRecord = false)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
        var rec = await db.UrlReputations.AsNoTracking().FirstOrDefaultAsync(r => r.UrlHash == hash);
        if (rec is not null && reuseRecord) return FromRecord(rec);
        if (rec is not null && DateTime.UtcNow - rec.CheckedAt < Ttl(rec.Verdict, rec.Source))
            return Remember(hash, FromRecord(rec), rec.Verdict, rec.Source);

        // Reputația domeniului: un site periculos cunoscut nu mai cere o verificare a linkului
        var baseDomain = DomainUtil.BaseDomain(host);
        if (await vt.CachedAsync(baseDomain) is { Verdict: DomainVerdict.Malicious_ } d)
        {
            var v = new UrlVerdict(url, DomainVerdict.Malicious_, d.Malicious, d.Total, $"site periculos: {baseDomain}", false, "domeniu");
            await StoreAsync(url, hash, host, v, analysisId: null, engines: null);
            return Remember(hash, v, v.Verdict, v.Source);
        }
        // Domeniile foarte răspândite nu consumă cota (cu excepția găzduirilor de conținut al utilizatorilor)
        if (VirusTotalService.WellKnown.Contains(baseDomain) && !UserContent.Any(u => host == u || host.EndsWith("." + u, StringComparison.Ordinal)))
            return Remember(hash, new UrlVerdict(url, DomainVerdict.Clean, 0, 0, "site cunoscut", false, "local"), DomainVerdict.Clean, "local");

        return await LookupAsync(url, hash, host, rec?.AnalysisId);
    }

    private async Task<UrlVerdict> LookupAsync(string url, string hash, string host, string? pendingAnalysis)
    {
        if (pendingAnalysis is not null) return new(url, UrlVerdict.Pending_, 0, 0, "scanare VirusTotal în curs", true, "virustotal");
        if (!vt.TryTakeQuota())
            return new(url, DomainVerdict.Unknown, 0, 0, "limita contului VirusTotal a fost atinsă", false, "virustotal");
        var client = http.CreateClient("virustotal");
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, vt.ApiBase + "urls/" + hash);
            req.Headers.Add("x-apikey", vt.Settings.ApiKey);
            using var res = await client.SendAsync(req);
            if (res.StatusCode == (HttpStatusCode)429) { vt.Backoff(); return new(url, DomainVerdict.Unknown, 0, 0, "limita contului VirusTotal a fost atinsă", false, "virustotal"); }
            if (res.StatusCode == HttpStatusCode.NotFound)
            {
                if (!vt.Settings.SubmitUnknownUrls)
                {
                    var unknown = new UrlVerdict(url, DomainVerdict.Unknown, 0, 0, "necunoscut la VirusTotal", false, "virustotal");
                    await StoreAsync(url, hash, host, unknown, null, null);
                    return Remember(hash, unknown, unknown.Verdict, unknown.Source);
                }
                return await SubmitAsync(client, url, hash, host);
            }
            res.EnsureSuccessStatusCode();
            using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
            var attr = doc.RootElement.GetProperty("data").GetProperty("attributes");
            var v = FromStats(url, attr.GetProperty("last_analysis_stats"), attr.TryGetProperty("last_analysis_results", out var r) ? r : null, out var engines);
            await StoreAsync(url, hash, host, v, null, engines);
            return Remember(hash, v, v.Verdict, v.Source);
        }
        catch (Exception ex)
        {
            log.LogWarning("VirusTotal (link): {Message}", ex.Message);
            return new(url, DomainVerdict.Unknown, 0, 0, "VirusTotal nu a răspuns", false, "virustotal");
        }
    }

    private async Task<UrlVerdict> SubmitAsync(HttpClient client, string url, string hash, string host)
    {
        if (!vt.TryTakeQuota()) return new(url, DomainVerdict.Unknown, 0, 0, "limita contului VirusTotal a fost atinsă", false, "virustotal");
        using var submit = new HttpRequestMessage(HttpMethod.Post, vt.ApiBase + "urls") { Content = new FormUrlEncodedContent([new("url", url)]) };
        submit.Headers.Add("x-apikey", vt.Settings.ApiKey);
        using var res = await client.SendAsync(submit);
        if (res.StatusCode == (HttpStatusCode)429) { vt.Backoff(); return new(url, DomainVerdict.Unknown, 0, 0, "limita contului VirusTotal a fost atinsă", false, "virustotal"); }
        res.EnsureSuccessStatusCode();
        using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync());
        var analysisId = doc.RootElement.GetProperty("data").GetProperty("id").GetString()!;
        var pending = new UrlVerdict(url, UrlVerdict.Pending_, 0, 0, "scanare VirusTotal în curs", true, "virustotal");
        await StoreAsync(url, hash, host, pending, analysisId, null);
        log.LogInformation("Link nou trimis la scanare VirusTotal: {Host}", host);
        return pending;
    }

    private UrlVerdict FromStats(string url, JsonElement stats, JsonElement? results, out string? engines)
    {
        int S(string k) => stats.TryGetProperty(k, out var e) ? e.GetInt32() : 0;
        int mal = S("malicious"), sus = S("suspicious");
        var total = mal + sus + S("harmless") + S("undetected") + S("timeout");
        var list = new List<string>();
        if (results is { ValueKind: JsonValueKind.Object } rs)
            foreach (var e in rs.EnumerateObject())
                if (e.Value.TryGetProperty("category", out var cat) && cat.GetString() is "malicious" or "suspicious")
                    list.Add($"{e.Name}: {(e.Value.TryGetProperty("result", out var r) ? r.GetString() : cat.GetString())}");
        engines = list.Count == 0 ? null : string.Join("; ", list.Take(15));
        var verdict = mal >= vt.Settings.MinDetections ? DomainVerdict.Malicious_ : mal > 0 || sus >= 2 ? DomainVerdict.Suspicious : DomainVerdict.Clean;
        var reason = verdict == DomainVerdict.Clean ? null : $"semnalat de {mal + (verdict == DomainVerdict.Suspicious ? sus : 0)} din {total} motoare de securitate (VirusTotal)";
        return new UrlVerdict(url, verdict, mal, total, reason, false, "virustotal");
    }

    private static UrlVerdict FromRecord(UrlReputation r) => new(r.Url, r.Verdict, r.Malicious, r.Total,
        r.Source == "manual" ? (r.Verdict == DomainVerdict.Malicious_ ? "marcat periculos de administrator" : "marcat sigur de administrator")
        : r.Verdict == DomainVerdict.Malicious_ || r.Verdict == DomainVerdict.Suspicious
            ? r.Source == "domeniu" ? $"site periculos: {DomainUtil.BaseDomain(r.Host)}" : $"semnalat de {r.Malicious} din {r.Total} motoare de securitate (VirusTotal)"
            : r.Verdict == UrlVerdict.Pending_ ? "scanare VirusTotal în curs" : null,
        r.Verdict == UrlVerdict.Pending_, r.Source);

    private UrlVerdict Remember(string hash, UrlVerdict v, string verdict, string source)
    {
        if (verdict != UrlVerdict.Pending_)
            _cache[hash] = (v, DateTime.UtcNow + (verdict == DomainVerdict.Unknown ? TimeSpan.FromMinutes(10) : TimeSpan.FromHours(1)));
        if (_cache.Count > 50_000) _cache.Clear();
        return v;
    }

    private async Task StoreAsync(string url, string hash, string host, UrlVerdict v, string? analysisId, string? engines)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
        var rec = await db.UrlReputations.FirstOrDefaultAsync(r => r.UrlHash == hash);
        if (rec is null)
            db.UrlReputations.Add(rec = new UrlReputation { UrlHash = hash, Url = url.Length > 2000 ? url[..2000] : url, Host = host, LastSeenAt = DateTime.UtcNow });
        rec.Verdict = v.Verdict; rec.Malicious = v.Malicious; rec.Total = v.Total; rec.Source = v.Source; rec.AnalysisId = analysisId;
        rec.Engines = engines; rec.CheckedAt = DateTime.UtcNow;
        try { await db.SaveChangesAsync(); }
        catch (DbUpdateException) { /* aceeași înregistrare adăugată simultan */ }
    }

    private async Task TouchAsync(string hash, Guid agentId, string? user, string source, UrlVerdict v)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
        var blocked = v.Verdict == DomainVerdict.Malicious_;
        await db.UrlReputations.Where(r => r.UrlHash == hash).ExecuteUpdateAsync(u => u
            .SetProperty(r => r.Hits, r => r.Hits + 1).SetProperty(r => r.LastSeenAt, DateTime.UtcNow)
            .SetProperty(r => r.LastAgentId, agentId).SetProperty(r => r.LastUser, user).SetProperty(r => r.LastSource, source)
            .SetProperty(r => r.BlockedOnce, r => r.BlockedOnce || blocked));
    }

    private async Task AlertAsync(UrlVerdict v, Guid agentId, string hostname, string source, string? user, string? browser)
    {
        var key = $"{agentId}|{UrlTools.Hash(v.Url)}|{DateTime.UtcNow:yyyyMMdd}";
        if (!_alerted.TryAdd(key, DateTime.UtcNow)) return;
        if (_alerted.Count > 10_000) _alerted.Clear();
        var host = UrlTools.Host(v.Url) ?? v.Url;
        using var scope = scopes.CreateScope();
        await scope.ServiceProvider.GetRequiredService<AlertService>().RaiseAsync([new AlertCandidate(agentId, hostname, AlertSeverity.High,
            "malicious-link", $"Link periculos blocat: {host}",
            $"{user ?? "Un utilizator"} de pe {hostname} a deschis {(v.Url.Length > 300 ? v.Url[..300] + "…" : v.Url)} " +
            (source == "extension" ? "în browser (extensia NetGuard)" : $"dintr-un program ({browser ?? "browser"} pornit cu linkul)") +
            $". Motiv: {v.Reason ?? "periculos"}. NetGuard a afișat pagina de blocare în locul linkului." +
            " Linkurile primite pe e-mail sau mesagerie sunt calea obișnuită pentru phishing și programe malițioase.",
            RemoteAddress: host, DedupKey: $"link|{agentId}|{UrlTools.Hash(v.Url)}", Mitre: "T1566.002 Phishing: Spearphishing Link")]);
    }

    // ───────────────────────── Fișiere descărcate ─────────────────────────

    /// <summary>
    /// Verdictul pentru un fișier descărcat: periculos dacă linkul de descărcare, pagina de pe care s-a descărcat (referrer)
    /// sau fișierul însuși (SHA-256 la VirusTotal) sunt periculoase. Prima verificare poate interoga VirusTotal; re-verificările
    /// (fișiere urmărite) folosesc doar baza, actualizată de scanările în curs, marcajele manuale și reputația domeniilor.
    /// </summary>
    public async Task<DownloadVerdict> CheckDownloadAsync(DownloadCheckItem item, Guid agentId, string hostname, CancellationToken ct)
    {
        if (!Active) return new(item.Id, DomainVerdict.Disabled, null, false, null);
        var pending = false;
        foreach (var (raw, what) in new[] { (item.Url, "linkul de descărcare"), (item.Referrer, "pagina de descărcare") })
        {
            if (string.IsNullOrWhiteSpace(raw) || raw.Length > 4096 || UrlTools.Normalize(raw) is null) continue;
            var hash = UrlTools.Hash(UrlTools.Normalize(raw)!);
            bool known;
            using (var scope = scopes.CreateScope())
                known = await scope.ServiceProvider.GetRequiredService<NetGuardDb>().UrlReputations.AsNoTracking().AnyAsync(r => r.UrlHash == hash, ct);
            // Prima verificare interoghează VirusTotal; re-verificările citesc doar baza (fără cotă)
            var v = await CheckAsync(raw, agentId, hostname, "download", item.User, null, ct, reuseRecord: known);
            if (v.Verdict == DomainVerdict.Malicious_) return new(item.Id, DomainVerdict.Malicious_, $"{what} e periculos – {v.Reason}", false, v.Source);
            pending |= v.Pending;
        }
        if (item.Sha256 is { Length: 64 } sha)
        {
            sha = sha.ToUpperInvariant();
            using var scope = scopes.CreateScope();
            var rep = await scope.ServiceProvider.GetRequiredService<NetGuardDb>().FileReputations.AsNoTracking().FirstOrDefaultAsync(f => f.Sha256 == sha, ct);
            if (rep?.Verdict == DomainVerdict.Malicious_)
                return new(item.Id, DomainVerdict.Malicious_,
                    $"fișierul e periculos – semnalat de {rep.Malicious} din {rep.Total} motoare antivirus (VirusTotal){(rep.Label is null ? "" : $": {rep.Label}")}", false, "virustotal-fișier");
            if (rep is null) vt.ObserveDownload(sha, agentId, item.Path);
        }
        return new(item.Id, pending ? UrlVerdict.Pending_ : DomainVerdict.Clean, null, pending, null);
    }

    public async Task RecordDownloadEventAsync(DownloadEventReport e, Guid agentId, string hostname, string? loggedUser)
    {
        static string? T(string? s, int max) => s is null ? null : s.Length > max ? s[..max] : s;
        var host = e.Url is null ? null : UrlTools.Host(e.Url);
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
        db.DownloadEvents.Add(new DownloadEvent
        {
            AgentId = agentId, Hostname = hostname, Action = e.Action, FileName = T(e.FileName, 260)!, Path = T(e.Path, 1024), Url = T(e.Url, 2000),
            Referrer = T(e.Referrer, 2000), Host = T(host, 255), Sha256 = T(e.Sha256?.ToUpperInvariant(), 64), Size = e.Size,
            User = T(e.User ?? loggedUser, 255), Reason = T(e.Reason, 500), QuarantinePath = T(e.QuarantinePath, 1024),
            DownloadedAt = e.DownloadedAt == default ? DateTime.UtcNow : e.DownloadedAt.ToUniversalTime(), At = DateTime.UtcNow
        });
        await db.SaveChangesAsync();
        var (title, what) = e.Action switch
        {
            "cancelled" => ($"Descărcare periculoasă oprită: {e.FileName}", "a fost oprită în browser (extensia NetGuard)"),
            "quarantined" => ($"Fișier descărcat periculos pus în carantină: {e.FileName}", "a fost mutat imediat în carantină de agent"),
            _ => ($"Fișier descărcat eliminat (detectat ulterior): {e.FileName}", "a fost descărcat înainte de detectare și a fost mutat acum în carantină")
        };
        await scope.ServiceProvider.GetRequiredService<AlertService>().RaiseAsync([new AlertCandidate(agentId, hostname,
            e.Action == "removed" ? AlertSeverity.Critical : AlertSeverity.High, "malicious-download", title,
            $"{e.User ?? loggedUser ?? "Un utilizator"} de pe {hostname} a descărcat „{e.FileName}”" +
            (e.Url is null ? "" : $" de pe {(e.Url.Length > 300 ? e.Url[..300] + "…" : e.Url)}") + $". Fișierul {what}. Motiv: {e.Reason ?? "periculos"}." +
            (e.QuarantinePath is null ? "" : $"\nCarantină: {e.QuarantinePath}") + (e.Sha256 is null ? "" : $"\nSHA-256: {e.Sha256}") +
            (e.Action == "removed" ? "\nRecomandare: verifică dacă fișierul a fost deschis înainte de eliminare (Procese, Incidente) și scanează stația." : ""),
            RemoteAddress: host, DedupKey: $"download|{agentId}|{e.Sha256 ?? e.FileName}|{e.Action}", Mitre: "T1204.002 User Execution: Malicious File")]);
    }

    /// <summary>Marcaj manual (fals pozitiv / link periculos cunoscut): are prioritate față de VirusTotal.</summary>
    public async Task MarkAsync(string url, string verdict)
    {
        var hash = UrlTools.Hash(url);
        var v = new UrlVerdict(url, verdict, 0, 0, null, false, "manual");
        await StoreAsync(url, hash, UrlTools.Host(url)!, v, null, null);
        _cache.TryRemove(hash, out _);
    }

    public async Task ForgetAsync(long id)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
        var rec = await db.UrlReputations.FirstOrDefaultAsync(r => r.Id == id);
        if (rec is null) return;
        _cache.TryRemove(rec.UrlHash, out _);
        db.UrlReputations.Remove(rec);
        await db.SaveChangesAsync();
    }

    // ───────────────────────── Scanările în curs ─────────────────────────

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(TimeSpan.FromSeconds(5), ct); }
            catch (OperationCanceledException) { break; }
            try { await PollPendingAsync(ct); }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { log.LogWarning("VirusTotal (scanări linkuri): {Message}", ex.Message); }
        }
    }

    private async Task PollPendingAsync(CancellationToken ct)
    {
        if (!vt.Active) return;
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
        var now = DateTime.UtcNow;
        var pending = await db.UrlReputations.Where(r => r.Verdict == UrlVerdict.Pending_ && r.AnalysisId != null)
            .OrderBy(r => r.CheckedAt).Take(10).ToListAsync(ct);
        foreach (var rec in pending)
        {
            if (now - rec.CheckedAt > TimeSpan.FromMinutes(15))
            {
                rec.Verdict = DomainVerdict.Unknown; rec.AnalysisId = null; rec.CheckedAt = now;
                continue;
            }
            if (now - rec.CheckedAt < TimeSpan.FromSeconds(10)) continue; // VirusTotal are nevoie de câteva secunde
            if (!vt.TryTakeQuota()) break;
            using var req = new HttpRequestMessage(HttpMethod.Get, vt.ApiBase + "analyses/" + rec.AnalysisId);
            req.Headers.Add("x-apikey", vt.Settings.ApiKey);
            using var res = await http.CreateClient("virustotal").SendAsync(req, ct);
            if (res.StatusCode == (HttpStatusCode)429) { vt.Backoff(); break; }
            if (!res.IsSuccessStatusCode) continue;
            using var doc = JsonDocument.Parse(await res.Content.ReadAsStringAsync(ct));
            var attr = doc.RootElement.GetProperty("data").GetProperty("attributes");
            if (attr.GetProperty("status").GetString() != "completed") continue;
            var v = FromStats(rec.Url, attr.GetProperty("stats"), attr.TryGetProperty("results", out var r) ? r : null, out var engines);
            rec.Verdict = v.Verdict; rec.Malicious = v.Malicious; rec.Total = v.Total; rec.Engines = engines; rec.AnalysisId = null; rec.CheckedAt = now;
            Remember(rec.UrlHash, v, v.Verdict, v.Source);
            log.LogInformation("Scanare VirusTotal terminată: {Host} → {Verdict} ({Mal}/{Total})", rec.Host, v.Verdict, v.Malicious, v.Total);
        }
        await db.SaveChangesAsync(ct);
    }
}

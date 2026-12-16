using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Options;
using NetGuard.Shared;

namespace NetGuard.Agent.Enforcement.Dns;

/// <summary>
/// Verificarea linkului complet înainte de deschidere:
///  • extensia NetGuard din Chrome / Edge întreabă agentul (ExtensionBridge, 127.0.0.1) pentru fiecare site nou deschis;
///  • un link deschis dintr-un program (Outlook, Word, PDF, Telegram…) pornește browserul cu linkul în linia de comandă:
///    agentul îl verifică și ține răspunsul DNS pentru acel site până la verdict (câteva secunde); un link periculos primește
///    pagina de blocare. Dacă verdictul întârzie (scanare VirusTotal nouă), site-ul se deschide, iar la verdictul
///    „periculos” utilizatorul e avertizat și site-ul e blocat temporar.
/// Verdictul vine de la server (baza proprie + VirusTotal); cheia VirusTotal nu ajunge pe stație.
/// </summary>
public sealed class UrlGuard(ServerClient server, DnsFilter filter, ILogger<UrlGuard> log)
{
    private volatile UrlCheckSettings? _settings;
    private readonly ConcurrentDictionary<string, (UrlVerdict Verdict, DateTime Until)> _cache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, (Task<UrlVerdict> Task, DateTime Until)> _launches = new(StringComparer.Ordinal);

    /// <summary>Cât ține filtrul DNS un site anunțat din linia de comandă (browserul nu așteaptă la nesfârșit).</summary>
    public TimeSpan DnsHold { get; set; } = TimeSpan.FromSeconds(4);
    /// <summary>Pentru teste: întrebarea serverului.</summary>
    public Func<UrlCheckRequest, CancellationToken, Task<UrlVerdict>>? Query { get; set; }
    /// <summary>Mesaj către utilizator (dezactivat în teste).</summary>
    public bool NotifyUser { get; set; } = true;

    public UrlCheckSettings? Settings => _settings;
    /// <summary>Organizația și contactul din pagina de blocare (afișate și de extensie).</summary>
    public BlockPageTemplate? Branding { get; set; }
    public bool Enabled => _settings is { Enabled: true };

    public void Configure(UrlCheckSettings? settings)
    {
        if (settings?.Enabled != _settings?.Enabled)
            log.LogInformation(settings is { Enabled: true }
                ? "Verificarea linkurilor înainte de deschidere e activă (extensie + linkuri din programe)"
                : "Verificarea linkurilor înainte de deschidere e dezactivată");
        _settings = settings;
    }

    /// <summary>Verdictul pentru un link (din cache sau de la server). Pending = se întreabă din nou peste câteva secunde.</summary>
    public async Task<UrlVerdict> CheckAsync(string rawUrl, string source, string? user, string? browser, CancellationToken ct)
    {
        var url = UrlTools.Normalize(rawUrl);
        if (url is null) return new(rawUrl, DomainVerdict.Clean, 0, 0, null, false, "local");
        if (!Enabled) return new(url, DomainVerdict.Disabled, 0, 0, null, false, "dezactivat");
        var host = UrlTools.Host(url)!;
        if (DomainUtil.IsInternal(host) || filter.IsAllowed(host)) return new(url, DomainVerdict.Clean, 0, 0, null, false, "local");
        var hash = UrlTools.Hash(url);
        if (_cache.TryGetValue(hash, out var c) && c.Until > DateTime.UtcNow) return c.Verdict;
        if (_cache.Count > 20_000) _cache.Clear();
        UrlVerdict v;
        try
        {
            var req = new UrlCheckRequest(url, source, user, browser);
            v = await (Query ?? server.CheckUrlAsync)(req, ct);
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested)
        {
            log.LogDebug("Verificarea linkului a eșuat: {Message}", ex.Message);
            return new(url, DomainVerdict.Unknown, 0, 0, "serverul NetGuard nu răspunde", false, "agent");
        }
        if (!v.Pending)
            _cache[hash] = (v, DateTime.UtcNow + v.Verdict switch
            {
                DomainVerdict.Malicious_ => TimeSpan.FromHours(24),
                DomainVerdict.Clean or DomainVerdict.Suspicious => TimeSpan.FromHours(1),
                _ => TimeSpan.FromMinutes(2)
            });
        return v;
    }

    // ───────────────────────── Linkuri deschise din programe ─────────────────────────

    /// <summary>Un browser a pornit cu un link în linia de comandă (clic într-un program): verificarea începe imediat.</summary>
    public void Announce(string url, string? user, string browser, int sessionId)
    {
        if (!Enabled || _settings is { CheckLaunchLinks: false }) return;
        var host = UrlTools.Host(url);
        if (host is null || DomainUtil.IsInternal(host)) return;
        var wait = TimeSpan.FromSeconds(Math.Clamp(_settings!.WaitSeconds, 5, 120));
        var task = WaitForVerdictAsync(url, "launch", user, browser, wait);
        _launches[host] = (task, DateTime.UtcNow + wait);
        foreach (var kv in _launches.Where(k => k.Value.Until < DateTime.UtcNow).ToList()) _launches.TryRemove(kv.Key, out _);
        _ = task.ContinueWith(t =>
        {
            if (t.IsCompletedSuccessfully && t.Result.Verdict == DomainVerdict.Malicious_) OnMalicious(t.Result, host, sessionId);
        }, TaskScheduler.Default);
    }

    /// <summary>Întreabă până la verdictul final (scanarea VirusTotal poate dura) sau până expiră așteptarea.</summary>
    private async Task<UrlVerdict> WaitForVerdictAsync(string url, string source, string? user, string? browser, TimeSpan wait)
    {
        using var cts = new CancellationTokenSource(wait);
        UrlVerdict v = new(url, DomainVerdict.Unknown, 0, 0, null, false, "agent");
        try
        {
            while (true)
            {
                v = await CheckAsync(url, source, user, browser, cts.Token);
                if (!v.Pending) return v;
                await Task.Delay(TimeSpan.FromSeconds(3), cts.Token);
            }
        }
        catch (OperationCanceledException) { return v with { Pending = false, Verdict = DomainVerdict.Unknown, Reason = "verdictul nu a venit la timp" }; }
    }

    /// <summary>
    /// Pentru filtrul DNS: dacă numele a fost anunțat dintr-un link deschis dintr-un program, așteaptă verdictul (cel mult
    /// DnsHold) și întoarce motivul blocării pentru un link periculos.
    /// </summary>
    public async Task<string?> HoldAsync(string name, CancellationToken ct)
    {
        if (_launches.IsEmpty || !_launches.TryGetValue(name.TrimEnd('.').ToLowerInvariant(), out var l) || l.Until < DateTime.UtcNow) return null;
        try
        {
            var v = await l.Task.WaitAsync(DnsHold, ct);
            return v.Verdict == DomainVerdict.Malicious_ ? BlockTemporarily(UrlTools.Host(v.Url)!, v) : null;
        }
        catch (TimeoutException) { return null; } // scanare lungă: site-ul se deschide; la verdict „periculos” avertizăm
    }

    private string BlockTemporarily(string host, UrlVerdict v)
    {
        var reason = "link: " + (v.Reason ?? "link periculos");
        filter.AddTemporary(host, reason, TimeSpan.FromMinutes(5));
        return reason;
    }

    /// <summary>Descărcare periculoasă oprită / pusă în carantină: alertă și istoric pe server (fără a bloca apelantul).</summary>
    public async Task ReportDownloadAsync(DownloadEventReport e)
    {
        if (Reports is not null) { Reports(e); return; }
        try { await server.SendDownloadEventAsync(e, CancellationToken.None); }
        catch (Exception ex) { log.LogWarning("Evenimentul de descărcare nu a putut fi trimis: {Message}", ex.Message); }
    }
    /// <summary>Pentru teste: evenimentele de descărcare.</summary>
    public Action<DownloadEventReport>? Reports { get; set; }

    /// <summary>Mesaj (fereastră Windows) în sesiunea utilizatorului.</summary>
    internal static void Message(int sessionId, string title, string text)
    {
        if (sessionId <= 0) return;
        try { WTSSendMessage(IntPtr.Zero, sessionId, title, title.Length * 2, text, text.Length * 2, 0x30 | 0x40000, 120, out _, false); }
        catch { /* sesiune închisă */ }
    }

    private void OnMalicious(UrlVerdict v, string host, int sessionId)
    {
        BlockTemporarily(host, v);
        log.LogWarning("Link periculos deschis dintr-un program: {Host} ({Reason})", host, v.Reason);
        if (!NotifyUser || sessionId <= 0) return;
        const string title = "NetGuard – link periculos";
        var text = $"Linkul deschis acum este periculos ({v.Reason}).\n\n{(v.Url.Length > 200 ? v.Url[..200] + "…" : v.Url)}\n\n" +
                   "Dacă pagina s-a deschis, închide-o și nu introduce date (parole, carduri). Site-ul a fost blocat, iar administratorul a fost anunțat.";
        try { WTSSendMessage(IntPtr.Zero, sessionId, title, title.Length * 2, text, text.Length * 2, 0x30 | 0x40000, 60, out _, false); }
        catch (Exception ex) { log.LogDebug(ex, "Mesajul nu a putut fi afișat"); }
    }

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSSendMessage(IntPtr server, int sessionId, string title, int titleLength, string message, int messageLength,
        int style, int timeout, out int response, bool wait);
}

/// <summary>
/// Punctul local prin care extensia NetGuard din browser întreabă agentul: http://127.0.0.1:{port}/check?u=…&amp;t=…
/// Tokenul (aleator, păstrat de agent) ajunge la extensie prin politica browserului; o pagină web nu îl poate citi,
/// iar răspunsul e permis doar pentru originile extensiilor (chrome-extension://).
/// </summary>
public sealed class ExtensionBridge(UrlGuard guard, IOptions<AgentOptions> options, ILogger<ExtensionBridge> log) : BackgroundService
{
    public int Port => options.Value.ExtensionBridgePort;
    private string? _token;
    /// <summary>Tokenul extensiei (creat la prima pornire, păstrat în directorul de date).</summary>
    public string Token => _token ??= LoadToken();
    /// <summary>Pentru teste: tokenul fără fișier.</summary>
    public string? FixedToken { get; set; }

    private string LoadToken()
    {
        if (FixedToken is not null) return FixedToken;
        var path = Path.Combine(options.Value.ResolvedDataDirectory, "extension-token.txt");
        try
        {
            if (File.Exists(path) && File.ReadAllText(path).Trim() is { Length: 32 } t) return t;
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
            File.WriteAllText(path, token);
            return token;
        }
        catch (Exception ex)
        {
            log.LogWarning("Tokenul extensiei nu a putut fi salvat: {Message}", ex.Message);
            return Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        if (Port <= 0) return;
        TcpListener listener;
        try
        {
            listener = new TcpListener(IPAddress.Loopback, Port) { ExclusiveAddressUse = true };
            listener.Start(64);
        }
        catch (Exception ex)
        {
            log.LogWarning("Punctul local pentru extensia de browser (127.0.0.1:{Port}) nu poate porni: {Message}", Port, ex.Message);
            return;
        }
        log.LogInformation("Punct local pentru extensia NetGuard: 127.0.0.1:{Port}", Port);
        using var stopReg = ct.Register(listener.Stop);
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(ct); }
            catch { break; }
            _ = Task.Run(() => HandleAsync(client, ct), ct);
        }
    }

    internal async Task HandleAsync(TcpClient client, CancellationToken ct)
    {
        using var _ = client;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(30));
        try
        {
            var stream = client.GetStream();
            var head = await ReadHeadAsync(stream, timeout.Token);
            if (head is null) return;
            var (status, body, origin) = await RespondAsync(head, timeout.Token);
            var sb = new StringBuilder();
            sb.Append($"HTTP/1.1 {status} {(status == 200 ? "OK" : status == 204 ? "No Content" : "Forbidden")}\r\n");
            sb.Append(body.StartsWith("<!DOCTYPE", StringComparison.Ordinal) ? "Content-Type: text/html; charset=utf-8\r\n" : "Content-Type: application/json; charset=utf-8\r\n");
            sb.Append("Cache-Control: no-store\r\nConnection: close\r\n");
            if (origin is not null)
                sb.Append($"Access-Control-Allow-Origin: {origin}\r\nAccess-Control-Allow-Methods: GET\r\nVary: Origin\r\n");
            var bytes = Encoding.UTF8.GetBytes(body);
            sb.Append($"Content-Length: {bytes.Length}\r\n\r\n");
            await stream.WriteAsync(Encoding.ASCII.GetBytes(sb.ToString()), timeout.Token);
            await stream.WriteAsync(bytes, timeout.Token);
        }
        catch (Exception ex) when (ex is IOException or OperationCanceledException or SocketException or ObjectDisposedException)
        {
            log.LogDebug("Extensie: conexiune închisă ({Message})", ex.Message);
        }
    }

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    internal async Task<(int Status, string Body, string? Origin)> RespondAsync(string head, CancellationToken ct)
    {
        var lines = head.Split("\r\n");
        var parts = lines[0].Split(' ');
        if (parts.Length < 2 || parts[0] is not ("GET" or "OPTIONS")) return (403, "{}", null);
        var headers = lines.Skip(1).Select(l => l.Split(':', 2)).Where(p => p.Length == 2)
            .GroupBy(p => p[0].Trim().ToLowerInvariant()).ToDictionary(g => g.Key, g => g.First()[1].Trim());
        var origin = headers.GetValueOrDefault("origin");
        // Doar extensiile (nu paginile web) pot citi răspunsul
        var allowedOrigin = origin is not null && (origin.StartsWith("chrome-extension://", StringComparison.Ordinal)
                                                   || origin.StartsWith("extension://", StringComparison.Ordinal)) ? origin : null;
        if (origin is not null && allowedOrigin is null) return (403, "{}", null);
        if (parts[0] == "OPTIONS") return (204, "", allowedOrigin);
        var uri = new Uri("http://127.0.0.1" + parts[1]);
        var query = System.Web.HttpUtility.ParseQueryString(uri.Query);
        if (!CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(query["t"] ?? ""), Encoding.ASCII.GetBytes(Token)))
            return (403, "{\"error\":\"token\"}", allowedOrigin);
        switch (uri.AbsolutePath)
        {
            case "/ping":
                var s = guard.Settings;
                var b = guard.Branding;
                return (200, JsonSerializer.Serialize(new
                {
                    ok = true, agent = AgentInfo.Version, enabled = guard.Enabled, waitSeconds = s?.WaitSeconds ?? 45, failClosed = s?.FailClosed ?? false,
                    organization = Blank(b?.Organization), contactEmail = Blank(b?.ContactEmail), contactPhone = Blank(b?.ContactPhone), footer = Blank(b?.Footer), blockDownloads = s is { BlockDownloads: true } || s is { RemoveDownloads: true },
                    sourceMode = s?.SourceMode ?? UrlTools.SourceAll, sourceSites = s?.SourceSites ?? [],
                    logo = b?.LogoDataUri is { Length: > 0 and <= BlockPage.MaxLogoLength } l && l.StartsWith("data:image/", StringComparison.Ordinal) ? l : null
                }, Json), allowedOrigin);
            case "/page":
                var link = query["u"];
                if (string.IsNullOrEmpty(link)) return (403, "{}", allowedOrigin);
                var now = DateTimeOffset.Now;
                var why = query["r"];
                var file = query["f"];
                var tpl = query["k"] == "download" && !string.IsNullOrWhiteSpace(file)
                    ? BlockPage.ForMaliciousDownload(guard.Branding, file.Length > 200 ? file[..200] : file)
                    : BlockPage.ForMaliciousLink(guard.Branding);
                var html = BlockPage.Render(tpl, new BlockPageContext
                {
                    Domain = link.Length > 300 ? link[..300] + "…" : link,
                    Reason = "Link periculos (malware / phishing)" + (string.IsNullOrWhiteSpace(why) ? "" : " – " + (why.Length > 200 ? why[..200] : why)),
                    Hostname = Environment.MachineName,
                    Time = now,
                    Reference = BlockPage.Reference(UrlTools.Host(link) ?? link, Environment.MachineName, now),
                    LeaveButton = true
                });
                return (200, html, allowedOrigin);
            case "/download-event":
                // Extensia a oprit o descărcare periculoasă
                var du = query["u"];
                var fname = query["f"];
                if (string.IsNullOrEmpty(du) || string.IsNullOrWhiteSpace(fname)) return (403, "{}", allowedOrigin);
                _ = guard.ReportDownloadAsync(new DownloadEventReport("cancelled", Path.GetFileName(fname.Replace('/', '\\')), null, du, query["r"],
                    null, long.TryParse(query["s"], out var sz) ? sz : 0, null, query["reason"], null, DateTime.UtcNow));
                return (200, "{\"ok\":true}", allowedOrigin);
            case "/check":
                var url = query["u"];
                if (string.IsNullOrEmpty(url)) return (403, "{}", allowedOrigin);
                var v = await guard.CheckAsync(url, "extension", query["user"], query["b"], ct);
                return (200, JsonSerializer.Serialize(v, Json), allowedOrigin);
            default:
                return (403, "{}", allowedOrigin);
        }
    }

    private static string? Blank(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    private static async Task<string?> ReadHeadAsync(NetworkStream stream, CancellationToken ct)
    {
        var buf = new byte[8192];
        var len = 0;
        while (len < buf.Length)
        {
            var n = await stream.ReadAsync(buf.AsMemory(len), ct);
            if (n == 0) return null;
            len += n;
            var text = Encoding.ASCII.GetString(buf, 0, len);
            var end = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (end >= 0) return text[..end];
        }
        return null;
    }
}

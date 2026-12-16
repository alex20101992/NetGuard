using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using NetGuard.Agent.Native;
using NetGuard.Shared;

namespace NetGuard.Agent.Enforcement.Dns;

/// <summary>
/// Serverul local al paginii de blocare. Filtrul DNS răspunde pentru numele blocate cu o adresă loopback dedicată
/// (implicit 127.78.71.1), pe care acest server ascultă pe 80 (HTTP) și 443 (HTTPS, certificat emis de CA-ul local).
/// Browserul afișează astfel un mesaj clar („Acest site a fost blocat de administrator”) în loc de o eroare de conexiune.
///
/// Securitate: serverul ascultă doar pe loopback; nu jurnalizează antetele (cookie-urile site-ului blocat ajung aici);
/// emite certificate doar pentru nume blocate acum; pagina nu conține JavaScript (CSP strict); cererea de deblocare
/// cere un token HMAC legat de domeniu și același Origin, ca un alt site să nu poată trimite cereri în numele utilizatorului.
/// </summary>
public sealed partial class BlockPageServer(DnsFilter filter, BlockPageCa ca, ServerClient server, UpstreamDns upstream,
    IOptions<AgentOptions> options, ILogger<BlockPageServer> log) : IDisposable
{
    /// <summary>Rezolvarea reală a numelor (fără filtru), pentru proxy. Înlocuibilă în teste.</summary>
    internal Func<string, CancellationToken, Task<IPAddress[]>> Resolve { get; set; } = upstream.ResolveAsync;

    private readonly AgentOptions _opt = options.Value;
    private readonly Lock _lock = new();
    private readonly byte[] _tokenKey = RandomNumberGenerator.GetBytes(32);
    private readonly ConcurrentDictionary<string, DateTime> _requests = new(StringComparer.Ordinal);
    private CancellationTokenSource? _cts;
    private readonly List<TcpListener> _listeners = [];
    private volatile AgentPolicy? _policy;
    private bool _https;
    // Mod http.sys (portul 443 aparține http.sys, ex. VPN SSTP/IIS): legături SNI per nume + HttpListener
    private HttpListener? _httpSys;
    private readonly ConcurrentDictionary<string, (string Thumbprint, DateTime LastUsed)> _sniHosts = new(StringComparer.Ordinal);
    private readonly Lock _sniLock = new();
    private const int MaxSniHosts = 300;

    /// <summary>true = HTTPS servit prin http.sys (necesită pregătirea fiecărui nume înainte de răspunsul DNS).</summary>
    public bool HttpSysMode => _httpSys is not null;

    public IPAddress Address { get; } = IPAddress.TryParse(options.Value.BlockPageAddress, out var a) && IPAddress.IsLoopback(a)
        ? a : IPAddress.Parse("127.78.71.1");

    /// <summary>Activ = filtrul DNS trimite numele blocate la această adresă.</summary>
    public bool Active { get; private set; }
    public bool HttpsEnabled => Active && _https;

    /// <summary>Pornește (sau actualizează) serverul pentru politica dată. Întoarce eroarea sau null.</summary>
    public string? Apply(AgentPolicy policy)
    {
        _policy = policy;
        UpdateModes(policy);
        // Serverul e necesar pentru mesaj și pentru blocarea „doar pagina” (resursele altor site-uri trec prin proxy)
        var pageOnlyRules = policy.Rules.Any(r => r.Type == RuleType.BlockDomain && !r.BlockResources);
        if (!_opt.BlockPage || (policy.BlockPage is not { Enabled: true } && !pageOnlyRules))
        {
            Stop();
            return null;
        }
        lock (_lock)
        {
            if (Active) return null;
            string? warning = null;
            _cts = new CancellationTokenSource();
            try
            {
                Listen(80, tls: false, _cts.Token);
            }
            catch (SocketException ex)
            {
                StopListeners();
                return $"Pagina de blocare: portul {Address}:80 nu poate fi folosit ({ex.Message}) – site-urile blocate nu vor afișa mesaj";
            }
            _https = false;
            if (_opt.BlockPageHttps)
            {
                if (ca.Ensure() is { } caErr) warning = caErr;
                else
                {
                    try { Listen(443, tls: true, _cts.Token); _https = true; }
                    catch (SocketException ex)
                    {
                        // Ex. serviciul Windows SSTP (VPN) sau IIS rezervă portul 443 pe toate adresele prin http.sys:
                        // ne înregistrăm și noi în http.sys (port partajat), cu certificate legate de nume (SNI)
                        log.LogInformation("Pagina de blocare: portul 443 e folosit de http.sys ({Message}) – folosesc http.sys", ex.Message);
                        if (StartHttpSys(_cts.Token) is { } sysErr)
                        {
                            warning = "Pagina de blocare: portul 443 e ocupat de alt serviciu și înregistrarea în http.sys a eșuat (" + sysErr +
                                      ") – mesajul apare doar pentru site-urile HTTP";
                            log.LogWarning("{Warning}", warning);
                        }
                        else _https = true;
                    }
                }
            }
            Active = true;
            log.LogInformation("Pagina de blocare activă pe {Address} (HTTP{Https})", Address,
                _https ? (HttpSysMode ? " + HTTPS prin http.sys" : " + HTTPS") : "");
            return warning;
        }
    }

    public void Stop()
    {
        lock (_lock)
        {
            if (!Active && _listeners.Count == 0) return;
            StopListeners();
            Active = false;
            log.LogInformation("Pagina de blocare oprită");
        }
    }

    public void Dispose()
    {
        Stop();
        _upstreamClient?.Dispose();
    }

    private void StopListeners()
    {
        _cts?.Cancel();
        foreach (var l in _listeners) l.Stop();
        _listeners.Clear();
        _cts = null;
        if (_httpSys is not null)
        {
            try { _httpSys.Close(); } catch { /* deja închis */ }
            _httpSys = null;
            RemoveAllSni();
        }
    }

    private void Listen(int port, bool tls, CancellationToken ct)
    {
        var listener = new TcpListener(Address, port) { ExclusiveAddressUse = true };
        listener.Start(64);
        _listeners.Add(listener);
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await listener.AcceptTcpClientAsync(ct); }
                catch (Exception) { break; }
                _ = Task.Run(() => HandleAsync(client, tls, ct), ct);
            }
        }, ct);
    }

    // ───────────────────────── O conexiune = o cerere ─────────────────────────

    private async Task HandleAsync(TcpClient client, bool tls, CancellationToken ct)
    {
        using var _ = client;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        try
        {
            Stream stream = client.GetStream();
            string? sni = null;
            if (tls)
            {
                var ssl = new SslStream(stream, false);
                stream = ssl;
                await ssl.AuthenticateAsServerAsync((s, hello, state, token) =>
                {
                    sni = hello.ServerName?.TrimEnd('.').ToLowerInvariant();
                    // Certificat doar pentru un nume blocat acum (serverul nu emite certificate pentru orice)
                    var ctx = sni is { Length: > 0 } && IsBlocked(sni) ? ca.ContextFor(sni) : null;
                    if (ctx is null) throw new AuthenticationException($"nume neblocat: {sni}");
                    return ValueTask.FromResult(new SslServerAuthenticationOptions
                    {
                        ServerCertificateContext = ctx,
                        ApplicationProtocols = [SslApplicationProtocol.Http11],
                        ClientCertificateRequired = false
                    });
                }, null, timeout.Token);
            }

            // Keep-alive: resursele transmise prin proxy pot folosi aceeași conexiune; pagina de blocare o închide
            var reader = new RequestReader(stream);
            while (true)
            {
                var req = await reader.ReadAsync(timeout.Token);
                if (req is null) return;
                var host = (req.Host ?? sni ?? "").Split(':')[0].TrimEnd('.').ToLowerInvariant();
                if (tls && sni is not null && host != sni) host = sni;
                if (host.Length > 0 && ShouldProxy(req, host))
                {
                    timeout.CancelAfter(TimeSpan.FromMinutes(5));
                    if (!await ProxyToStreamAsync(stream, req, host, tls, timeout.Token)) return;
                    timeout.CancelAfter(TimeSpan.FromSeconds(60)); // conexiune inactivă
                    continue;
                }
                var (status, html) = await BuildResponseAsync(req, host, tls, timeout.Token);
                await WriteAsync(stream, status, html, timeout.Token, head: req.Method == "HEAD");
                return;
            }
        }
        catch (Exception ex) when (ex is IOException or AuthenticationException or OperationCanceledException or SocketException
                                       or ObjectDisposedException or InvalidDataException)
        {
            log.LogDebug("Pagina de blocare: conexiune închisă ({Message})", ex.Message);
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "Pagina de blocare: eroare la tratarea cererii");
        }
    }

    /// <summary>Răspunsul (cod + HTML) pentru o cerere către un nume blocat; comun pentru socket și http.sys.</summary>
    private async Task<(int Status, string Html)> BuildResponseAsync(HttpRequest req, string host, bool tls, CancellationToken ct)
    {
        if (host.Length == 0 || !RuleValidator.IsValidDomain(host)) return (400, "");

        // Resurse (imagini, scripturi, reclame) de pe un domeniu blocat: răspuns gol, fără pagină
        if (req.Headers.TryGetValue("sec-fetch-mode", out var mode) && mode != "navigate" && req.Method != "POST") return (403, "");

        var template = _policy?.BlockPage ?? new BlockPageTemplate();
        if (!template.Enabled) return (403, ""); // fără mesaj: browserul arată propria pagină de eroare
        var raw = filter.RecentBlockReason(host) ?? filter.Match(host);
        if (raw is not null && (raw.StartsWith("link: ", StringComparison.Ordinal) || raw.StartsWith("virustotal: ", StringComparison.Ordinal)))
            template = BlockPage.ForMaliciousLink(template);
        var now = DateTimeOffset.Now;
        var context = new BlockPageContext
        {
            Domain = host,
            Reason = DescribeReason(host),
            Hostname = Environment.MachineName,
            Time = now,
            Reference = BlockPage.Reference(host, Environment.MachineName, now),
            RequestToken = template.AllowUnblockRequest ? Token(host) : null
        };

        if (req.Method == "POST" && req.Path == BlockPage.RequestPath && template.AllowUnblockRequest)
            context = await HandleUnblockAsync(req, host, tls, context, ct);

        return (req.Method == "POST" ? 200 : 403, BlockPage.Render(template, context));
    }

    // ───────────────────────── Mod http.sys ─────────────────────────

    private string? StartHttpSys(CancellationToken ct)
    {
        try
        {
            RemoveAllSni(); // legături rămase după o oprire bruscă
            var listener = new HttpListener();
            // „*” = wildcard slab: primim doar cererile pe care nu le revendică altă aplicație (ex. SSTP: /sra_…/)
            listener.Prefixes.Add("https://*:443/");
            listener.Start();
            _httpSys = listener;
            _ = Task.Run(async () =>
            {
                while (!ct.IsCancellationRequested && listener.IsListening)
                {
                    HttpListenerContext ctx;
                    try { ctx = await listener.GetContextAsync(); }
                    catch (Exception) { break; }
                    _ = Task.Run(() => HandleHttpSysAsync(ctx, ct), ct);
                }
            }, ct);
            return null;
        }
        catch (Exception ex) when (ex is HttpListenerException or PlatformNotSupportedException or InvalidOperationException)
        {
            _httpSys = null;
            return ex.Message;
        }
    }

    private async Task HandleHttpSysAsync(HttpListenerContext ctx, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(15));
        var res = ctx.Response;
        try
        {
            // Doar conexiunile către adresa paginii de blocare; restul traficului pe 443 nu e al nostru
            if (ctx.Request.LocalEndPoint is not { } local || !(local.Address.Equals(Address)
                || (local.Address.IsIPv4MappedToIPv6 && local.Address.MapToIPv4().Equals(Address))))
            {
                res.StatusCode = 404;
                return;
            }
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (string? k in ctx.Request.Headers.AllKeys)
                if (k is not null) headers[k.ToLowerInvariant()] = ctx.Request.Headers[k] ?? "";
            var raw = new List<(string, string)>();
            foreach (string? k in ctx.Request.Headers.AllKeys)
                if (k is not null)
                    foreach (var v in ctx.Request.Headers.GetValues(k) ?? []) raw.Add((k, v));
            byte[] bodyBytes = [];
            if (ctx.Request.HasEntityBody)
            {
                using var ms = new MemoryStream();
                await ctx.Request.InputStream.CopyToAsync(ms, timeout.Token);
                if (ms.Length > MaxBody) { res.StatusCode = 413; return; }
                bodyBytes = ms.ToArray();
            }
            var host = ctx.Request.Url?.Host.TrimEnd('.').ToLowerInvariant() ?? "";
            var req = new HttpRequest(ctx.Request.HttpMethod.ToUpperInvariant(), ctx.Request.Url?.AbsolutePath ?? "/",
                ctx.Request.Url?.PathAndQuery ?? "/", host, headers, raw,
                bodyBytes.Length <= 8192 ? Encoding.UTF8.GetString(bodyBytes) : "", bodyBytes);
            if (host.Length > 0 && ShouldProxy(req, host))
            {
                timeout.CancelAfter(TimeSpan.FromMinutes(5));
                await ProxyToListenerAsync(res, req, host, timeout.Token);
                return;
            }
            var (status, html) = await BuildResponseAsync(req, host, tls: true, timeout.Token);
            var bytes = Encoding.UTF8.GetBytes(html);
            res.StatusCode = status;
            res.ContentType = "text/html; charset=utf-8";
            res.Headers["Cache-Control"] = "no-store, max-age=0";
            res.Headers["Content-Security-Policy"] = Csp;
            res.Headers["X-Content-Type-Options"] = "nosniff";
            res.Headers["Referrer-Policy"] = "no-referrer";
            res.Headers["X-NetGuard"] = "blocked";
            res.KeepAlive = false;
            if (req.Method != "HEAD" && bytes.Length > 0)
            {
                res.ContentLength64 = bytes.Length;
                await res.OutputStream.WriteAsync(bytes, timeout.Token);
            }
        }
        catch (Exception ex)
        {
            log.LogDebug("Pagina de blocare (http.sys): {Message}", ex.Message);
        }
        finally
        {
            try { res.Close(); } catch { /* clientul a închis */ }
        }
    }

    /// <summary>
    /// Apelat de filtrul DNS înainte de a răspunde pentru un nume blocat: în modul http.sys, numele are nevoie de
    /// o legătură SNI (certificat) înainte ca browserul să se conecteze. Reclamele nu primesc (nu se navighează la ele).
    /// </summary>
    public void PrepareHost(string host, string? reason)
    {
        if (!Active || _httpSys is null) return;
        if (reason == "categorie: ads") return;
        if (_sniHosts.TryGetValue(host, out var e))
        {
            _sniHosts[host] = e with { LastUsed = DateTime.UtcNow };
            return;
        }
        lock (_sniLock)
        {
            if (_sniHosts.ContainsKey(host)) return;
            try
            {
                if (_sniHosts.Count >= MaxSniHosts)
                    foreach (var old in _sniHosts.OrderBy(x => x.Value.LastUsed).Take(MaxSniHosts / 5).ToList())
                        RemoveSni(old.Key, old.Value.Thumbprint);
                var cert = ca.IssueToMachineStore(host);
                HttpSysSni.Bind(host, cert.GetCertHash());
                _sniHosts[host] = (cert.Thumbprint, DateTime.UtcNow);
                cert.Dispose();
            }
            catch (Exception ex)
            {
                log.LogWarning("Pagina de blocare: legătura HTTPS pentru {Host} a eșuat: {Message}", host, ex.Message);
            }
        }
    }

    private void RemoveSni(string host, string thumbprint)
    {
        try { HttpSysSni.Unbind(host); } catch (Exception ex) { log.LogDebug("Unbind {Host}: {Message}", host, ex.Message); }
        BlockPageCa.RemoveFromMachineStore(thumbprint);
        _sniHosts.TryRemove(host, out _);
    }

    private void RemoveAllSni()
    {
        lock (_sniLock)
        {
            foreach (var kv in _sniHosts.ToList()) RemoveSni(kv.Key, kv.Value.Thumbprint);
            try { foreach (var (h, port) in HttpSysSni.List()) HttpSysSni.Unbind(h, port); }
            catch (Exception ex) { log.LogDebug("Curățarea legăturilor SNI: {Message}", ex.Message); }
            BlockPageCa.RemoveAllFromMachineStore();
        }
    }

    private bool IsBlocked(string host) => filter.Match(host) is not null;

    /// <summary>Motivul pe înțelesul utilizatorului: categoria sau descrierea regulii.</summary>
    private string? DescribeReason(string host)
    {
        var raw = filter.RecentBlockReason(host) ?? filter.Match(host);
        if (raw is null) return "Politica de securitate a organizației";
        var policy = _policy;
        if (raw.StartsWith("categorie: ", StringComparison.Ordinal))
        {
            var id = raw["categorie: ".Length..];
            var name = policy?.Categories.FirstOrDefault(c => c.Id == id)?.Name ?? id;
            return $"Categoria de site-uri „{name}”";
        }
        if (raw.StartsWith("link: ", StringComparison.Ordinal))
            return "Link periculos (malware / phishing) – " + raw["link: ".Length..];
        if (raw.StartsWith("virustotal: ", StringComparison.Ordinal))
        {
            var parts = raw["virustotal: ".Length..].Split('/');
            return parts.Length == 2
                ? $"Site periculos – semnalat de {parts[0]} din {parts[1]} motoare de securitate (VirusTotal)"
                : "Site periculos – semnalat de VirusTotal";
        }
        if (raw.StartsWith("domeniu: ", StringComparison.Ordinal))
        {
            var domain = raw["domeniu: ".Length..];
            var rule = policy?.Rules.FirstOrDefault(r => r.Type == RuleType.BlockDomain
                && RuleValidator.TryNormalize(r.Type, r.Value, out var v, out _) && v == domain);
            return string.IsNullOrWhiteSpace(rule?.Description)
                ? "Site restricționat de administrator"
                : $"Site restricționat de administrator – {rule.Description}";
        }
        return raw;
    }

    private string Token(string host) =>
        Convert.ToHexString(HMACSHA256.HashData(_tokenKey, Encoding.UTF8.GetBytes(host)))[..32];

    private async Task<BlockPageContext> HandleUnblockAsync(HttpRequest req, string host, bool tls, BlockPageContext context, CancellationToken ct)
    {
        var form = ParseForm(req.Body);
        // Același site (Origin) + token valid pentru acest domeniu: altfel e o cerere falsificată de altă pagină
        var expectedOrigin = (tls ? "https://" : "http://") + host;
        if (req.Headers.TryGetValue("origin", out var origin) && origin != "null" && !origin.Equals(expectedOrigin, StringComparison.OrdinalIgnoreCase))
            return context with { RequestSent = false, RequestError = "Cerere respinsă (origine invalidă)." };
        if (!form.TryGetValue("token", out var token) || !CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(token), Encoding.ASCII.GetBytes(Token(host))))
            return context with { RequestSent = false, RequestError = "Sesiunea a expirat. Reîncărcați pagina și încercați din nou." };

        if (_requests.TryGetValue(host, out var last) && DateTime.UtcNow - last < TimeSpan.FromMinutes(5))
            return context with { RequestSent = true }; // deja trimisă recent: nu dublăm alerta
        form.TryGetValue("reason", out var reason);
        reason = reason?.Trim();
        if (reason?.Length > 500) reason = reason[..500];
        try
        {
            await server.SendUnblockRequestAsync(new UnblockRequest(host, reason, context.Reason,
                NativeMethods.GetConsoleUser(), context.Reference), ct);
            _requests[host] = DateTime.UtcNow;
            log.LogInformation("Cerere de deblocare trimisă pentru {Host}", host);
            return context with { RequestSent = true };
        }
        catch (Exception ex)
        {
            log.LogWarning("Cererea de deblocare pentru {Host} nu a putut fi trimisă: {Message}", host, ex.Message);
            return context with { RequestSent = false, RequestError = "Serverul NetGuard nu poate fi contactat acum. Încercați mai târziu sau contactați administratorul." };
        }
    }

    // ───────────────────────── HTTP/1.1 minimal ─────────────────────────

    private sealed record HttpRequest(string Method, string Path, string Target, string? Host, Dictionary<string, string> Headers,
        List<(string Name, string Value)> RawHeaders, string Body, byte[] BodyBytes);

    private static Dictionary<string, string> ParseForm(string body)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var pair in body.Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            var i = pair.IndexOf('=');
            var k = WebUtility.UrlDecode(i < 0 ? pair : pair[..i]);
            var v = i < 0 ? "" : WebUtility.UrlDecode(pair[(i + 1)..]);
            result[k] = v;
        }
        return result;
    }

    private const string Csp = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";

    private static async Task WriteAsync(Stream s, int status, string html, CancellationToken ct, bool head = false)
    {
        var body = Encoding.UTF8.GetBytes(html);
        var reason = status switch { 200 => "OK", 400 => "Bad Request", _ => "Forbidden" };
        var headers =
            $"HTTP/1.1 {status} {reason}\r\n" +
            "Content-Type: text/html; charset=utf-8\r\n" +
            $"Content-Length: {body.Length}\r\n" +
            "Cache-Control: no-store, max-age=0\r\n" +
            $"Content-Security-Policy: {Csp}\r\n" +
            "X-Content-Type-Options: nosniff\r\n" +
            "Referrer-Policy: no-referrer\r\n" +
            "X-NetGuard: blocked\r\n" +
            "Connection: close\r\n\r\n";
        await s.WriteAsync(Encoding.ASCII.GetBytes(headers), ct);
        if (!head && body.Length > 0) await s.WriteAsync(body, ct);
        await s.FlushAsync(ct);
    }
}

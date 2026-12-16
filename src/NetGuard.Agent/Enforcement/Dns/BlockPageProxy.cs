using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Text;
using NetGuard.Shared;

namespace NetGuard.Agent.Enforcement.Dns;

/// <summary>
/// Blocare „doar pagina” (implicită pentru regulile de site): numele blocat e redirecționat spre serverul local,
/// dar numai deschiderea site-ului în browser primește pagina de blocare. Resursele pe care ALTE site-uri le încarcă
/// de pe domeniul blocat (scripturi, imagini, API-uri, butoane „Like”, cadre încorporate) sunt transmise nemodificat
/// la serverul real – site-urile care folosesc biblioteci de pe domeniul blocat funcționează în continuare.
///
/// Distincția vine din antetele Fetch Metadata trimise de browser (Sec-Fetch-Dest): „document” = utilizatorul
/// deschide pagina; „script”, „image”, „iframe”, „empty” (fetch/XHR) etc. = resursă încărcată de altă pagină.
/// Fără aceste antete (aplicații, browsere vechi, HTTP simplu) cererea e tratată ca deschidere de pagină → blocată.
/// Categoriile (reclame, malware…) și regulile marcate „blocare totală” blochează tot, inclusiv resursele.
/// </summary>
public sealed partial class BlockPageServer
{
    private static readonly HashSet<string> HopByHop = new(StringComparer.OrdinalIgnoreCase)
    {
        "host", "connection", "keep-alive", "proxy-connection", "proxy-authorization", "proxy-authenticate",
        "te", "trailer", "transfer-encoding", "upgrade", "content-length", "expect"
    };

    private HttpMessageInvoker? _upstreamClient;

    private HttpMessageInvoker UpstreamClient => _upstreamClient ??= new HttpMessageInvoker(new SocketsHttpHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false,
        AutomaticDecompression = DecompressionMethods.None,
        PooledConnectionLifetime = TimeSpan.FromMinutes(2),
        ConnectTimeout = TimeSpan.FromSeconds(10),
        ConnectCallback = async (ctx, ct) =>
        {
            var addresses = await Resolve(ctx.DnsEndPoint.Host, ct);
            if (addresses.Length == 0) throw new HttpRequestException($"Adresa reală a {ctx.DnsEndPoint.Host} nu a putut fi aflată");
            var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
            try
            {
                await socket.ConnectAsync(addresses, ctx.DnsEndPoint.Port, ct);
                return new NetworkStream(socket, ownsSocket: true);
            }
            catch
            {
                socket.Dispose();
                throw;
            }
        }
        // validarea certificatului serverului real rămâne cea implicită (strictă)
    });

    /// <summary>Cererea trebuie transmisă serverului real (resursă încărcată de alt site), nu blocată?</summary>
    private bool ShouldProxy(HttpRequest req, string host)
    {
        if (req.Path == BlockPage.RequestPath) return false;
        if (!req.Headers.TryGetValue("sec-fetch-dest", out var dest) || dest is "document" or "") return false;
        if (req.Headers.ContainsKey("upgrade")) return false; // WebSocket: nu e suportat prin proxy
        return IsPageOnly(host);
    }

    /// <summary>Numele e blocat doar de reguli de site fără „blocare totală” (nu de categorii)?</summary>
    private bool IsPageOnly(string host)
    {
        var reason = filter.Match(host);
        if (reason is null || !reason.StartsWith("domeniu: ", StringComparison.Ordinal)) return false;
        var domain = reason["domeniu: ".Length..];
        return !_fullBlockDomains.Contains(domain);
    }

    private volatile HashSet<string> _fullBlockDomains = new(StringComparer.Ordinal);

    private void UpdateModes(AgentPolicy policy) =>
        _fullBlockDomains = policy.Rules
            .Where(r => r.Type == RuleType.BlockDomain && r.BlockResources)
            .Select(r => RuleValidator.TryNormalize(r.Type, r.Value, out var v, out _) ? v : null)
            .OfType<string>().ToHashSet(StringComparer.Ordinal);

    private async Task<HttpResponseMessage> SendUpstreamAsync(HttpRequest req, string host, bool tls, CancellationToken ct)
    {
        var uri = new Uri($"{(tls ? "https" : "http")}://{host}{(req.Target.StartsWith('/') ? req.Target : "/")}");
        var msg = new HttpRequestMessage(new HttpMethod(req.Method), uri)
        {
            Version = HttpVersion.Version20,
            VersionPolicy = HttpVersionPolicy.RequestVersionOrLower
        };
        if (req.BodyBytes.Length > 0 || req.Method is "POST" or "PUT" or "PATCH")
            msg.Content = new ByteArrayContent(req.BodyBytes);
        foreach (var (name, value) in req.RawHeaders)
        {
            if (HopByHop.Contains(name)) continue;
            if (!msg.Headers.TryAddWithoutValidation(name, value))
                msg.Content?.Headers.TryAddWithoutValidation(name, value);
        }
        return await UpstreamClient.SendAsync(msg, ct);
    }

    private static IEnumerable<(string Name, string Value)> ResponseHeaders(HttpResponseMessage res)
    {
        foreach (var h in res.Headers.Concat(res.Content.Headers))
        {
            if (HopByHop.Contains(h.Key) || h.Key.Equals("alt-svc", StringComparison.OrdinalIgnoreCase)) continue;
            foreach (var v in h.Value) yield return (h.Key, v);
        }
    }

    /// <summary>Transmite cererea și scrie răspunsul pe conexiunea browserului (HTTP/1.1). Întoarce false dacă trebuie închisă.</summary>
    private async Task<bool> ProxyToStreamAsync(Stream stream, HttpRequest req, string host, bool tls, CancellationToken ct)
    {
        HttpResponseMessage res;
        try { res = await SendUpstreamAsync(req, host, tls, ct); }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or SocketException)
        {
            log.LogDebug("Proxy {Host}: {Message}", host, ex.Message);
            await WriteAsync(stream, 502, "", ct);
            return false;
        }
        using (res)
        {
            var noBody = req.Method == "HEAD" || (int)res.StatusCode is 204 or 304 or < 200;
            var length = res.Content.Headers.ContentLength;
            var sb = new StringBuilder($"HTTP/1.1 {(int)res.StatusCode} {res.ReasonPhrase ?? res.StatusCode.ToString()}\r\n");
            foreach (var (name, value) in ResponseHeaders(res)) sb.Append(name).Append(": ").Append(value).Append("\r\n");
            var chunked = !noBody && length is null;
            if (!noBody && length is not null) sb.Append($"Content-Length: {length}\r\n");
            if (chunked) sb.Append("Transfer-Encoding: chunked\r\n");
            sb.Append("\r\n");
            await stream.WriteAsync(Encoding.ASCII.GetBytes(sb.ToString()), ct);
            if (!noBody)
            {
                await using var body = await res.Content.ReadAsStreamAsync(ct);
                if (!chunked) await body.CopyToAsync(stream, ct);
                else
                {
                    var buf = new byte[16 * 1024];
                    int n;
                    while ((n = await body.ReadAsync(buf, ct)) > 0)
                    {
                        await stream.WriteAsync(Encoding.ASCII.GetBytes($"{n:X}\r\n"), ct);
                        await stream.WriteAsync(buf.AsMemory(0, n), ct);
                        await stream.WriteAsync("\r\n"u8.ToArray(), ct);
                    }
                    await stream.WriteAsync("0\r\n\r\n"u8.ToArray(), ct);
                }
            }
            await stream.FlushAsync(ct);
        }
        return !(req.Headers.TryGetValue("connection", out var c) && c.Contains("close", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Același proxy, pentru cererile primite prin http.sys.</summary>
    private async Task ProxyToListenerAsync(HttpListenerResponse output, HttpRequest req, string host, CancellationToken ct)
    {
        HttpResponseMessage res;
        try { res = await SendUpstreamAsync(req, host, tls: true, ct); }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or IOException or SocketException)
        {
            log.LogDebug("Proxy {Host}: {Message}", host, ex.Message);
            output.StatusCode = 502;
            return;
        }
        using (res)
        {
            output.StatusCode = (int)res.StatusCode;
            foreach (var (name, value) in ResponseHeaders(res))
            {
                try { output.Headers.Add(name, value); }
                catch (ArgumentException) { /* antet restricționat de HttpListener */ }
            }
            var noBody = req.Method == "HEAD" || (int)res.StatusCode is 204 or 304 or < 200;
            if (noBody) return;
            if (res.Content.Headers.ContentLength is { } length) output.ContentLength64 = length;
            else output.SendChunked = true;
            await using var body = await res.Content.ReadAsStreamAsync(ct);
            await body.CopyToAsync(output.OutputStream, ct);
        }
    }

    // ───────────────────────── Citirea cererilor HTTP/1.1 (cu keep-alive) ─────────────────────────

    private const int MaxBody = 20 * 1024 * 1024;

    /// <summary>Cititor cu buffer pe conexiunea browserului: antete, apoi corpul (Content-Length sau chunked).</summary>
    private sealed class RequestReader(Stream s)
    {
        private readonly byte[] _buf = new byte[32 * 1024];
        private int _start, _end;

        public async Task<HttpRequest?> ReadAsync(CancellationToken ct)
        {
            int headerEnd;
            while ((headerEnd = _buf.AsSpan(_start, _end - _start).IndexOf("\r\n\r\n"u8)) < 0)
            {
                if (_start > 0) { Buffer.BlockCopy(_buf, _start, _buf, 0, _end - _start); _end -= _start; _start = 0; }
                if (_end == _buf.Length) throw new InvalidDataException("antete prea mari");
                var n = await s.ReadAsync(_buf.AsMemory(_end), ct);
                if (n == 0) return null;
                _end += n;
            }
            var head = Encoding.Latin1.GetString(_buf, _start, headerEnd).Split("\r\n");
            _start += headerEnd + 4;
            var first = head[0].Split(' ');
            if (first.Length < 3) throw new InvalidDataException("cerere invalidă");
            var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var raw = new List<(string, string)>();
            foreach (var line in head.Skip(1))
            {
                var i = line.IndexOf(':');
                if (i <= 0) continue;
                var name = line[..i].Trim();
                var value = line[(i + 1)..].Trim();
                raw.Add((name, value));
                headers[name.ToLowerInvariant()] = headers.TryGetValue(name, out var prev) ? prev + ", " + value : value;
            }
            byte[] body = [];
            if (headers.TryGetValue("content-length", out var cl) && long.TryParse(cl, out var length) && length > 0)
            {
                if (length > MaxBody) throw new InvalidDataException("corp prea mare");
                body = await ReadExactAsync((int)length, ct);
            }
            else if (headers.TryGetValue("transfer-encoding", out var te) && te.Contains("chunked", StringComparison.OrdinalIgnoreCase))
                body = await ReadChunkedAsync(ct);
            headers.TryGetValue("host", out var host);
            var target = first[1];
            return new HttpRequest(first[0].ToUpperInvariant(), target.Split('?')[0], target, host, headers, raw,
                Encoding.UTF8.GetString(body.Length <= 8192 ? body : []), body);
        }

        private async Task<byte[]> ReadExactAsync(int length, CancellationToken ct)
        {
            var data = new byte[length];
            var have = Math.Min(_end - _start, length);
            Buffer.BlockCopy(_buf, _start, data, 0, have);
            _start += have;
            if (have < length) await s.ReadExactlyAsync(data.AsMemory(have), ct);
            return data;
        }

        private async Task<string> ReadLineAsync(CancellationToken ct)
        {
            int nl;
            while ((nl = _buf.AsSpan(_start, _end - _start).IndexOf("\r\n"u8)) < 0)
            {
                if (_start > 0) { Buffer.BlockCopy(_buf, _start, _buf, 0, _end - _start); _end -= _start; _start = 0; }
                if (_end == _buf.Length) throw new InvalidDataException("linie prea lungă");
                var n = await s.ReadAsync(_buf.AsMemory(_end), ct);
                if (n == 0) throw new IOException("conexiune închisă");
                _end += n;
            }
            var line = Encoding.ASCII.GetString(_buf, _start, nl);
            _start += nl + 2;
            return line;
        }

        private async Task<byte[]> ReadChunkedAsync(CancellationToken ct)
        {
            using var ms = new MemoryStream();
            while (true)
            {
                var size = Convert.ToInt32((await ReadLineAsync(ct)).Split(';')[0].Trim(), 16);
                if (size == 0)
                {
                    while ((await ReadLineAsync(ct)).Length > 0) { } // trailer
                    return ms.ToArray();
                }
                if (ms.Length + size > MaxBody) throw new InvalidDataException("corp prea mare");
                ms.Write(await ReadExactAsync(size, ct));
                await ReadLineAsync(ct);
            }
        }
    }
}

using System.Net;
using System.Net.Http.Json;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.Extensions.Options;
using NetGuard.Shared;

namespace NetGuard.Agent;

public sealed class AgentUnauthorizedException() : Exception("Serverul a respins identitatea agentului (401)");

/// <summary>
/// Comunicarea cu serverul. Impune HTTPS (cu excepția localhost) și validează serverul, în ordine:
///  1. certificate pinning pe amprenta certificatului (ServerCertSha256), dacă e configurat;
///  2. CA internă NetGuard fixată la înrolare (sau verificată prin ServerCaSha256) – lanț + nume;
///  3. altfel, validarea standard Windows.
/// mTLS: agentul se prezintă cu certificatul de client emis de CA internă (cheia privată rămâne pe stație).
/// </summary>
public sealed class ServerClient : IDisposable
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);
    private readonly AgentOptions _opt;
    private readonly ILogger<ServerClient> _log;
    private readonly Uri _baseUri;
    private readonly string _pin;
    private volatile HttpClient _http;
    private X509Certificate2? _clientCert;
    private X509Certificate2? _ca;
    private AgentIdentity? _identity;
    private IReadOnlyCollection<IPAddress> _serverAddresses = [];

    public ServerClient(IOptions<AgentOptions> options, ILogger<ServerClient> log)
    {
        _opt = options.Value;
        _log = log;
        _baseUri = new Uri(_opt.ServerUrl.TrimEnd('/') + "/");
        if (_baseUri.Scheme != Uri.UriSchemeHttps && !_baseUri.IsLoopback && !_opt.AllowInsecureHttp)
            throw new InvalidOperationException(
                "ServerUrl trebuie să folosească https:// (HTTP e permis doar pentru localhost sau cu AllowInsecureHttp=true).");
        _pin = Hex(_opt.ServerCertSha256);
        _http = Build();
    }

    public bool IsHttps => _baseUri.Scheme == Uri.UriSchemeHttps;
    public bool HasClientCertificate => _clientCert is not null;

    private static string Hex(string s) => s.Replace(":", "").Replace(" ", "").ToUpperInvariant();

    private HttpClient Build()
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            ConnectTimeout = TimeSpan.FromSeconds(10),
            SslOptions = new SslClientAuthenticationOptions
            {
                RemoteCertificateValidationCallback = ValidateServer,
                ClientCertificates = _clientCert is null ? null : new X509CertificateCollection { _clientCert },
                LocalCertificateSelectionCallback = (_, _, _, _, _) => _clientCert!
            }
        };
        if (_clientCert is null) handler.SslOptions.LocalCertificateSelectionCallback = null;
        var http = new HttpClient(handler) { BaseAddress = _baseUri, Timeout = TimeSpan.FromSeconds(30) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd($"NetGuard-Agent/{AgentInfo.Version}");
        if (_identity is not null)
        {
            http.DefaultRequestHeaders.Add(AgentHeaders.AgentId, _identity.AgentId.ToString());
            http.DefaultRequestHeaders.Add(AgentHeaders.AgentKey, _identity.AgentKey);
        }
        return http;
    }

    private void Rebuild()
    {
        var old = _http;
        _http = Build();
        // Cererile în curs pe vechiul client se termină singure; îl eliberăm puțin mai târziu
        _ = Task.Delay(TimeSpan.FromMinutes(2)).ContinueWith(_ => old.Dispose());
    }

    private bool ValidateServer(object sender, X509Certificate? cert, X509Chain? chain, SslPolicyErrors errors)
    {
        if (cert is null) return false;
        if (_pin.Length > 0)
        {
            var actual = Convert.ToHexString(SHA256.HashData(cert.GetRawCertData()));
            var ok = CryptographicOperations.FixedTimeEquals(System.Text.Encoding.ASCII.GetBytes(actual), System.Text.Encoding.ASCII.GetBytes(_pin));
            if (!ok) _log.LogError("Certificatul serverului NU corespunde amprentei configurate (posibil MITM)!");
            return ok;
        }
        var ca = _ca;
        if (ca is not null)
        {
            if ((errors & SslPolicyErrors.RemoteCertificateNameMismatch) != 0)
            {
                _log.LogError("Certificatul serverului nu e emis pentru {Host}", _baseUri.Host);
                return false;
            }
            using var leaf = X509CertificateLoader.LoadCertificate(cert.GetRawCertData());
            using var custom = new X509Chain();
            custom.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            custom.ChainPolicy.CustomTrustStore.Add(ca);
            custom.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            var valid = custom.Build(leaf) && custom.ChainElements[^1].Certificate.Thumbprint == ca.Thumbprint;
            if (!valid) _log.LogError("Certificatul serverului nu e emis de CA NetGuard fixată la înrolare (posibil MITM)!");
            return valid;
        }
        return errors == SslPolicyErrors.None;
    }

    public void SetIdentity(AgentIdentity id)
    {
        _identity = id;
        var h = _http.DefaultRequestHeaders;
        h.Remove(AgentHeaders.AgentId);
        h.Remove(AgentHeaders.AgentKey);
        h.Add(AgentHeaders.AgentId, id.AgentId.ToString());
        h.Add(AgentHeaders.AgentKey, id.AgentKey);
    }

    /// <summary>Fixează CA internă NetGuard pentru validarea serverului.</summary>
    public void SetTrustedCa(X509Certificate2? ca)
    {
        if (ca?.Thumbprint == _ca?.Thumbprint) return;
        _ca = ca;
        Rebuild();
    }

    public void SetClientCertificate(X509Certificate2? cert)
    {
        if (cert?.Thumbprint == _clientCert?.Thumbprint) return;
        _clientCert = cert;
        Rebuild();
    }

    /// <summary>
    /// Prima înrolare prin HTTPS cu CA internă: descarcă certificatul CA și îl acceptă doar dacă
    /// amprenta SHA-256 coincide cu cea configurată (ServerCaSha256, distribuită prin installer/GPO).
    /// </summary>
    public async Task<X509Certificate2> FetchPinnedCaAsync(CancellationToken ct)
    {
        var pin = Hex(_opt.ServerCaSha256);
        using var handler = new SocketsHttpHandler
        {
            // Conexiunea nu e încă de încredere: singurul lucru acceptat de aici e un certificat cu amprenta cunoscută
            SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true }
        };
        using var http = new HttpClient(handler) { BaseAddress = _baseUri, Timeout = TimeSpan.FromSeconds(20) };
        var der = await http.GetByteArrayAsync("api/agent/ca", ct);
        if (!CryptographicOperations.FixedTimeEquals(System.Text.Encoding.ASCII.GetBytes(Convert.ToHexString(SHA256.HashData(der))),
                System.Text.Encoding.ASCII.GetBytes(pin)))
            throw new CryptographicException("Certificatul CA primit NU corespunde amprentei ServerCaSha256 (posibil MITM)");
        return X509CertificateLoader.LoadCertificate(der);
    }

    /// <summary>IP-urile serverului – nu sunt blocate niciodată (inclusiv în izolare).</summary>
    public IReadOnlyCollection<IPAddress> ServerAddresses
    {
        get
        {
            try
            {
                var host = _baseUri.Host;
                var resolved = IPAddress.TryParse(host.Trim('[', ']'), out var ip) ? [ip] : Dns.GetHostAddresses(host);
                if (resolved.Length > 0) _serverAddresses = resolved;
            }
            catch (Exception ex)
            {
                _log.LogDebug(ex, "Nu am putut rezolva adresa serverului; folosesc ultima valoare cunoscută");
            }
            return _serverAddresses;
        }
    }

    public async Task<EnrollResponse> EnrollAsync(EnrollRequest req, CancellationToken ct)
    {
        using var res = await _http.PostAsJsonAsync("api/agent/enroll", req, Json, ct);
        if (res.StatusCode == HttpStatusCode.Unauthorized)
            throw new InvalidOperationException("Token de înrolare invalid.");
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<EnrollResponse>(Json, ct))!;
    }

    public async Task<CertificateResponse> RequestCertificateAsync(string csr, CancellationToken ct)
    {
        using var res = await _http.PostAsJsonAsync("api/agent/certificate", new NetGuard.Shared.CertificateRequest(csr), Json, ct);
        if (res.StatusCode == HttpStatusCode.Unauthorized) throw new AgentUnauthorizedException();
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<CertificateResponse>(Json, ct))!;
    }

    public async Task<TelemetryResponse> SendTelemetryAsync(TelemetryBatch batch, CancellationToken ct)
    {
        using var res = await _http.PostAsJsonAsync("api/agent/telemetry", batch, Json, ct);
        if (res.StatusCode == HttpStatusCode.Unauthorized) throw new AgentUnauthorizedException();
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<TelemetryResponse>(Json, ct))!;
    }

    public async Task<SignedPolicy> GetPolicyAsync(CancellationToken ct)
    {
        using var res = await _http.GetAsync("api/agent/policy", ct);
        if (res.StatusCode == HttpStatusCode.Unauthorized) throw new AgentUnauthorizedException();
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<SignedPolicy>(Json, ct))!;
    }

    public async Task<DomainVerdict> CheckDomainAsync(string domain, CancellationToken ct)
    {
        using var res = await _http.GetAsync($"api/agent/domain-check?d={Uri.EscapeDataString(domain)}", ct);
        if (res.StatusCode == HttpStatusCode.Unauthorized) throw new AgentUnauthorizedException();
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<DomainVerdict>(Json, ct))!;
    }

    public async Task<UrlVerdict> CheckUrlAsync(UrlCheckRequest req, CancellationToken ct)
    {
        using var res = await _http.PostAsJsonAsync("api/agent/url-check", req, Json, ct);
        if (res.StatusCode == HttpStatusCode.Unauthorized) throw new AgentUnauthorizedException();
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<UrlVerdict>(Json, ct))!;
    }

    public async Task<List<DownloadVerdict>> CheckDownloadsAsync(List<DownloadCheckItem> items, CancellationToken ct)
    {
        using var res = await _http.PostAsJsonAsync("api/agent/downloads/check", items, Json, ct);
        if (res.StatusCode == HttpStatusCode.Unauthorized) throw new AgentUnauthorizedException();
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<List<DownloadVerdict>>(Json, ct)) ?? [];
    }

    public async Task SendDownloadEventAsync(DownloadEventReport e, CancellationToken ct)
    {
        using var res = await _http.PostAsJsonAsync("api/agent/downloads/event", e, Json, ct);
        if (res.StatusCode == HttpStatusCode.Unauthorized) throw new AgentUnauthorizedException();
        res.EnsureSuccessStatusCode();
    }

    public async Task SendCommandResultAsync(Guid id, CommandResult result, CancellationToken ct)
    {
        using var res = await _http.PostAsJsonAsync($"api/agent/commands/{id}/result", result, Json, ct);
        if (res.StatusCode == HttpStatusCode.Unauthorized) throw new AgentUnauthorizedException();
        res.EnsureSuccessStatusCode();
    }

    /// <summary>Instantaneu pentru o vedere live din dashboard (Manager de activități / Servicii).</summary>
    public async Task SendLiveAsync<T>(string kind, T data, CancellationToken ct)
    {
        using var res = await _http.PostAsJsonAsync($"api/agent/live/{kind}", data, Json, ct);
        if (res.StatusCode == HttpStatusCode.Unauthorized) throw new AgentUnauthorizedException();
        res.EnsureSuccessStatusCode();
    }

    public async Task SendUnblockRequestAsync(UnblockRequest req, CancellationToken ct)
    {
        using var res = await _http.PostAsJsonAsync("api/agent/unblock-request", req, Json, ct);
        if (res.StatusCode == HttpStatusCode.Unauthorized) throw new AgentUnauthorizedException();
        res.EnsureSuccessStatusCode();
    }

    public async Task<byte[]> GetCategoryAsync(string id, CancellationToken ct)
    {
        using var res = await _http.GetAsync($"api/agent/categories/{Uri.EscapeDataString(id)}", ct);
        if (res.StatusCode == HttpStatusCode.Unauthorized) throw new AgentUnauthorizedException();
        res.EnsureSuccessStatusCode();
        return await res.Content.ReadAsByteArrayAsync(ct);
    }

    public void Dispose() => _http.Dispose();
}

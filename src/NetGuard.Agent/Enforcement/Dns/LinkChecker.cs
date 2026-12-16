using System.Collections.Concurrent;
using Microsoft.Extensions.Options;
using NetGuard.Shared;

namespace NetGuard.Agent.Enforcement.Dns;

/// <summary>
/// Verificarea site-urilor înainte de deschidere: pentru un nume încă necunoscut, filtrul DNS întreabă serverul NetGuard
/// (care consultă VirusTotal și păstrează verdictul pentru toată organizația) și abia apoi răspunde. Un site periculos
/// primește pagina de blocare. Fail-open: dacă serverul nu răspunde în timp util, site-ul se deschide normal.
/// Cheia VirusTotal rămâne pe server; stația trimite doar numele domeniului.
/// </summary>
public sealed class LinkChecker(ServerClient server, DnsFilter filter, IOptions<AgentOptions> options, ILogger<LinkChecker> log)
{
    private readonly string _serverHost = Uri.TryCreate(options.Value.ServerUrl, UriKind.Absolute, out var u) ? u.Host.ToLowerInvariant() : "";
    private volatile LinkCheckSettings? _settings;
    private readonly ConcurrentDictionary<string, (string? Reason, DateTime Expires)> _cache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, Task<string?>> _inflight = new(StringComparer.Ordinal);

    public bool Enabled => _settings is { BlockBeforeOpen: true };

    public void Configure(LinkCheckSettings? settings)
    {
        if (settings?.BlockBeforeOpen != _settings?.BlockBeforeOpen)
            log.LogInformation(settings is { BlockBeforeOpen: true }
                ? "Verificarea site-urilor înainte de deschidere (VirusTotal) e activă"
                : "Verificarea site-urilor înainte de deschidere e dezactivată");
        _settings = settings;
    }

    /// <summary>Motivul blocării („virustotal: 5/94”) sau null dacă site-ul poate fi deschis.</summary>
    public async Task<string?> CheckAsync(string name, CancellationToken ct)
    {
        var settings = _settings;
        if (settings is not { BlockBeforeOpen: true }) return null;
        name = name.TrimEnd('.').ToLowerInvariant();
        if (DomainUtil.IsInternal(name) || !RuleValidator.IsValidDomain(name) || filter.IsAllowed(name)) return null;
        var domain = DomainUtil.BaseDomain(name);
        // Numele serverului NetGuard: verificarea lui ar porni o buclă (agentul îl rezolvă ca să întrebe serverul)
        if (_serverHost.Length > 0 && (name == _serverHost || domain == DomainUtil.BaseDomain(_serverHost))) return null;
        if (_cache.TryGetValue(domain, out var c) && c.Expires > DateTime.UtcNow) return c.Reason;
        if (_cache.Count > 20_000) _cache.Clear();

        var task = _inflight.GetOrAdd(domain, d => QueryAsync(d));
        try
        {
            return await task.WaitAsync(TimeSpan.FromMilliseconds(Math.Clamp(settings.TimeoutMs, 500, 10_000)), ct);
        }
        catch (TimeoutException)
        {
            return null; // fail-open: verdictul vine mai târziu (rămâne în cache pentru următoarele accesări)
        }
    }

    private async Task<string?> QueryAsync(string domain)
    {
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
            var v = await server.CheckDomainAsync(domain, timeout.Token);
            string? reason = v.Verdict == DomainVerdict.Malicious_ ? $"virustotal: {v.Malicious}/{v.Total}" : null;
            var ttl = v.Verdict switch
            {
                DomainVerdict.Malicious_ => TimeSpan.FromHours(24),
                DomainVerdict.Clean or DomainVerdict.Suspicious => TimeSpan.FromHours(6),
                DomainVerdict.Disabled => TimeSpan.FromMinutes(10),
                _ => TimeSpan.FromMinutes(5) // necunoscut: serverul îl verifică în fundal
            };
            _cache[domain] = (reason, DateTime.UtcNow + ttl);
            if (reason is not null)
            {
                filter.AddThreat(domain, reason);
                log.LogWarning("Site periculos blocat înainte de deschidere: {Domain} ({Reason})", domain, reason);
            }
            return reason;
        }
        catch (Exception ex)
        {
            log.LogDebug("Verificarea {Domain} a eșuat: {Message}", domain, ex.Message);
            _cache[domain] = (null, DateTime.UtcNow.AddMinutes(1));
            return null;
        }
        finally
        {
            _inflight.TryRemove(domain, out _);
        }
    }
}

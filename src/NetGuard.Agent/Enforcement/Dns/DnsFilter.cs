using NetGuard.Shared;
using System.Collections.Concurrent;

namespace NetGuard.Agent.Enforcement.Dns;

/// <summary>
/// Decide dacă un nume DNS e blocat: domenii din reguli (cu toate subdomeniile) și categorii.
/// Potrivirea se face pe sufixe de etichete (a.b.example.com → b.example.com → example.com), deci
/// orice subdomeniu al unui domeniu blocat e blocat automat – fără limitarea fișierului hosts.
/// </summary>
public sealed class DnsFilter
{
    private volatile Snapshot _state = new([], [], []);
    private readonly ConcurrentDictionary<string, (string Reason, DateTime At)> _recent = new(StringComparer.Ordinal);
    /// <summary>Site-uri periculoase (VirusTotal): din politică și găsite de verificarea înainte de deschidere.</summary>
    private volatile ConcurrentDictionary<string, string> _threats = new(StringComparer.Ordinal);

    public void UpdateThreats(IEnumerable<ThreatDomain> threats)
    {
        var d = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);
        foreach (var t in threats) d[t.Domain] = $"virustotal: {t.Malicious}/{t.Total}";
        _threats = d;
    }

    public void AddThreat(string domain, string reason) => _threats[domain] = reason;

    /// <summary>Blocări temporare pentru un nume exact (link periculos deschis dintr-un program).</summary>
    private readonly ConcurrentDictionary<string, (string Reason, DateTime Until)> _temporary = new(StringComparer.Ordinal);

    public void AddTemporary(string host, string reason, TimeSpan duration) =>
        _temporary[host.TrimEnd('.').ToLowerInvariant()] = (reason, DateTime.UtcNow + duration);

    public bool IsAllowed(string name) => IsAllowed(name.TrimEnd('.').ToLowerInvariant(), _state.Allowed);

    private sealed record Snapshot(HashSet<string> Domains, List<(string Id, HashSet<string> Set)> Categories, HashSet<string> Allowed);

    public bool HasRules => _state.Domains.Count > 0 || _state.Categories.Count > 0 || !_threats.IsEmpty || !_temporary.IsEmpty;

    /// <param name="allowed">Excepții (reguli AllowDomain): domeniul și subdomeniile lui nu sunt blocate niciodată.</param>
    public void Update(IEnumerable<string> domains, IEnumerable<(string Id, HashSet<string> Set)> categories, IEnumerable<string>? allowed = null) =>
        _state = new Snapshot(domains.ToHashSet(StringComparer.Ordinal), categories.ToList(),
            (allowed ?? []).ToHashSet(StringComparer.Ordinal));

    /// <summary>Numele (sau un domeniu părinte) e într-o excepție?</summary>
    public static bool IsAllowed(string name, IReadOnlySet<string> allowed)
    {
        if (allowed.Count == 0) return false;
        for (var c = name; ; )
        {
            if (allowed.Contains(c)) return true;
            var dot = c.IndexOf('.');
            if (dot < 0) return false;
            c = c[(dot + 1)..];
        }
    }

    /// <summary>Motivul blocării (ex. "domeniu: example.com", "categorie: ads") sau null.</summary>
    public string? Match(string name)
    {
        name = name.TrimEnd('.').ToLowerInvariant();
        if (name.Length == 0) return null;
        var s = _state;
        if (IsAllowed(name, s.Allowed)) return null; // excepțiile au prioritate
        if (!_temporary.IsEmpty && _temporary.TryGetValue(name, out var temp))
        {
            if (temp.Until > DateTime.UtcNow) return Remember(name, temp.Reason);
            _temporary.TryRemove(name, out _);
        }
        var candidate = name;
        while (true)
        {
            if (s.Domains.Contains(candidate)) return Remember(name, $"domeniu: {candidate}");
            if (_threats.TryGetValue(candidate, out var threat)) return Remember(name, threat);
            foreach (var (id, set) in s.Categories)
                if (set.Contains(candidate)) return Remember(name, $"categorie: {id}");
            var dot = candidate.IndexOf('.');
            if (dot < 0 || candidate.IndexOf('.', dot + 1) < 0) return null; // nu urcăm până la TLD
            candidate = candidate[(dot + 1)..];
        }
    }

    private string Remember(string name, string reason)
    {
        if (_recent.Count > 5000)
            foreach (var kv in _recent.Where(k => DateTime.UtcNow - k.Value.At > TimeSpan.FromMinutes(2)).ToList())
                _recent.TryRemove(kv.Key, out _);
        _recent[name] = (reason, DateTime.UtcNow);
        return reason;
    }

    /// <summary>Pentru telemetrie: a fost numele blocat recent de filtru? (evenimentul ETW vine după răspuns)</summary>
    public string? RecentBlockReason(string name) =>
        _recent.TryGetValue(name, out var v) && DateTime.UtcNow - v.At < TimeSpan.FromMinutes(1) ? v.Reason : null;
}

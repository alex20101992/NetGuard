using System.Collections.Concurrent;
using System.Net;
using Microsoft.Diagnostics.Tracing;
using NetGuard.Shared;

namespace NetGuard.Agent.Monitoring;

/// <summary>
/// Procesează interogările DNS (ETW Microsoft-Windows-DNS-Client, evenimentul 3008 = interogare finalizată).
/// Construiește harta IP → domeniu, folosită pentru a afișa "ce site" e în spatele fiecărei conexiuni.
/// </summary>
public sealed class DnsMonitor(ProcessCache processes, EventQueue queue, Enforcement.Dns.DnsFilter filter)
{
    private const int QueryCompletedEventId = 3008;
    private const int MaxEntries = 50_000;

    private readonly ConcurrentDictionary<string, (string Domain, DateTime Seen)> _ipToDomain = new();

    /// <summary>Notificare pentru fiecare domeniu interogat (folosită de enforcer pentru subdomenii).</summary>
    public event Action<string, IReadOnlyList<IPAddress>>? QueryObserved;

    public static bool IsAdministrator() => Elevation.IsAdministrator();

    public string? LookupDomain(IPAddress ip)
    {
        var key = (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString();
        return _ipToDomain.TryGetValue(key, out var v) ? v.Domain : null;
    }

    /// <summary>Zgomot fără valoare de securitate: localhost, nume fără punct (NetBIOS/LLMNR), reverse lookup.</summary>
    internal static bool IsNoise(string name) =>
        name == "localhost" || !name.Contains('.') ||
        name.EndsWith(".in-addr.arpa", StringComparison.Ordinal) || name.EndsWith(".ip6.arpa", StringComparison.Ordinal);

    public void Handle(TraceEvent data)
    {
        if ((int)data.ID != QueryCompletedEventId) return;

        var name = (data.PayloadByName("QueryName") as string ?? "").TrimEnd('.').ToLowerInvariant();
        if (name.Length == 0) return;
        var results = data.PayloadByName("QueryResults") as string ?? "";
        // QueryStatus e uint: conversie fără overflow pentru coduri mari
        var status = unchecked((int)Convert.ToInt64(data.PayloadByName("QueryStatus") ?? 0));

        // Format QueryResults: "type:  5 cname.example.net;1.2.3.4;::ffff:1.2.3.4;"
        var ips = new List<IPAddress>();
        foreach (var token in results.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (!IPAddress.TryParse(token, out var ip)) continue;
            if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
            ips.Add(ip);
            _ipToDomain[ip.ToString()] = (name, DateTime.UtcNow);
        }
        if (_ipToDomain.Count > MaxEntries) Prune();

        // Enforcer-ul vede toate interogările (inclusiv subdomenii blocate), dar raportăm doar ce e relevant
        QueryObserved?.Invoke(name, ips);
        if (IsNoise(name)) return;

        var (procName, _) = processes.Get(data.ProcessID);
        queue.EnqueueDns(new DnsQueryEvent
        {
            Timestamp = new DateTimeOffset(data.TimeStamp.ToUniversalTime(), TimeSpan.Zero),
            QueryName = name,
            Results = string.Join(", ", ips),
            Pid = data.ProcessID,
            ProcessName = procName,
            Status = status,
            BlockedBy = filter.RecentBlockReason(name)
        });
    }

    private void Prune()
    {
        foreach (var kv in _ipToDomain.OrderBy(k => k.Value.Seen).Take(MaxEntries / 4))
            _ipToDomain.TryRemove(kv.Key, out _);
    }
}

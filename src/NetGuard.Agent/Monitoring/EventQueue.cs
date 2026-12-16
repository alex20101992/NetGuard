using System.Collections.Concurrent;
using NetGuard.Shared;

namespace NetGuard.Agent.Monitoring;

/// <summary>
/// Buffer în memorie pentru evenimentele care așteaptă trimiterea la server.
/// Plafonat ca să nu consume memorie nelimitat când serverul e indisponibil (cele mai vechi se pierd).
/// Faza 2: persistare în SQLite local pentru zero pierderi offline.
/// </summary>
public sealed class EventQueue
{
    private const int MaxConnections = 50_000;
    private const int MaxDns = 50_000;

    private readonly ConcurrentQueue<ConnectionEvent> _connections = new();
    private readonly ConcurrentQueue<DnsQueryEvent> _dns = new();
    public long Dropped { get; private set; }

    public void EnqueueConnection(ConnectionEvent e)
    {
        _connections.Enqueue(e);
        while (_connections.Count > MaxConnections && _connections.TryDequeue(out _)) Dropped++;
    }

    public void EnqueueDns(DnsQueryEvent e)
    {
        _dns.Enqueue(e);
        while (_dns.Count > MaxDns && _dns.TryDequeue(out _)) Dropped++;
    }

    public List<ConnectionEvent> TakeConnections(int max)
    {
        var list = new List<ConnectionEvent>(Math.Min(max, _connections.Count));
        while (list.Count < max && _connections.TryDequeue(out var e)) list.Add(e);
        return list;
    }

    public List<DnsQueryEvent> TakeDns(int max)
    {
        var list = new List<DnsQueryEvent>(Math.Min(max, _dns.Count));
        while (list.Count < max && _dns.TryDequeue(out var e)) list.Add(e);
        return list;
    }

    /// <summary>Repune evenimentele în coadă dacă trimiterea a eșuat.</summary>
    public void Requeue(IEnumerable<ConnectionEvent> conns, IEnumerable<DnsQueryEvent> dns)
    {
        foreach (var c in conns) EnqueueConnection(c);
        foreach (var d in dns) EnqueueDns(d);
    }
}

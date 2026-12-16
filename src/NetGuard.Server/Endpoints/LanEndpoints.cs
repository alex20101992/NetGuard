using System.Collections.Concurrent;
using System.Linq.Expressions;
using System.Net;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Detection;
using NetGuard.Shared;

namespace NetGuard.Server.Endpoints;

/// <summary>
/// Rețeaua locală văzută de o stație: adresele din LAN (și grupurile multicast / broadcast) cu care stația a comunicat,
/// pe ce porturi, prin ce aplicații, de câte ori și cât de util e fiecare serviciu (SSDP, SMB, Delivery Optimization…).
/// Blocarea se face prin regulile obișnuite (BlockIp / BlockPort / BlockApp), afișate aici ca „blocat”.
/// </summary>
public static class LanEndpoints
{
    private static readonly string[] Prefixes =
    [
        "10.", "192.168.", "169.254.", "255.", "fe80", "fc", "fd", "ff", "::ffff:",
        .. Enumerable.Range(16, 16).Select(i => $"172.{i}."),
        .. Enumerable.Range(224, 16).Select(i => $"{i}."),
    ];

    /// <summary>Filtrul SQL (aproximativ) pentru adresele locale; verificarea exactă se face după grupare (LanServices.Kind).</summary>
    private static Expression<Func<ConnectionRecord, bool>> LocalFilter()
    {
        var c = Expression.Parameter(typeof(ConnectionRecord), "c");
        var addr = Expression.Property(c, nameof(ConnectionRecord.RemoteAddress));
        var startsWith = typeof(string).GetMethod(nameof(string.StartsWith), [typeof(string)])!;
        Expression? body = null;
        foreach (var p in Prefixes)
        {
            var call = Expression.Call(addr, startsWith, Expression.Constant(p));
            body = body is null ? call : Expression.OrElse(body, call);
        }
        return Expression.Lambda<Func<ConnectionRecord, bool>>(body!, c);
    }

    private static readonly ConcurrentDictionary<string, (string? Name, DateTime Until)> Ptr = new();

    private static (bool Reliable, DateTime Until) _ptrCheck;

    /// <summary>
    /// Unii furnizori de internet răspund cu nume inventate (ex. „…nxdomain…”) la orice adresă privată: întrebăm de o adresă
    /// care sigur nu există; dacă primește nume, numele din DNS nu sunt folosite.
    /// </summary>
    private static async Task<bool> PtrReliableAsync()
    {
        if (_ptrCheck.Until > DateTime.UtcNow) return _ptrCheck.Reliable;
        var fake = await LookupAsync("10.254.253.252");
        _ptrCheck = (fake is null, DateTime.UtcNow.AddHours(1));
        return _ptrCheck.Reliable;
    }

    /// <summary>Numele din DNS (PTR) al unei adrese locale, cu timp scurt și cache (routerul / serverul DNS local le știe des).</summary>
    private static async Task<string?> ReverseAsync(string address)
    {
        if (!await PtrReliableAsync()) return null;
        if (Ptr.TryGetValue(address, out var c) && c.Until > DateTime.UtcNow) return c.Name;
        var name = await LookupAsync(address);
        if (name is not null && name.Contains("nxdomain", StringComparison.OrdinalIgnoreCase)) name = null;
        if (Ptr.Count > 20_000) Ptr.Clear();
        Ptr[address] = (name, DateTime.UtcNow.AddHours(name is null ? 1 : 6));
        return name;
    }

    private static async Task<string?> LookupAsync(string address)
    {
        string? name = null;
        try
        {
            var task = Dns.GetHostEntryAsync(address);
            if (await Task.WhenAny(task, Task.Delay(600)) == task && task.IsCompletedSuccessfully)
            {
                var h = task.Result.HostName;
                if (!string.IsNullOrWhiteSpace(h) && h != address) name = h;
            }
        }
        catch { /* fără PTR */ }
        return name;
    }

    public static void MapLanEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);

        api.MapGet("/agents/{id:guid}/lan", async (Guid id, NetGuardDb db, int? hours, DateTime? from, DateTime? to) =>
        {
            var agent = await db.Agents.AsNoTracking().FirstOrDefaultAsync(a => a.Id == id);
            if (agent is null) return Results.NotFound();
            var until = to?.ToUniversalTime() ?? DateTime.UtcNow;
            var since = from?.ToUniversalTime() ?? until.AddHours(-Math.Clamp(hours ?? 24, 1, 24 * 31));

            var flows = await db.Connections.AsNoTracking()
                .Where(c => c.AgentId == id && c.Timestamp >= since && c.Timestamp <= until && c.Direction != TrafficDirection.Listen)
                .Where(LocalFilter())
                .GroupBy(c => new
                {
                    c.RemoteAddress, c.Direction, c.Protocol, c.ProcessName,
                    Port = c.Direction == TrafficDirection.Inbound ? c.LocalPort : c.RemotePort
                })
                .Select(g => new Raw(g.Key.RemoteAddress, g.Key.Direction, g.Key.Protocol, g.Key.ProcessName, g.Key.Port,
                    g.Sum(c => c.EventType == ConnectionEventType.Opened ? 1 : 0),
                    g.Min(c => c.Timestamp), g.Max(c => c.Timestamp),
                    g.Sum(c => c.BytesSent), g.Sum(c => c.BytesReceived),
                    g.Max(c => c.ProcessPath),
                    g.Max(c => c.Direction == TrafficDirection.Inbound ? c.RemotePort : c.LocalPort),
                    g.Max(c => c.LocalAddress)))
                .ToListAsync();

            var local = flows.Where(f => LanServices.Kind(f.RemoteAddress) is not null).ToList();
            var stations = await db.Agents.AsNoTracking().Where(a => a.LastIp != null)
                .Select(a => new { a.Id, a.Hostname, a.LastIp }).ToListAsync();
            var addresses = local.Select(f => f.RemoteAddress).Distinct().ToList();
            var names = new Dictionary<string, string?>();
            foreach (var chunk in addresses.Where(a => LanServices.Kind(a) == "local").Take(200).Chunk(25))
            {
                var resolved = await Task.WhenAll(chunk.Select(async a => (a, await ReverseAsync(a))));
                foreach (var (a, n) in resolved) names[a] = n;
            }

            static FlowDto ToFlow(Raw f)
            {
                var protocol = f.Protocol.ToString();
                // Un flux văzut doar la închidere (sondaj) contează ca o conexiune
                return new FlowDto(f.Direction.ToString(), protocol, f.Port, f.PeerPort, f.ProcessName, f.Path, Math.Max(f.Count, 1),
                    f.First, f.Last, f.Sent, f.Received, LanServices.Describe(f.Port, protocol), f.LocalAddress);
            }

            var peers = local.GroupBy(f => f.RemoteAddress).Select(g =>
            {
                var list = g.Select(f => ToFlow(f)).OrderBy(f => LanServices.Rank(f.Service.Usefulness)).ThenByDescending(f => f.Count).ToList();
                var station = stations.FirstOrDefault(s => s.LastIp == g.Key && s.Id != id);
                var kind = LanServices.Kind(g.Key)!;
                return new
                {
                    address = g.Key, kind,
                    name = station?.Hostname ?? LanServices.WellKnownAddress(g.Key) ?? names.GetValueOrDefault(g.Key),
                    stationId = station?.Id,
                    connections = list.Sum(f => f.Count),
                    inbound = list.Where(f => f.Direction == "Inbound").Sum(f => f.Count),
                    outbound = list.Where(f => f.Direction != "Inbound").Sum(f => f.Count),
                    firstSeen = list.Min(f => f.First), lastSeen = list.Max(f => f.Last),
                    bytesSent = list.Sum(f => f.BytesSent), bytesReceived = list.Sum(f => f.BytesReceived),
                    usefulness = list.MinBy(f => LanServices.Rank(f.Service.Usefulness))!.Service.Usefulness,
                    processes = list.Select(f => f.Process).Distinct().ToList(),
                    flows = list
                };
            }).OrderByDescending(p => p.connections).ToList();

            // Rezumat pe servicii: cât trafic local face fiecare serviciu și cât de util e
            var services = local.Select(f => (Flow: ToFlow(f), f.RemoteAddress))
                .GroupBy(x => (x.Flow.Port, x.Flow.Protocol, Dir: x.Flow.Direction == "Inbound" ? "Inbound" : "Outbound"))
                .Select(g => new
                {
                    port = g.Key.Port, protocol = g.Key.Protocol, direction = g.Key.Dir, service = g.First().Flow.Service,
                    connections = g.Sum(x => x.Flow.Count), peers = g.Select(x => x.RemoteAddress).Distinct().Count(),
                    processes = g.Select(x => x.Flow.Process).Distinct().ToList(),
                    lastSeen = g.Max(x => x.Flow.Last)
                })
                .OrderBy(s => LanServices.Rank(s.service.Usefulness)).ThenByDescending(s => s.connections).ToList();

            // Regulile de blocare care privesc stația (proprii, ale grupurilor ei, globale)
            var groupIds = await db.GroupMembers.AsNoTracking().Where(m => m.AgentId == id).Select(m => m.GroupId).ToListAsync();
            var groups = await db.Groups.AsNoTracking().ToDictionaryAsync(g => g.Id, g => g.Name);
            var rules = (await db.Rules.AsNoTracking()
                    .Where(r => r.Enabled && (r.Type == RuleType.BlockIp || r.Type == RuleType.BlockPort || r.Type == RuleType.BlockApp) &&
                                ((r.AgentId == null && r.GroupId == null) || r.AgentId == id || (r.GroupId != null && groupIds.Contains(r.GroupId.Value))))
                    .ToListAsync())
                .Select(r => new
                {
                    r.Id, type = r.Type.ToString(), r.Value, direction = r.Direction.ToString(), protocol = r.Protocol.ToString(), r.Description,
                    scope = r.AgentId == id ? "stația" : r.GroupId is { } gid ? $"grupul {groups.GetValueOrDefault(gid) ?? gid.ToString()}" : "toate stațiile"
                }).ToList();

            return Results.Ok(new
            {
                since, until, agentIp = agent.LastIp, peers, services, rules,
                totals = new
                {
                    peers = peers.Count(p => p.kind == "local"), groups = peers.Count(p => p.kind != "local"),
                    connections = peers.Sum(p => p.connections), inbound = peers.Sum(p => p.inbound),
                    risky = peers.Count(p => p.usefulness is "risc" or "nerecomandat")
                }
            });
        });
    }

    private sealed record Raw(string RemoteAddress, TrafficDirection Direction, NetProtocol Protocol, string ProcessName, int Port, int Count,
        DateTime First, DateTime Last, long Sent, long Received, string? Path, int PeerPort, string LocalAddress);

    public sealed record FlowDto(string Direction, string Protocol, int Port, int PeerPort, string Process, string? ProcessPath, int Count,
        DateTime First, DateTime Last, long BytesSent, long BytesReceived, LanServices.LanService Service, string LocalAddress);
}

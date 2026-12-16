using System.Collections.Concurrent;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Shared;

namespace NetGuard.Server.Services;

/// <summary>Hub SignalR pentru dashboard (doar admini autentificați).</summary>
[Authorize]
public class LiveHub : Hub;

/// <summary>Ultimul instantaneu de rețea al fiecărei stații (în memorie).</summary>
public class LiveState
{
    private readonly ConcurrentDictionary<Guid, NetworkSnapshot> _snapshots = new();

    public void SetSnapshot(Guid agentId, NetworkSnapshot snapshot) => _snapshots[agentId] = snapshot;
    public NetworkSnapshot? GetSnapshot(Guid agentId) => _snapshots.GetValueOrDefault(agentId);
    public void Remove(Guid agentId)
    {
        _snapshots.TryRemove(agentId, out _);
        foreach (var k in _live.Keys.Where(k => k.Agent == agentId)) _live.TryRemove(k, out _);
        foreach (var k in _requested.Keys.Where(k => k.Agent == agentId)) _requested.TryRemove(k, out _);
    }

    // Vederile live (Manager de activități / Servicii): cerute cât timp dashboard-ul le afișează
    public static readonly string[] LiveKinds = ["tasks", "services"];
    private readonly ConcurrentDictionary<(Guid Agent, string Kind), DateTime> _requested = new();
    private readonly ConcurrentDictionary<(Guid Agent, string Kind), (DateTime At, object Data)> _live = new();

    public void RequestLive(Guid agentId, string kind) => _requested[(agentId, kind)] = DateTime.UtcNow.AddSeconds(20);

    public List<string>? LiveRequests(Guid agentId)
    {
        var now = DateTime.UtcNow;
        var list = _requested.Where(kv => kv.Key.Agent == agentId && kv.Value > now).Select(kv => kv.Key.Kind).ToList();
        return list.Count == 0 ? null : list;
    }

    public void SetLive(Guid agentId, string kind, object data) => _live[(agentId, kind)] = (DateTime.UtcNow, data);

    public (DateTime At, object Data)? GetLive(Guid agentId, string kind) =>
        _live.TryGetValue((agentId, kind), out var v) && v.At > DateTime.UtcNow.AddMinutes(-10) ? v : null;
}

public class SettingsStore(NetGuardDb db)
{
    public const string PolicyRevisionKey = "PolicyRevision";
    public const string EnrollmentTokenKey = "EnrollmentToken";
    public const string ThreatIntelAutoBlockKey = "ThreatIntelAutoBlock";
    /// <summary>Coduri de țară (separate prin virgulă) pentru care orice conexiune generează o alertă.</summary>
    public const string GeoWatchKey = "GeoWatchCountries";
    /// <summary>Șablonul paginii de blocare (JSON BlockPageTemplate).</summary>
    public const string BlockPageKey = "BlockPage";

    public async Task<NetGuard.Shared.BlockPageTemplate> GetBlockPageAsync()
    {
        var raw = await GetAsync(BlockPageKey);
        if (string.IsNullOrEmpty(raw)) return new();
        try { return System.Text.Json.JsonSerializer.Deserialize<NetGuard.Shared.BlockPageTemplate>(raw, BlockPageJson) ?? new(); }
        catch (System.Text.Json.JsonException) { return new(); }
    }

    public Task SetBlockPageAsync(NetGuard.Shared.BlockPageTemplate t) =>
        SetAsync(BlockPageKey, System.Text.Json.JsonSerializer.Serialize(t, BlockPageJson));

    private static readonly System.Text.Json.JsonSerializerOptions BlockPageJson = new(System.Text.Json.JsonSerializerDefaults.Web);

    public async Task<string?> GetAsync(string key) =>
        (await db.Settings.FindAsync(key))?.Value;

    public async Task SetAsync(string key, string value)
    {
        var s = await db.Settings.FindAsync(key);
        if (s is null) db.Settings.Add(new Setting { Key = key, Value = value });
        else s.Value = value;
        await db.SaveChangesAsync();
    }

    public async Task<long> GetPolicyRevisionAsync() =>
        long.TryParse(await GetAsync(PolicyRevisionKey), out var r) ? r : 1;

    public async Task<long> BumpPolicyRevisionAsync()
    {
        var next = await GetPolicyRevisionAsync() + 1;
        await SetAsync(PolicyRevisionKey, next.ToString());
        return next;
    }
}

public class AuditService(NetGuardDb db, IHttpContextAccessor http, Notifications.NotificationService notifier)
{
    public async Task LogAsync(string action, string details, string? user = null)
    {
        var ctx = http.HttpContext;
        var entry = new AuditEntry
        {
            Timestamp = DateTime.UtcNow,
            User = user ?? ctx?.User.Identity?.Name ?? "system",
            Action = action,
            Details = details.Length > 2000 ? details[..2000] : details,
            Ip = ctx?.Connection.RemoteIpAddress?.ToString()
        };
        db.Audit.Add(entry);
        await db.SaveChangesAsync();
        notifier.PublishAudit(entry);
    }
}

/// <summary>Șterge telemetria mai veche decât perioada de retenție (minimizarea datelor, GDPR).</summary>
public class RetentionService(IServiceScopeFactory scopes, IConfiguration config, ILogger<RetentionService> log)
    : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var days = config.GetValue("NetGuard:RetentionDays", 30);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                using var scope = scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
                var cutoff = DateTime.UtcNow.AddDays(-days);
                var c = await db.Connections.Where(x => x.Timestamp < cutoff).ExecuteDeleteAsync(ct);
                var d = await db.DnsQueries.Where(x => x.Timestamp < cutoff).ExecuteDeleteAsync(ct);
                await db.Processes.Where(x => x.SeenAt < cutoff).ExecuteDeleteAsync(ct);
                await db.ProcessStarts.Where(x => x.Timestamp < cutoff).ExecuteDeleteAsync(ct);
                if (c + d > 0) log.LogInformation("Retenție: șterse {C} conexiuni și {D} interogări DNS", c, d);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                log.LogError(ex, "Eroare la curățarea datelor vechi");
            }
            await Task.Delay(TimeSpan.FromHours(1), ct);
        }
    }
}

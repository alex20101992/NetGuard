using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Services;

namespace NetGuard.Server.Detection;

/// <summary>
/// Persistă alertele cu deduplicare: o alertă nerezolvată cu aceeași cheie, văzută în ultimele 24h,
/// e actualizată (Count++, LastSeen) în loc să genereze o alertă nouă. Alertele noi sunt trimise live în dashboard.
/// </summary>
public sealed class AlertService(NetGuardDb db, IHubContext<LiveHub> hub, Notifications.NotificationService notifier, ILogger<AlertService> log)
{
    public const string OfflineType = "agent-offline";

    public async Task RaiseAsync(IEnumerable<AlertCandidate> candidates)
    {
        var now = DateTime.UtcNow;
        var created = new List<Alert>();
        var repeated = new List<Alert>();
        // Deduplicare și în interiorul aceluiași lot
        foreach (var c in candidates.GroupBy(c => c.DedupKey ?? $"{c.Type}|{c.AgentId}|{c.Title}"))
        {
            var first = c.First();
            var key = c.Key;
            var since = now.AddHours(-24);
            var existing = await db.Alerts
                .Where(a => a.DedupKey == key && a.Status != AlertStatus.Resolved && a.LastSeen >= since)
                .OrderByDescending(a => a.Id).FirstOrDefaultAsync();
            if (existing is not null)
            {
                existing.Count += c.Count();
                existing.LastSeen = now;
                existing.Details = Trunc(c.Last().Details, 8000); // cea mai recentă (și mai completă) variantă
                if (first.Severity > existing.Severity) existing.Severity = first.Severity;
                if (!repeated.Contains(existing)) repeated.Add(existing);
                continue;
            }
            var alert = new Alert
            {
                AgentId = first.AgentId,
                Hostname = first.Hostname,
                FirstSeen = now,
                LastSeen = now,
                Count = c.Count(),
                Severity = first.Severity,
                Type = first.Type,
                Title = Trunc(first.Title, 300),
                Details = Trunc(c.Last().Details, 8000),
                ProcessName = first.ProcessName,
                RemoteAddress = first.RemoteAddress,
                RemotePort = first.RemotePort,
                DedupKey = Trunc(key, 500),
                Mitre = first.Mitre is null ? null : Trunc(first.Mitre, 300)
            };
            db.Alerts.Add(alert);
            created.Add(alert);
        }
        await db.SaveChangesAsync();

        var incidents = await AttachIncidentsAsync(created, repeated);
        var rules = await MatchRulesAsync(created.Concat(repeated).ToList(), repeated);
        foreach (var a in created)
        {
            log.LogWarning("ALERTĂ [{Severity}] {Host}: {Title}", a.Severity, a.Hostname, a.Title);
            await hub.Clients.All.SendAsync("alert", a);
            notifier.PublishAlert(a, rules.GetValueOrDefault(a.Id));
        }
        foreach (var a in repeated)
            if (rules.GetValueOrDefault(a.Id) is { Count: > 0 } r) notifier.PublishAlert(a, r, repeat: true);
        if (incidents > 0) await hub.Clients.All.SendAsync("incidentsChanged");
    }

    /// <summary>Tipuri care nu sunt incidente de securitate (cereri, erori de configurare).</summary>
    public static readonly HashSet<string> NonIncidentTypes = ["unblock-request", "policy-error", "test", "launch-watch"];

    /// <summary>Alertele aceleiași stații la cel mult atât timp de ultima activitate a incidentului intră în același incident.</summary>
    public static readonly TimeSpan IncidentWindow = TimeSpan.FromHours(2);

    /// <summary>
    /// Corelare: fiecare alertă de securitate intră într-un incident al stației ei (unul deschis, activ în ultimele 2 ore)
    /// sau deschide unul nou. Mai multe tipuri de alerte în același incident = atac în mai multe etape: severitatea crește.
    /// </summary>
    private async Task<int> AttachIncidentsAsync(List<Alert> created, List<Alert> repeated)
    {
        var touched = new List<Incident>();
        try
        {
            var now = DateTime.UtcNow;
            foreach (var a in created.Concat(repeated))
            {
                if (NonIncidentTypes.Contains(a.Type)) continue;
                Incident? inc = null;
                if (a.IncidentId is { } iid)
                    inc = touched.FirstOrDefault(i => i.Id == iid) ?? await db.Incidents.FindAsync(iid);
                if (inc is { Status: AlertStatus.Resolved }) inc = null;
                if (inc is null)
                {
                    var since = now - IncidentWindow;
                    inc = touched.FirstOrDefault(i => i.AgentId == a.AgentId && i.Status != AlertStatus.Resolved && i.Hostname == a.Hostname)
                          ?? await db.Incidents.Where(i => i.AgentId == a.AgentId && i.Status != AlertStatus.Resolved && i.LastSeen >= since)
                              .OrderByDescending(i => i.LastSeen).FirstOrDefaultAsync();
                }
                if (inc is null)
                {
                    inc = new Incident { AgentId = a.AgentId, Hostname = a.Hostname, FirstSeen = now, LastSeen = now, Severity = a.Severity, Title = a.Title };
                    db.Incidents.Add(inc);
                    await db.SaveChangesAsync();
                }
                if (a.IncidentId != inc.Id) inc.AlertCount++;
                a.IncidentId = inc.Id;
                inc.LastSeen = now;
                var types = inc.Types.Split(',', StringSplitOptions.RemoveEmptyEntries).ToHashSet();
                types.Add(a.Type);
                inc.Types = string.Join(",", types);
                if (a.Mitre is not null)
                {
                    var mitre = (inc.Mitre ?? "").Split("; ", StringSplitOptions.RemoveEmptyEntries).ToList();
                    foreach (var t in a.Mitre.Split(", ", StringSplitOptions.RemoveEmptyEntries))
                        if (!mitre.Contains(t)) mitre.Add(t);
                    inc.Mitre = Trunc(string.Join("; ", mitre), 2000);
                }
                if (a.Severity > inc.Severity) inc.Severity = a.Severity;
                if (types.Count >= 3 && inc.Severity < AlertSeverity.High) inc.Severity = AlertSeverity.High;
                if (types.Count >= 4 && inc.Severity == AlertSeverity.High) inc.Severity = AlertSeverity.Critical;
                inc.Title = types.Count switch
                {
                    1 => inc.Title,
                    2 => $"Activitate suspectă pe {inc.Hostname} (2 tipuri de alerte)",
                    _ => $"Atac în mai multe etape pe {inc.Hostname} ({types.Count} tipuri de alerte)"
                };
                if (!touched.Contains(inc)) touched.Add(inc);
            }
            if (touched.Count > 0) await db.SaveChangesAsync();
        }
        catch (Exception ex)
        {
            log.LogError(ex, "Eroare la corelarea alertelor în incidente");
        }
        return touched.Count;
    }

    /// <summary>„Notificări active”: regulile care se potrivesc fiecărei alerte (noi sau repetate) și au voie să trimită acum.</summary>
    private async Task<Dictionary<long, List<Notifications.MatchedRule>>> MatchRulesAsync(List<Alert> alerts, List<Alert> repeated)
    {
        var result = new Dictionary<long, List<Notifications.MatchedRule>>();
        if (alerts.Count == 0) return result;
        try
        {
            var rules = await db.NotificationRules.AsNoTracking().Where(r => r.Enabled).ToListAsync();
            if (rules.Count == 0) return result;
            var groupIds = rules.Where(r => r.GroupId is not null).Select(r => r.GroupId!.Value).Distinct().ToList();
            var members = groupIds.Count == 0 ? new Dictionary<int, IReadOnlySet<Guid>>() : (await db.GroupMembers.AsNoTracking().Where(m => groupIds.Contains(m.GroupId)).ToListAsync())
                .GroupBy(m => m.GroupId).ToDictionary(g => g.Key, g => (IReadOnlySet<Guid>)g.Select(m => m.AgentId).ToHashSet());
            var fired = new Dictionary<long, int>();
            foreach (var a in alerts)
            {
                var repeat = repeated.Contains(a);
                foreach (var r in rules)
                {
                    if (repeat && !r.OnRepeat) continue;
                    if (!Notifications.NotificationService.Matches(r, a, r.GroupId is { } g ? members.GetValueOrDefault(g) : null)) continue;
                    if (notifier.Admit(r, a, repeat) is not null) continue;
                    var channels = r.Channels.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
                    (result.TryGetValue(a.Id, out var l) ? l : result[a.Id] = []).Add(new(r.Id, r.Name, channels));
                    fired[r.Id] = fired.GetValueOrDefault(r.Id) + 1;
                }
            }
            var now = DateTime.UtcNow;
            foreach (var (id, n) in fired)
                await db.NotificationRules.Where(r => r.Id == id)
                    .ExecuteUpdateAsync(u => u.SetProperty(r => r.FireCount, r => r.FireCount + n).SetProperty(r => r.LastFiredAt, now));
        }
        catch (Exception ex)
        {
            log.LogError(ex, "Eroare la evaluarea notificărilor active");
        }
        return result;
    }

    /// <summary>Stația a raportat din nou: alertele "offline" deschise se rezolvă automat.</summary>
    public async Task ResolveOfflineAsync(Guid agentId)
    {
        var open = await db.Alerts
            .Where(a => a.AgentId == agentId && a.Type == OfflineType && a.Status != AlertStatus.Resolved)
            .ToListAsync();
        if (open.Count == 0) return;
        foreach (var a in open)
        {
            a.Status = AlertStatus.Resolved;
            a.HandledBy = "system";
            a.Note = $"Stația a revenit online la {DateTime.UtcNow:u}";
        }
        await db.SaveChangesAsync();
        await hub.Clients.All.SendAsync("alertsChanged");
    }

    private static string Trunc(string s, int max) => s.Length <= max ? s : s[..max];
}

/// <summary>
/// Verifică periodic stațiile: una care nu mai raportează (agent oprit, dezinstalat, rețea tăiată)
/// generează o alertă – un posibil semn de manipulare (tamper).
/// </summary>
public sealed class AgentHealthService(IServiceScopeFactory scopes, IConfiguration config, ILogger<AgentHealthService> log)
    : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var minutes = config.GetValue("NetGuard:Detection:OfflineMinutes", 3);
        while (!ct.IsCancellationRequested)
        {
            await Task.Delay(TimeSpan.FromSeconds(60), ct);
            try
            {
                using var scope = scopes.CreateScope();
                var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
                var alerts = scope.ServiceProvider.GetRequiredService<AlertService>();
                var cutoff = DateTime.UtcNow.AddMinutes(-minutes);
                var stale = await db.Agents.AsNoTracking().Where(a => a.LastSeen < cutoff).ToListAsync(ct);
                if (stale.Count == 0) continue;

                var alreadyOpen = (await db.Alerts.AsNoTracking()
                    .Where(a => a.Type == AlertService.OfflineType && a.Status != AlertStatus.Resolved)
                    .Select(a => a.AgentId).ToListAsync(ct)).ToHashSet();

                var candidates = stale.Where(a => !alreadyOpen.Contains(a.Id)).Select(a => new AlertCandidate(
                    a.Id, a.Hostname, AlertSeverity.High, AlertService.OfflineType,
                    $"Stația {a.Hostname} nu mai raportează",
                    $"Ultimul contact: {a.LastSeen:u} UTC. Agentul a fost oprit, dezinstalat sau stația a pierdut conexiunea. " +
                    "Dacă stația e pornită și conectată, poate fi un semn de manipulare a agentului.",
                    DedupKey: $"offline|{a.Id}|{a.LastSeen:yyyyMMddHHmm}")).ToList();
                if (candidates.Count > 0) await alerts.RaiseAsync(candidates);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                log.LogError(ex, "Eroare la verificarea stării stațiilor");
            }
        }
    }
}

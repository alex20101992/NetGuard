using System.Security.Claims;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Detection;
using NetGuard.Server.Services;
using NetGuard.Shared;

namespace NetGuard.Server.Endpoints;

public sealed record LaunchToggleRequest(string Tool, bool Blocked);
public sealed record IncidentStatusRequest(AlertStatus Status, string? Note);
public sealed record LaunchWatchRequest(string Tool, bool Watch, string[]? Channels = null);

/// <summary>Procese (pornirile de pe stații), controlul pornirii programelor, programele cu pornire automată și incidentele.</summary>
public static class XdrEndpoints
{
    public static void MapXdrEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);

        // ─────────────── Procese ───────────────

        api.MapGet("/process-starts", async (NetGuardDb db, Guid? agentId, DateTime? from, DateTime? to, string? filter, string? q, int? limit) =>
        {
            var query = Filter(db.ProcessStarts.AsNoTracking(), agentId, from, to, filter);
            if (!string.IsNullOrWhiteSpace(q))
            {
                var t = q.Trim();
                query = query.Where(p => p.Name.Contains(t) || (p.CommandLine != null && p.CommandLine.Contains(t))
                                         || (p.User != null && p.User.Contains(t)) || (p.ParentName != null && p.ParentName.Contains(t)));
            }
            var rows = await query.OrderByDescending(p => p.Timestamp).ThenByDescending(p => p.Id)
                .Take(Math.Clamp(limit ?? 500, 1, 2000)).ToListAsync();

            // Semnătura și SHA-256 din inventarul aplicațiilor + verdictul VirusTotal al fișierului
            var agentIds = rows.Select(r => r.AgentId).Distinct().ToList();
            var paths = rows.Where(r => r.Path != null).Select(r => r.Path!).Distinct().ToList();
            var apps = paths.Count == 0 ? [] : await db.Applications.AsNoTracking()
                .Where(a => agentIds.Contains(a.AgentId) && paths.Contains(a.Path))
                .Select(a => new { a.AgentId, a.Path, a.Signature, a.Signer, a.Sha256 }).ToListAsync();
            var appMap = apps.GroupBy(a => (a.AgentId, a.Path.ToLowerInvariant())).ToDictionary(g => g.Key, g => g.First());
            var shas = apps.Where(a => a.Sha256 != null).Select(a => a.Sha256!).Distinct().ToList();
            var reps = shas.Count == 0 ? [] : await db.FileReputations.AsNoTracking().Where(f => shas.Contains(f.Sha256)).ToListAsync();
            var repMap = reps.ToDictionary(r => r.Sha256, StringComparer.OrdinalIgnoreCase);
            var hosts = await db.Agents.AsNoTracking().ToDictionaryAsync(a => a.Id, a => a.Hostname);

            return rows.Select(r =>
            {
                var a = r.Path is null ? null : appMap.GetValueOrDefault((r.AgentId, r.Path.ToLowerInvariant()));
                var rep = a?.Sha256 is { } sha ? repMap.GetValueOrDefault(sha) : null;
                return new
                {
                    r.Id, r.AgentId, hostname = hosts.GetValueOrDefault(r.AgentId), r.Timestamp, r.Pid, r.ParentPid, r.Name, r.Path,
                    r.CommandLine, r.User, r.ParentName, r.ParentPath, r.Elevated, r.Blocked, r.Category, r.Flag,
                    signature = a?.Signature, signer = a?.Signer, sha256 = a?.Sha256,
                    vt = rep is null ? null : new { rep.Verdict, rep.Malicious, rep.Total, rep.Label }
                };
            });
        });

        api.MapGet("/process-starts/summary", async (NetGuardDb db, Guid? agentId, DateTime? from, DateTime? to) =>
        {
            var query = Filter(db.ProcessStarts.AsNoTracking(), agentId, from, to, null);
            var counts = await query.GroupBy(p => 1).Select(g => new
            {
                total = g.Count(),
                terminals = g.Count(p => p.Category == "terminal" || p.Category == "script"),
                suspicious = g.Count(p => p.Flag != null && p.Flag != "launch-blocked"),
                blocked = g.Count(p => p.Blocked)
            }).FirstOrDefaultAsync();
            var tools = await query.Where(p => p.Category == "terminal" || p.Category == "script")
                .GroupBy(p => p.Name).Select(g => new { name = g.Key, count = g.Count(), blocked = g.Count(p => p.Blocked) })
                .OrderByDescending(x => x.count).Take(20).ToListAsync();
            return new { total = counts?.total ?? 0, terminals = counts?.terminals ?? 0, suspicious = counts?.suspicious ?? 0, blocked = counts?.blocked ?? 0, tools };
        });

        // ─────────────── Controlul pornirii programelor ───────────────

        api.MapGet("/launch-control/catalog", () => LaunchControl.Catalog);

        api.MapGet("/agents/{id:guid}/launch-control", async (Guid id, NetGuardDb db) =>
        {
            var agent = await db.Agents.AsNoTracking().FirstOrDefaultAsync(a => a.Id == id);
            if (agent is null) return Results.NotFound();
            var rules = await ApplicableLaunchRulesAsync(db, id);
            var groups = await db.Groups.AsNoTracking().ToDictionaryAsync(g => g.Id, g => g.Name);
            var since = DateTime.UtcNow.AddDays(-30);
            var usage = await db.ProcessStarts.AsNoTracking().Where(p => p.AgentId == id && p.Timestamp >= since)
                .GroupBy(p => p.Name.ToLower())
                .Select(g => new { name = g.Key, count = g.Count(p => !p.Blocked), blocked = g.Count(p => p.Blocked), last = g.Max(p => p.Timestamp) })
                .ToListAsync();
            var use = usage.ToDictionary(u => u.name);
            var agentGroups = await db.GroupMembers.AsNoTracking().Where(m => m.AgentId == id).Select(m => m.GroupId).ToListAsync();
            var watches = (await db.NotificationRules.AsNoTracking().Where(r => r.LaunchTool != null).ToListAsync())
                .Where(r => (r.AgentId == null && r.GroupId == null) || r.AgentId == id || (r.GroupId is { } wg && agentGroups.Contains(wg)))
                .OrderBy(r => r.AgentId == id ? 0 : r.GroupId is not null ? 1 : 2).ToList();
            object? Watch(string value)
            {
                var r = watches.FirstOrDefault(x => x.LaunchTool == value);
                if (r is null) return null;
                return new
                {
                    ruleId = r.Id, exact = r.AgentId == id, r.Enabled, channels = r.Channels.Split(',', StringSplitOptions.RemoveEmptyEntries),
                    scope = r.AgentId is not null ? "agent" : r.GroupId is not null ? "group" : "global",
                    group = r.GroupId is { } g ? groups.GetValueOrDefault(g) : null, r.FireCount, r.LastFiredAt
                };
            }

            object? Blocked(string value)
            {
                var r = rules.FirstOrDefault(x => x.Value == value);
                if (r is null) return null;
                return new
                {
                    ruleId = r.Id, exact = r.AgentId == id,
                    scope = r.AgentId is not null ? "agent" : r.GroupId is not null ? "group" : "global",
                    group = r.GroupId is { } g ? groups.GetValueOrDefault(g) : null, scheduled = r.ScheduleDays != null
                };
            }
            object Usage(string[] exes)
            {
                var u = exes.Select(e => use.GetValueOrDefault(e)).Where(x => x is not null).ToList();
                return new { starts = u.Sum(x => x!.count), blockedAttempts = u.Sum(x => x!.blocked), last = u.Count == 0 ? (DateTime?)null : u.Max(x => x!.last) };
            }
            var tools = LaunchControl.Catalog.Select(t => new
            {
                t.Id, t.Name, t.Description, t.Risk, t.Executables, blocked = Blocked(t.Id), usage = Usage(t.Executables), watch = Watch(t.Id)
            });
            var custom = rules.Select(r => r.Value).Concat(watches.Select(w => w.LaunchTool!)).Where(v => LaunchControl.Tool(v) is null).Distinct()
                .Select(v => new { id = v, name = v, description = "Executabil adăugat manual", risk = "", executables = new[] { v }, blocked = Blocked(v), usage = Usage([v]), watch = Watch(v) });
            return Results.Ok(new
            {
                supported = AgentEndpoints.SupportsLaunchControl(agent.AgentVersion), agentVersion = agent.AgentVersion,
                tools = tools.Cast<object>().Concat(custom)
            });
        });

        api.MapPut("/agents/{id:guid}/launch-control", async (Guid id, LaunchToggleRequest req, NetGuardDb db, ClaimsPrincipal user,
            SettingsStore settings, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var agent = await db.Agents.FindAsync(id);
            if (agent is null) return Results.NotFound();
            if (!RuleValidator.TryNormalize(RuleType.BlockLaunch, req.Tool, out var value, out var error)) return Results.BadRequest(error);
            var label = LaunchControl.Tool(value)?.Name ?? value;
            var own = await db.Rules.Where(r => r.Type == RuleType.BlockLaunch && r.AgentId == id && r.Value == value).ToListAsync();
            if (!req.Blocked) db.Rules.RemoveRange(own);
            else if (own.Count > 0) foreach (var r in own) { r.Enabled = true; r.UpdatedAt = DateTime.UtcNow; }
            else
                db.Rules.Add(new PolicyRule
                {
                    AgentId = id, Type = RuleType.BlockLaunch, Value = value, Direction = TrafficDirection.Both,
                    Description = $"Pornire interzisă: {label}", Enabled = true, CreatedBy = user.Identity!.Name!,
                    CreatedAt = DateTime.UtcNow, UpdatedAt = DateTime.UtcNow
                });
            await db.SaveChangesAsync();
            await settings.BumpPolicyRevisionAsync();
            await audit.LogAsync("launch.toggle", $"{agent.Hostname}: {label} → pornire {(req.Blocked ? "INTERZISĂ" : "PERMISĂ")}");
            await hub.Clients.All.SendAsync("rulesChanged");
            if (!req.Blocked && (await ApplicableLaunchRulesAsync(db, id)).FirstOrDefault(r => r.Value == value) is { } inherited)
                return Results.Conflict($"Programul rămâne interzis de regula #{inherited.Id} " +
                    $"({(inherited.GroupId is not null ? "regulă de grup" : "regulă globală")}). Modific-o din Politici.");
            if (req.Blocked && !AgentEndpoints.SupportsLaunchControl(agent.AgentVersion))
                return Results.Ok(new { warning = $"Agentul de pe {agent.Hostname} are versiunea {agent.AgentVersion}: blocarea se aplică după actualizarea la 0.5.0." });
            return Results.Ok(new { warning = (string?)null });
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);

        // Notificare la pornirea unui program pe stație (o regulă din „Notificări active” legată de program)
        api.MapPut("/agents/{id:guid}/launch-control/watch", async (Guid id, LaunchWatchRequest req, NetGuardDb db, ClaimsPrincipal user,
            Notifications.NotificationService notifier, AuditService audit) =>
        {
            var agent = await db.Agents.FindAsync(id);
            if (agent is null) return Results.NotFound();
            if (!LaunchControl.TryNormalize(req.Tool, out var tool, out var error)) return Results.BadRequest(error);
            var label = LaunchControl.Tool(tool)?.Name ?? tool;
            var own = await db.NotificationRules.Where(r => r.AgentId == id && r.LaunchTool == tool).ToListAsync();
            string? warning = null;
            if (!req.Watch) db.NotificationRules.RemoveRange(own);
            else
            {
                var enabled = Notifications.NotificationService.ChannelNames.Where(c => notifier.ChannelConfig(c).Enabled).ToArray();
                var channels = (req.Channels is { Length: > 0 } ? req.Channels.Select(c => c.ToLowerInvariant()).Where(c => Notifications.NotificationService.ChannelNames.Contains(c)).ToArray()
                    : enabled.Contains("telegram") ? ["telegram"] : enabled.Where(c => c != "syslog").Take(1).ToArray());
                if (channels.Length == 0) { channels = ["telegram"]; }
                if (!channels.Any(c => enabled.Contains(c)))
                    warning = "Niciun canal de notificare nu e configurat: activează Telegram (sau e-mail) în Integrări.";
                if (own.Count > 0) foreach (var r in own) { r.Enabled = true; if (req.Channels is { Length: > 0 }) r.Channels = string.Join(",", channels); }
                else
                    db.NotificationRules.Add(new NotificationRule
                    {
                        Name = $"Pornire {label} – {agent.Hostname}", Enabled = true, AlertType = "launch-watch", LaunchTool = tool,
                        MinSeverity = AlertSeverity.Low, AgentId = id, Channels = string.Join(",", channels), OnRepeat = true, CooldownMinutes = 0,
                        CreatedBy = user.Identity!.Name!, CreatedAt = DateTime.UtcNow
                    });
            }
            await db.SaveChangesAsync();
            await audit.LogAsync("launch.watch", $"{agent.Hostname}: notificare la pornirea {label} → {(req.Watch ? "ACTIVĂ" : "oprită")}");
            var myGroups = await db.GroupMembers.AsNoTracking().Where(m => m.AgentId == id).Select(m => m.GroupId).ToListAsync();
            if (!req.Watch && await db.NotificationRules.AsNoTracking().AnyAsync(r => r.LaunchTool == tool && r.Enabled && r.AgentId == null
                    && (r.GroupId == null || myGroups.Contains(r.GroupId.Value))))
                warning = "Notificarea rămâne activă printr-o regulă de grup sau globală – modific-o din Notificări active.";
            return Results.Ok(new { warning });
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        api.MapGet("/agents/{id:guid}/autoruns", async (Guid id, NetGuardDb db) =>
            await db.Autoruns.AsNoTracking().Where(a => a.AgentId == id).OrderBy(a => a.Location).ThenBy(a => a.Name)
                .Select(a => new { a.Location, a.Name, a.Command, a.FirstSeen, a.LastSeen }).ToListAsync());

        // ─────────────── Incidente ───────────────

        api.MapGet("/incidents", async (NetGuardDb db, AlertStatus? status, Guid? agentId, bool? open) =>
        {
            var q = db.Incidents.AsNoTracking().AsQueryable();
            if (status is not null) q = q.Where(i => i.Status == status);
            if (open == true) q = q.Where(i => i.Status != AlertStatus.Resolved);
            if (agentId is not null) q = q.Where(i => i.AgentId == agentId);
            return await q.OrderByDescending(i => i.LastSeen).Take(500).ToListAsync();
        });

        api.MapGet("/incidents/summary", async (NetGuardDb db) => new
        {
            open = await db.Incidents.CountAsync(i => i.Status != AlertStatus.Resolved),
            critical = await db.Incidents.CountAsync(i => i.Status != AlertStatus.Resolved && (i.Severity == AlertSeverity.Critical || i.Severity == AlertSeverity.High))
        });

        // Detaliile incidentului: alertele și cronologia stației în jurul lor (procese, site-uri blocate, conexiuni ale proceselor implicate)
        api.MapGet("/incidents/{id:long}", async (long id, NetGuardDb db) =>
        {
            var inc = await db.Incidents.AsNoTracking().FirstOrDefaultAsync(i => i.Id == id);
            if (inc is null) return Results.NotFound();
            var alerts = await db.Alerts.AsNoTracking().Where(a => a.IncidentId == id).OrderBy(a => a.FirstSeen).ToListAsync();
            var from = inc.FirstSeen.AddMinutes(-30);
            var to = inc.LastSeen.AddMinutes(30);
            List<ProcessStartRecord> procs = [];
            List<DnsRecord> dns = [];
            List<ConnectionRecord> conns = [];
            if (inc.AgentId is { } agentId)
            {
                procs = await db.ProcessStarts.AsNoTracking()
                    .Where(p => p.AgentId == agentId && p.Timestamp >= from && p.Timestamp <= to)
                    .OrderBy(p => p.Timestamp).Take(3000).ToListAsync();
                dns = await db.DnsQueries.AsNoTracking()
                    .Where(d => d.AgentId == agentId && d.Timestamp >= from && d.Timestamp <= to && d.BlockedBy != null)
                    .OrderBy(d => d.Timestamp).Take(300).ToListAsync();
                var names = alerts.Select(a => a.ProcessName).Concat(procs.Where(p => p.Flag != null).Select(p => p.Name))
                    .Where(n => n != null).Select(n => n!).Distinct().ToList();
                var remotes = alerts.Select(a => a.RemoteAddress).Where(r => r != null).Distinct().ToList();
                if (names.Count > 0 || remotes.Count > 0)
                    conns = await db.Connections.AsNoTracking()
                        .Where(c => c.AgentId == agentId && c.Timestamp >= from && c.Timestamp <= to && c.EventType == ConnectionEventType.Opened
                                    && (names.Contains(c.ProcessName) || remotes.Contains(c.RemoteAddress) || (c.RemoteDomain != null && remotes.Contains(c.RemoteDomain))))
                        .OrderBy(c => c.Timestamp).Take(300).ToListAsync();
            }
            // Procesele relevante: cele cu detecții / blocate / terminale, părinții proceselor cu detecții și copiii celor suspecte
            var hot = procs.Where(p => p.Flag != null || p.Blocked || p.Category is "terminal" or "script").Select(p => p.Pid).ToHashSet();
            var parentsOfFlagged = procs.Where(p => p.Flag != null).Select(p => p.ParentPid).ToHashSet();
            bool Relevant(ProcessStartRecord p) => hot.Contains(p.Pid) || parentsOfFlagged.Contains(p.Pid) || hot.Contains(p.ParentPid);
            // Alerta apare în cronologie la ora procesului care a declanșat-o (alerta e creată la primirea telemetriei)
            DateTime AlertTime(Alert a) =>
                procs.Where(p => p.Flag == a.Type && string.Equals(p.Name, a.ProcessName, StringComparison.OrdinalIgnoreCase))
                    .Select(p => (DateTime?)p.Timestamp).FirstOrDefault()
                ?? procs.Where(p => p.Flag == a.Type).Select(p => (DateTime?)p.Timestamp).FirstOrDefault()
                ?? procs.Where(p => p.Flag != null && string.Equals(p.Name, a.ProcessName, StringComparison.OrdinalIgnoreCase))
                    .Select(p => (DateTime?)p.Timestamp).FirstOrDefault()
                ?? a.FirstSeen;
            var timeline = new List<object>();
            timeline.AddRange(alerts.Select(a => (object)new
            {
                kind = "alert", time = AlertTime(a), a.Id, a.Type, a.Title, severity = a.Severity.ToString(), a.Mitre, a.Count, a.ProcessName, a.RemoteAddress
            }));
            timeline.AddRange(procs.Select(p => (object)new
            {
                kind = "process", time = p.Timestamp, p.Id, p.Pid, p.ParentPid, p.Name, p.Path, p.CommandLine, p.User, p.ParentName,
                p.Elevated, p.Blocked, p.Category, p.Flag, relevant = Relevant(p)
            }));
            timeline.AddRange(dns.Select(d => (object)new { kind = "dns", time = d.Timestamp, d.Id, d.QueryName, d.ProcessName, d.BlockedBy, relevant = true }));
            timeline.AddRange(conns.Select(c => (object)new
            {
                kind = "connection", time = c.Timestamp, c.Id, c.ProcessName, c.RemoteAddress, c.RemotePort, c.RemoteDomain, c.Country,
                direction = c.Direction.ToString(), relevant = true
            }));
            return Results.Ok(new
            {
                incident = inc, alerts,
                timeline = timeline.OrderBy(t => (DateTime)t.GetType().GetProperty("time")!.GetValue(t)!)
                    .ThenBy(t => (string)t.GetType().GetProperty("kind")!.GetValue(t)! == "alert" ? 1 : 0),
                window = new { from, to }
            });
        });

        api.MapPut("/incidents/{id:long}/status", async (long id, IncidentStatusRequest req, ClaimsPrincipal user, NetGuardDb db,
            AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var inc = await db.Incidents.FindAsync(id);
            if (inc is null) return Results.NotFound();
            inc.Status = req.Status;
            inc.HandledBy = user.Identity!.Name;
            if (req.Note is not null) inc.Note = req.Note.Length > 2000 ? req.Note[..2000] : req.Note;
            // Starea incidentului se aplică tuturor alertelor lui
            var alerts = await db.Alerts.Where(a => a.IncidentId == id).ToListAsync();
            foreach (var a in alerts)
            {
                if (req.Status == AlertStatus.Acknowledged && a.Status == AlertStatus.Resolved) continue;
                a.Status = req.Status;
                a.HandledBy = inc.HandledBy;
                if (req.Note is not null) a.Note = $"Incident #{id}: {inc.Note}";
            }
            await db.SaveChangesAsync();
            await audit.LogAsync("incident.status", $"#{id} '{inc.Title}' → {req.Status} ({alerts.Count} alerte)" + (req.Note is null ? "" : $" ({req.Note})"));
            await hub.Clients.All.SendAsync("incidentsChanged");
            await hub.Clients.All.SendAsync("alertsChanged");
            return Results.Ok(inc);
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);
    }

    private static IQueryable<ProcessStartRecord> Filter(IQueryable<ProcessStartRecord> q, Guid? agentId, DateTime? from, DateTime? to, string? filter)
    {
        if (agentId is not null) q = q.Where(p => p.AgentId == agentId);
        if (from is not null) { var f = from.Value.ToUniversalTime(); q = q.Where(p => p.Timestamp >= f); }
        if (to is not null) { var t = to.Value.ToUniversalTime(); q = q.Where(p => p.Timestamp <= t); }
        return filter switch
        {
            "terminals" => q.Where(p => p.Category == "terminal" || p.Category == "script"),
            "suspicious" => q.Where(p => p.Flag != null && p.Flag != "launch-blocked"),
            "blocked" => q.Where(p => p.Blocked),
            "admin" => q.Where(p => p.Category == "admin"),
            _ => q
        };
    }

    /// <summary>Regulile BlockLaunch care se aplică unei stații (globale, ale grupurilor ei, ale ei), active.</summary>
    private static async Task<List<PolicyRule>> ApplicableLaunchRulesAsync(NetGuardDb db, Guid agentId)
    {
        var groupIds = await db.GroupMembers.AsNoTracking().Where(m => m.AgentId == agentId).Select(m => m.GroupId).ToListAsync();
        var rules = await db.Rules.AsNoTracking()
            .Where(r => r.Type == RuleType.BlockLaunch && r.Enabled
                        && ((r.AgentId == null && r.GroupId == null) || r.AgentId == agentId || (r.GroupId != null && groupIds.Contains(r.GroupId.Value))))
            .ToListAsync();
        // Prioritatea afișării: regula proprie a stației, apoi grup, apoi globală
        return rules.OrderBy(r => r.AgentId == agentId ? 0 : r.GroupId is not null ? 1 : 2).ToList();
    }
}

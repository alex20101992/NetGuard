using System.Security.Claims;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Notifications;
using NetGuard.Server.Services;

namespace NetGuard.Server.Endpoints;

public sealed record NotificationRuleRequest(
    string Name, bool Enabled, string? AlertType, AlertSeverity MinSeverity, Guid? AgentId, int? GroupId,
    string? Contains, string[] Channels, bool OnRepeat, int CooldownMinutes, long? SourceAlertId = null, string? LaunchTool = null);

public sealed record TelegramChatsRequest(string? BotToken);

/// <summary>
/// „Notificări active”: reguli care trimit pe Telegram / e-mail / Teams… alertele de un anumit tip
/// (de pe o stație, un grup sau toate), la prima apariție și, opțional, la fiecare repetare.
/// </summary>
public static class NotificationRuleEndpoints
{
    public static void MapNotificationRuleEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);

        api.MapGet("/notification-rules", async (NetGuardDb db, NotificationService n) =>
        {
            var rules = await db.NotificationRules.AsNoTracking().OrderBy(r => r.Id).ToListAsync();
            return new
            {
                rules = await Views(db, rules),
                channels = NotificationService.ChannelNames.Select(c => new
                {
                    id = c, label = NotificationService.ChannelLabel(c), n.ChannelConfig(c).Enabled, n.ChannelConfig(c).RulesOnly,
                    minSeverity = n.ChannelConfig(c).MinSeverity.ToString()
                }),
                maxPerHour = NotificationService.MaxPerRulePerHour
            };
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        api.MapPost("/notification-rules", async (NotificationRuleRequest req, NetGuardDb db, ClaimsPrincipal user, AuditService audit) =>
        {
            if (await ValidateAsync(req, db) is { } error) return Results.BadRequest(error);
            var r = new NotificationRule { CreatedBy = user.Identity!.Name!, CreatedAt = DateTime.UtcNow, SourceAlertId = req.SourceAlertId };
            Apply(r, req);
            db.NotificationRules.Add(r);
            await db.SaveChangesAsync();
            await audit.LogAsync("notification-rule.create", Describe(r));
            return Results.Ok((await Views(db, [r]))[0]);
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        api.MapPut("/notification-rules/{id:long}", async (long id, NotificationRuleRequest req, NetGuardDb db, AuditService audit) =>
        {
            var r = await db.NotificationRules.FindAsync(id);
            if (r is null) return Results.NotFound();
            if (await ValidateAsync(req, db) is { } error) return Results.BadRequest(error);
            Apply(r, req);
            await db.SaveChangesAsync();
            await audit.LogAsync("notification-rule.update", Describe(r));
            return Results.Ok((await Views(db, [r]))[0]);
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        api.MapDelete("/notification-rules/{id:long}", async (long id, NetGuardDb db, AuditService audit) =>
        {
            var r = await db.NotificationRules.FindAsync(id);
            if (r is null) return Results.NotFound();
            db.NotificationRules.Remove(r);
            await db.SaveChangesAsync();
            await audit.LogAsync("notification-rule.delete", Describe(r));
            return Results.Ok();
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        // Test: trimite acum, pe canalele regulii, ultima alertă care se potrivește (sau un exemplu)
        api.MapPost("/notification-rules/{id:long}/test", async (long id, NetGuardDb db, NotificationService n, AuditService audit, CancellationToken ct) =>
        {
            var r = await db.NotificationRules.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id, ct);
            if (r is null) return Results.NotFound();
            var (matches, _) = await MatchingAlertsAsync(db, r, 1);
            var results = await n.TestRuleAsync(r, matches.FirstOrDefault(), ct);
            await audit.LogAsync("notification-rule.test", $"#{r.Id} {r.Name}: " +
                string.Join(", ", results.Select(x => $"{x.Key} {(x.Value is null ? "OK" : "eroare")}")));
            return Results.Ok(new
            {
                sample = matches.FirstOrDefault()?.Title,
                results = results.Select(x => new { channel = x.Key, ok = x.Value is null, error = x.Value })
            });
        }).RequireAuthorization(AdminEndpoints.AdminPolicy).RequireRateLimiting("strict");

        // Previzualizare: câte alerte din ultimele 30 de zile s-ar fi potrivit (înainte de salvare)
        api.MapPost("/notification-rules/preview", async (NotificationRuleRequest req, NetGuardDb db) =>
        {
            var r = new NotificationRule();
            Apply(r, req with { Channels = req.Channels ?? [] });
            var (matches, total) = await MatchingAlertsAsync(db, r, 5);
            return Results.Ok(new
            {
                total,
                recent = matches.Select(a => new { a.Id, a.Hostname, a.Title, a.Type, severity = a.Severity.ToString(), a.LastSeen, a.Count })
            });
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        // Tipurile de alertă văzute (pentru selector), cu numărul de alerte
        api.MapGet("/alert-types", async (NetGuardDb db) =>
            await db.Alerts.AsNoTracking().GroupBy(a => a.Type)
                .Select(g => new { type = g.Key, count = g.Count(), last = g.Max(a => a.LastSeen) })
                .OrderByDescending(x => x.count).ToListAsync());

        api.MapGet("/notifications/history", (NotificationService n) => n.History())
            .RequireAuthorization(AdminEndpoints.AdminPolicy);

        // Telegram: chat-urile care au scris recent botului
        api.MapPost("/notifications/telegram/chats", async (TelegramChatsRequest req, NotificationService n, CancellationToken ct) =>
        {
            var (chats, error) = await n.TelegramChatsAsync(req.BotToken, ct);
            return error is null ? Results.Ok(chats) : Results.BadRequest(error);
        }).RequireAuthorization(AdminEndpoints.AdminPolicy).RequireRateLimiting("strict");
    }

    private static void Apply(NotificationRule r, NotificationRuleRequest req)
    {
        r.Name = req.Name.Trim();
        r.Enabled = req.Enabled;
        r.AlertType = string.IsNullOrWhiteSpace(req.AlertType) ? null : req.AlertType.Trim();
        r.MinSeverity = req.MinSeverity;
        r.AgentId = req.AgentId;
        r.GroupId = req.AgentId is null ? req.GroupId : null;
        r.Contains = string.IsNullOrWhiteSpace(req.Contains) ? null : req.Contains.Trim();
        r.Channels = string.Join(",", req.Channels.Select(c => c.Trim().ToLowerInvariant()).Distinct());
        r.OnRepeat = req.OnRepeat;
        r.CooldownMinutes = req.CooldownMinutes;
        r.LaunchTool = req.LaunchTool is { } t && NetGuard.Shared.LaunchControl.TryNormalize(t, out var tool, out _) ? tool : null;
        if (r.LaunchTool is not null) r.AlertType = "launch-watch";
    }

    private static async Task<string?> ValidateAsync(NotificationRuleRequest req, NetGuardDb db)
    {
        if (string.IsNullOrWhiteSpace(req.Name) || req.Name.Trim().Length > 100) return "Numele e obligatoriu (cel mult 100 de caractere)";
        if (req.Channels is null || req.Channels.Length == 0) return "Alege cel puțin un canal";
        foreach (var c in req.Channels)
            if (!NotificationService.ChannelNames.Contains(c.Trim().ToLowerInvariant())) return $"Canal necunoscut: {c}";
        if (req.AlertType is { Length: > 64 }) return "Tip de alertă invalid";
        if (req.Contains is { Length: > 200 }) return "Textul căutat: cel mult 200 de caractere";
        if (req.LaunchTool is { Length: > 0 } lt && !NetGuard.Shared.LaunchControl.TryNormalize(lt, out _, out var ltErr)) return ltErr;
        if (req.CooldownMinutes is < 0 or > 10080) return "Pauza între notificări: între 0 și 10080 de minute";
        if (req.AgentId is not null && !await db.Agents.AnyAsync(a => a.Id == req.AgentId)) return "Stație inexistentă";
        if (req.AgentId is null && req.GroupId is not null && !await db.Groups.AnyAsync(g => g.Id == req.GroupId)) return "Grup inexistent";
        return null;
    }

    /// <summary>Alertele din ultimele 30 de zile care s-ar fi potrivit regulii (cele mai recente primele).</summary>
    private static async Task<(List<Alert> Recent, int Total)> MatchingAlertsAsync(NetGuardDb db, NotificationRule r, int take)
    {
        var since = DateTime.UtcNow.AddDays(-30);
        var q = db.Alerts.AsNoTracking().Where(a => a.LastSeen >= since);
        if (r.LaunchTool is not null) q = q.Where(a => a.Type == "launch-watch" || a.Type == "launch-blocked");
        else if (r.AlertType is not null) q = q.Where(a => a.Type == r.AlertType);
        if (r.AgentId is not null) q = q.Where(a => a.AgentId == r.AgentId);
        IReadOnlySet<Guid>? members = null;
        if (r.GroupId is { } g)
        {
            var ids = await db.GroupMembers.AsNoTracking().Where(m => m.GroupId == g).Select(m => m.AgentId).ToListAsync();
            members = ids.ToHashSet();
            q = q.Where(a => a.AgentId != null && ids.Contains(a.AgentId.Value));
        }
        var list = (await q.OrderByDescending(a => a.LastSeen).Take(5000).ToListAsync())
            .Where(a => NotificationService.Matches(r, a, members)).ToList();
        return (list.Take(take).ToList(), list.Count);
    }

    private static async Task<List<object>> Views(NetGuardDb db, List<NotificationRule> rules)
    {
        var hosts = await db.Agents.AsNoTracking().ToDictionaryAsync(a => a.Id, a => a.Hostname);
        var groups = await db.Groups.AsNoTracking().ToDictionaryAsync(g => g.Id, g => g.Name);
        return rules.Select(r => (object)new
        {
            r.Id, r.Name, r.Enabled, r.AlertType, minSeverity = r.MinSeverity.ToString(), r.AgentId,
            hostname = r.AgentId is { } a ? hosts.GetValueOrDefault(a) : null,
            r.GroupId, groupName = r.GroupId is { } g ? groups.GetValueOrDefault(g) : null,
            r.Contains, channels = r.Channels.Split(',', StringSplitOptions.RemoveEmptyEntries), r.OnRepeat, r.CooldownMinutes,
            r.SourceAlertId, r.CreatedBy, r.CreatedAt, r.LastFiredAt, r.FireCount, r.LaunchTool,
            launchToolName = r.LaunchTool is { } lt ? NetGuard.Shared.LaunchControl.Tool(lt)?.Name ?? lt : null
        }).ToList();
    }

    private static string Describe(NotificationRule r) =>
        $"#{r.Id} „{r.Name}” ({(r.Enabled ? "activă" : "oprită")}): tip {r.AlertType ?? "orice"}, ≥ {NotificationService.SeverityRo(r.MinSeverity)}" +
        (r.AgentId is not null ? $", stația {r.AgentId}" : r.GroupId is not null ? $", grupul #{r.GroupId}" : ", toate stațiile") +
        (r.Contains is null ? "" : $", conține „{r.Contains}”") + $" → {r.Channels}" + (r.OnRepeat ? $", și la repetări (pauză {r.CooldownMinutes} min)" : "");
}

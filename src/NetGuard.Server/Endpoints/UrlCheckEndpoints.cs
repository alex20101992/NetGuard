using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Detection;
using NetGuard.Server.Services;
using NetGuard.Shared;

namespace NetGuard.Server.Endpoints;

public sealed record UrlMarkRequest(string Url, string Verdict);

/// <summary>Istoricul linkurilor verificate înainte de deschidere și marcajele manuale (sigur / periculos).</summary>
public static class UrlCheckEndpoints
{
    public static void MapUrlCheckEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api/url-checks").RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);

        api.MapGet("", async (NetGuardDb db, string? filter, string? q, int? limit) =>
        {
            var query = db.UrlReputations.AsNoTracking();
            query = filter switch
            {
                "malicious" => query.Where(r => r.Verdict == DomainVerdict.Malicious_ || r.Verdict == DomainVerdict.Suspicious),
                "blocked" => query.Where(r => r.BlockedOnce),
                "pending" => query.Where(r => r.Verdict == UrlVerdict.Pending_),
                "manual" => query.Where(r => r.Source == "manual"),
                _ => query
            };
            if (!string.IsNullOrWhiteSpace(q)) query = query.Where(r => r.Url.Contains(q.Trim()));
            var rows = await query.OrderByDescending(r => r.LastSeenAt).Take(Math.Clamp(limit ?? 300, 1, 2000)).ToListAsync();
            var agents = await db.Agents.AsNoTracking().ToDictionaryAsync(a => a.Id, a => a.Hostname);
            return Results.Ok(rows.Select(r => new
            {
                r.Id, r.Url, r.Host, r.Verdict, r.Malicious, r.Total, r.Source, r.Engines, r.CheckedAt, r.LastSeenAt, r.Hits, r.LastUser,
                r.LastSource, r.BlockedOnce, lastAgent = r.LastAgentId is { } id ? agents.GetValueOrDefault(id) : null,
                permalink = "https://www.virustotal.com/gui/url/" + r.UrlHash
            }));
        });

        api.MapPost("/mark", async (UrlMarkRequest req, UrlCheckService urls, AuditService audit) =>
        {
            var url = UrlTools.Normalize(req.Url);
            if (url is null) return Results.BadRequest("Link invalid (http:// sau https://)");
            if (req.Verdict is not (DomainVerdict.Clean or DomainVerdict.Malicious_)) return Results.BadRequest("Verdict invalid (clean sau malicious)");
            await urls.MarkAsync(url, req.Verdict);
            await audit.LogAsync("url.mark", $"{url} → {(req.Verdict == DomainVerdict.Clean ? "SIGUR" : "PERICULOS")} (marcaj manual)");
            return Results.Ok();
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);

        api.MapDelete("/{id:long}", async (long id, UrlCheckService urls, AuditService audit) =>
        {
            await urls.ForgetAsync(id);
            await audit.LogAsync("url.forget", $"Verdict link #{id} șters (re-verificare la următoarea deschidere)");
            return Results.Ok();
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);

        // Descărcările periculoase oprite / puse în carantină (agent + extensie)
        app.MapGet("/api/download-events", async (NetGuardDb db, int? limit) =>
            Results.Ok(await db.DownloadEvents.AsNoTracking().OrderByDescending(e => e.At).Take(Math.Clamp(limit ?? 200, 1, 1000)).ToListAsync()))
            .RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);
    }
}

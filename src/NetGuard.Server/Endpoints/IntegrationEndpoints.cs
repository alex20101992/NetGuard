using System.Text.RegularExpressions;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Detection;
using NetGuard.Server.Notifications;
using NetGuard.Server.Services;
using NetGuard.Shared;

namespace NetGuard.Server.Endpoints;

public sealed record GeoWatchRequest(string Countries);

/// <summary>API dashboard pentru funcțiile din faza 3: notificări/SIEM, GeoIP, categorii DNS, mTLS.</summary>
public static partial class IntegrationEndpoints
{
    [GeneratedRegex(@"^[A-Z]{2}$")]
    private static partial Regex CountryCode();

    private sealed record BlockedRow(Guid AgentId, string QueryName, string BlockedBy, string ProcessName, int Count, DateTime Last);

    /// <summary>Interogările blocate din perioadă, deduplicate pe stație + site + secundă.</summary>
    private static async Task<List<BlockedRow>> BlockedRowsAsync(NetGuardDb db, int days, string? key)
    {
        var since = DateTime.UtcNow.AddDays(-days);
        var q = db.DnsQueries.AsNoTracking().Where(x => x.Timestamp >= since && x.BlockedBy != null);
        if (key is not null && key.StartsWith("cat:")) { var reason = "categorie: " + key[4..]; q = q.Where(x => x.BlockedBy == reason); }
        else if (key == "rules") q = q.Where(x => x.BlockedBy!.StartsWith("domeniu: "));
        else if (key == "virustotal") q = q.Where(x => x.BlockedBy!.StartsWith("virustotal"));
        var raw = await q.OrderBy(x => x.Id).Take(500_000)
            .Select(x => new { x.AgentId, x.QueryName, x.BlockedBy, x.ProcessName, x.Timestamp }).ToListAsync();
        return raw.GroupBy(x => new { x.AgentId, x.QueryName, x.BlockedBy })
            .Select(g =>
            {
                var times = g.Select(x => new DateTime(x.Timestamp.Ticks - x.Timestamp.Ticks % TimeSpan.TicksPerSecond)).Distinct().Count();
                var last = g.MaxBy(x => x.Timestamp)!;
                return new BlockedRow(g.Key.AgentId, g.Key.QueryName, g.Key.BlockedBy!, last.ProcessName, times, last.Timestamp);
            }).ToList();
    }

    internal static (string Key, string? Detail) BlockGroup(string blockedBy) =>
        blockedBy.StartsWith("categorie: ") ? ("cat:" + blockedBy["categorie: ".Length..], null)
        : blockedBy.StartsWith("domeniu: ") ? ("rules", "regulă: " + blockedBy["domeniu: ".Length..])
        : blockedBy.StartsWith("virustotal") ? ("virustotal", blockedBy["virustotal".Length..].TrimStart(':', ' ') is { Length: > 0 } v ? v + " motoare" : null)
        : ("other", blockedBy);

    internal static string BlockLabel(string key) =>
        key.StartsWith("cat:") ? CategoryService.All.FirstOrDefault(c => c.Id == key[4..])?.Name ?? key[4..]
        : key == "rules" ? "Site-uri blocate prin reguli"
        : key == "virustotal" ? "Site-uri periculoase (VirusTotal)"
        : "Alte blocări";

    public static void MapIntegrationEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);

        // ─────────────── Notificări & SIEM (Admin) ───────────────
        api.MapGet("/notifications", (NotificationService n) => n.Masked())
            .RequireAuthorization(AdminEndpoints.AdminPolicy);

        api.MapPut("/notifications", async (NotificationSettings req, NotificationService n, AuditService audit) =>
        {
            if (await n.SaveAsync(req) is { } error) return Results.BadRequest(error);
            var s = n.Current;
            var on = new[] { ("Telegram", s.Telegram.Enabled), ("e-mail", s.Email.Enabled), ("Teams", s.Teams.Enabled), ("Slack", s.Slack.Enabled),
                             ("webhook", s.Webhook.Enabled), ("syslog", s.Syslog.Enabled) }
                .Where(x => x.Item2).Select(x => x.Item1);
            await audit.LogAsync("notifications.update", "Canale active: " + (string.Join(", ", on) is { Length: > 0 } l ? l : "niciunul"));
            return Results.Ok(n.Masked());
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        api.MapPost("/notifications/test/{channel}", async (string channel, NotificationService n, AuditService audit, CancellationToken ct) =>
        {
            var error = await n.TestAsync(channel, ct);
            await audit.LogAsync("notifications.test", $"Test {channel}: {error ?? "OK"}");
            return Results.Ok(new { ok = error is null, error });
        }).RequireAuthorization(AdminEndpoints.AdminPolicy).RequireRateLimiting("strict");

        // ─────────────── GeoIP ───────────────
        api.MapGet("/geoip", async (GeoIpService geo, SettingsStore settings, NetGuardDb db, Guid? agentId) =>
        {
            var since = DateTime.UtcNow.AddHours(-24);
            var q = db.Connections.AsNoTracking().Where(c => c.Timestamp >= since && c.Country != null && c.EventType == NetGuard.Shared.ConnectionEventType.Opened);
            if (agentId is not null) q = q.Where(c => c.AgentId == agentId);
            var top = await q.GroupBy(c => c.Country!)
                .Select(g => new { country = g.Key, connections = g.Count(), bytes = g.Sum(c => c.BytesSent + c.BytesReceived) })
                .OrderByDescending(x => x.connections).Take(15).ToListAsync();
            var orgs = await q.Where(c => c.AsnOrg != null).GroupBy(c => c.AsnOrg!)
                .Select(g => new { org = g.Key, connections = g.Count(), bytes = g.Sum(c => c.BytesSent + c.BytesReceived) })
                .OrderByDescending(x => x.connections).Take(15).ToListAsync();
            return new
            {
                status = geo.Status(),
                topOrganizations = orgs,
                watched = await settings.GetAsync(SettingsStore.GeoWatchKey) ?? "",
                topCountries = top
            };
        });

        api.MapPut("/geoip/watch", async (GeoWatchRequest req, SettingsStore settings, AuditService audit) =>
        {
            var codes = (req.Countries ?? "").ToUpperInvariant()
                .Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries).Distinct().ToList();
            if (codes.FirstOrDefault(c => !CountryCode().IsMatch(c)) is { } bad)
                return Results.BadRequest($"Cod de țară invalid: {bad} (ISO 3166-1 alfa-2, ex. RU)");
            var value = string.Join(",", codes.Order());
            await settings.SetAsync(SettingsStore.GeoWatchKey, value);
            await audit.LogAsync("geoip.watch", value.Length == 0 ? "Nicio țară monitorizată" : "Țări monitorizate: " + value);
            return Results.Ok(new { watched = value });
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        api.MapPost("/geoip/refresh", async (GeoIpService geo, AuditService audit, CancellationToken ct) =>
        {
            var error = await geo.DownloadAsync(ct);
            await audit.LogAsync("geoip.refresh", error ?? "Baza GeoIP actualizată");
            return error is null ? Results.Ok(geo.Status()) : Results.Problem(error, statusCode: 502);
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        // ─────────────── Categorii de site-uri (filtru DNS) ───────────────
        api.MapGet("/categories", (CategoryService c) => c.Status());

        api.MapPost("/categories/refresh", async (CategoryService c, AuditService audit, CancellationToken ct) =>
        {
            await c.RefreshAsync(ct);
            await audit.LogAsync("categories.refresh", "Liste de categorii actualizate");
            return Results.Ok(c.Status());
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        // Detalii: descriere, surse originale și licențe, utilizare în reguli, blocări în ultimele 7 zile
        api.MapGet("/categories/details", async (CategoryService c, NetGuardDb db) =>
        {
            var since = DateTime.UtcNow.AddDays(-7);
            var rules = await db.Rules.AsNoTracking().Where(r => r.Type == RuleType.BlockCategory)
                .Select(r => new { r.Value, r.Enabled, r.AgentId, r.GroupId }).ToListAsync();
            var blocked = await db.DnsQueries.AsNoTracking()
                .Where(d => d.Timestamp >= since && d.BlockedBy != null && d.BlockedBy.StartsWith("categorie: "))
                .GroupBy(d => d.BlockedBy!).Select(g => new { g.Key, Count = g.Count() })
                .ToDictionaryAsync(x => x.Key, x => x.Count);
            var status = c.Status().ToDictionary(x => x.Id);
            return CategoryService.All.Select(cat =>
            {
                var st = status[cat.Id];
                var used = rules.Where(r => r.Value == cat.Id).ToList();
                return new
                {
                    cat.Id, cat.Name, cat.Description, cat.Source, url = cat.Url, cat.Homepage, cat.Frequency, cat.Origins, cat.Note,
                    st.Count, st.UpdatedAt, st.Error, st.Sha256,
                    rules = used.Count(r => r.Enabled),
                    scopes = used.Where(r => r.Enabled).Select(r => r.AgentId != null ? "stație" : r.GroupId != null ? "grup" : "global").Distinct(),
                    blocked7d = blocked.GetValueOrDefault("categorie: " + cat.Id)
                };
            });
        });

        // Căutare în lista unei categorii (paginată)
        api.MapGet("/categories/{id}/domains", (string id, CategoryService c, string? q, int? skip, int? take) =>
        {
            if (!CategoryService.Exists(id)) return Results.NotFound();
            var all = c.Domains(id);
            IEnumerable<string> m = all;
            if (!string.IsNullOrWhiteSpace(q)) m = all.Where(d => d.Contains(q.Trim().ToLowerInvariant(), StringComparison.Ordinal));
            var list = m.ToList();
            return Results.Ok(new
            {
                total = all.Length, matches = list.Count,
                items = list.Skip(Math.Max(0, skip ?? 0)).Take(Math.Clamp(take ?? 200, 1, 1000))
            });
        });

        // Ce a blocat categoria: cele mai blocate domenii și stațiile afectate
        api.MapGet("/categories/{id}/stats", async (string id, NetGuardDb db, int? days) =>
        {
            if (!CategoryService.Exists(id)) return Results.NotFound();
            var since = DateTime.UtcNow.AddDays(-Math.Clamp(days ?? 7, 1, 90));
            var key = "categorie: " + id;
            var q = db.DnsQueries.AsNoTracking().Where(d => d.Timestamp >= since && d.BlockedBy == key);
            var topDomains = await q.GroupBy(d => d.QueryName).Select(g => new { name = g.Key, count = g.Count() })
                .OrderByDescending(x => x.count).Take(15).ToListAsync();
            var byAgent = await q.GroupBy(d => d.AgentId).Select(g => new { agentId = g.Key, count = g.Count() })
                .OrderByDescending(x => x.count).Take(15).ToListAsync();
            var hosts = await db.Agents.AsNoTracking().ToDictionaryAsync(a => a.Id, a => a.Hostname);
            return Results.Ok(new
            {
                total = await q.CountAsync(),
                topDomains,
                topStations = byAgent.Select(x => new { x.agentId, hostname = hosts.GetValueOrDefault(x.agentId, "?"), x.count })
            });
        });

        // În ce categorii e un domeniu (inclusiv prin domeniul părinte, ca filtrul agentului)
        api.MapGet("/categories/lookup", (CategoryService c, string? domain) =>
        {
            if (string.IsNullOrWhiteSpace(domain)) return Results.BadRequest("Introdu un domeniu");
            var name = domain.Trim().ToLowerInvariant();
            if (name.Contains("://") && Uri.TryCreate(name, UriKind.Absolute, out var u)) name = u.Host;
            if (!RuleValidator.IsValidDomain(name.TrimEnd('.'))) return Results.BadRequest("Domeniu invalid");
            return Results.Ok(new { domain = name, matches = c.Lookup(name).Select(m => new { category = m.Category, matchedDomain = m.MatchedDomain }) });
        });

        api.MapGet("/categories/{id}/download", (string id, CategoryService c) =>
            CategoryService.Exists(id) && c.Content(id) is { } bytes
                ? Results.File(bytes, "text/plain; charset=utf-8", $"netguard-categorie-{id}.txt")
                : Results.NotFound());

        // ─────────────── Blocări de site-uri pe categorii (pagina Ansamblu) ───────────────
        // O deschidere de site produce de regulă mai multe interogări DNS (A, AAAA, HTTPS) în aceeași secundă:
        // le numărăm o singură dată per stație + site + secundă, ca cifra să reflecte încercările de acces.
        api.MapGet("/stats/blocks", async (NetGuardDb db, int? days) =>
        {
            var d = Math.Clamp(days ?? 7, 1, 90);
            var rows = await BlockedRowsAsync(db, d, null);
            var groups = rows.GroupBy(r => BlockGroup(r.BlockedBy).Key).ToDictionary(g => g.Key, g => g.ToList());
            var keys = CategoryService.All.Select(c => "cat:" + c.Id).Concat(["rules", "virustotal"]).Concat(groups.Keys).Distinct();
            var result = keys.Select(k =>
            {
                var list = groups.GetValueOrDefault(k) ?? [];
                return new
                {
                    key = k, label = BlockLabel(k), count = list.Sum(r => r.Count),
                    sites = list.Select(r => r.QueryName).Distinct().Count(),
                    stations = list.Select(r => r.AgentId).Distinct().Count()
                };
            }).OrderByDescending(x => x.count).ThenBy(x => x.label).ToList();
            return Results.Ok(new { days = d, total = result.Sum(x => x.count), groups = result });
        });

        api.MapGet("/stats/blocks/details", async (NetGuardDb db, string key, int? days) =>
        {
            var d = Math.Clamp(days ?? 7, 1, 90);
            var rows = (await BlockedRowsAsync(db, d, key)).Where(r => BlockGroup(r.BlockedBy).Key == key).ToList();
            var hosts = await db.Agents.AsNoTracking().ToDictionaryAsync(a => a.Id, a => a.Hostname);
            var items = rows.GroupBy(r => new { r.QueryName, r.AgentId })
                .Select(g => new
                {
                    domain = g.Key.QueryName, agentId = g.Key.AgentId, hostname = hosts.GetValueOrDefault(g.Key.AgentId, "?"),
                    count = g.Sum(r => r.Count), lastSeen = g.Max(r => r.Last), process = g.OrderByDescending(r => r.Last).First().ProcessName,
                    reason = BlockGroup(g.First().BlockedBy).Detail
                })
                .OrderByDescending(x => x.count).ThenByDescending(x => x.lastSeen).Take(1000).ToList();
            var byStation = items.GroupBy(x => x.hostname).Select(g => new { hostname = g.Key, count = g.Sum(x => x.count), sites = g.Count() })
                .OrderByDescending(x => x.count).ToList();
            return Results.Ok(new { key, label = BlockLabel(key), days = d, items, byStation });
        });

        // ─────────────── Aplicații și procese ───────────────
        api.MapGet("/applications", async (NetGuardDb db, Guid? agentId) =>
        {
            var q = db.Applications.AsNoTracking();
            if (agentId is not null) q = q.Where(a => a.AgentId == agentId);
            return await q.OrderBy(a => a.Path).Take(5000).Select(a => new
            {
                a.AgentId, a.Path, a.CompanyName, a.ProductName, a.FileDescription, a.FileVersion,
                a.Signature, a.Signer, a.SignatureSource
            }).ToListAsync();
        });

        api.MapGet("/applications/detail", async (NetGuardDb db, Guid agentId, string path) =>
        {
            var app = await db.Applications.AsNoTracking().FirstOrDefaultAsync(a => a.AgentId == agentId && a.Path == path);
            if (app is null) return Results.NotFound();
            // Același binar (același hash) pe alte stații, și aceeași cale cu alt conținut (versiuni diferite / fișier înlocuit)
            var sameHash = app.Sha256 is null ? 0 : await db.Applications.CountAsync(a => a.Sha256 == app.Sha256);
            var variants = await db.Applications.AsNoTracking()
                .Where(a => a.Path == app.Path && a.Sha256 != app.Sha256)
                .Select(a => new { a.Sha256, a.FileVersion, a.Signature }).Distinct().Take(10).ToListAsync();
            var agents = await db.Agents.CountAsync();
            return Results.Ok(new { app, stationsWithSameBinary = sameHash, totalStations = agents, otherVersions = variants });
        });

        api.MapGet("/processes", async (NetGuardDb db, System.Security.Claims.ClaimsPrincipal user, Guid agentId, int pid, DateTime? at) =>
        {
            var q = db.Processes.AsNoTracking().Where(p => p.AgentId == agentId && p.Pid == pid);
            var list = await q.OrderByDescending(p => p.SeenAt).Take(20).ToListAsync();
            // PID-urile se refolosesc: alegem instanța pornită cel mai recent înaintea momentului conexiunii
            var when = (at ?? DateTime.UtcNow).ToUniversalTime().AddMinutes(1);
            var best = list.Where(p => p.StartTime is null || p.StartTime <= when).OrderByDescending(p => p.StartTime).FirstOrDefault()
                       ?? list.FirstOrDefault();
            if (best is null) return Results.NotFound();
            // Linia de comandă poate conține date sensibile: doar Operator / Admin
            if (!user.IsInRole(Roles.Admin) && !user.IsInRole(Roles.Operator)) best.CommandLine = null;
            return Results.Ok(best);
        });

        // ─────────────── mTLS ───────────────
        api.MapGet("/tls", async (AgentCertificateAuthority ca, IConfiguration config, NetGuardDb db) => new
        {
            caSha256 = ca.CaSha256,
            caSubject = ca.CaCertificate.Subject,
            caNotAfter = ca.CaCertificate.NotAfter.ToUniversalTime(),
            agentUrl = config["NetGuard:Tls:AgentUrl"] ?? "",
            requireAgentCertificate = config.GetValue("NetGuard:Tls:RequireAgentCertificate", false),
            agents = await db.Agents.CountAsync(),
            agentsWithCertificate = await db.Agents.CountAsync(a => a.CertThumbprint != null)
        });
    }
}

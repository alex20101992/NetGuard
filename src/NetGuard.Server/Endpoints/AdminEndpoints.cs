using System.Security.Claims;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Detection;
using NetGuard.Server.Services;
using NetGuard.Shared;

namespace NetGuard.Server.Endpoints;

public sealed record LoginRequest(string Username, string Password, string? TotpCode = null);
public sealed record ChangePasswordRequest(string CurrentPassword, string NewPassword);
public sealed record CreateRuleRequest(
    RuleType Type, string Value, Guid? AgentId,
    int? GroupId = null,
    TrafficDirection Direction = TrafficDirection.Outbound,
    NetProtocol Protocol = NetProtocol.Any,
    string? Description = null,
    RuleSchedule? Schedule = null,
    bool BlockResources = false);
public sealed record SetEnabledRequest(bool Enabled);
/// <summary>Mai multe site-uri deodată (listă din textbox sau fișier .txt): o regulă per site, aceeași țintă și program.</summary>
public sealed record BulkRuleRequest(
    RuleType Type, List<string> Values, Guid? AgentId = null, int? GroupId = null,
    string? Description = null, RuleSchedule? Schedule = null, bool BlockResources = false);
public sealed record MfaCodeRequest(string Code);
public sealed record MfaDisableRequest(string Password, string Code);
public sealed record CreateUserRequest(string Username, string Password, string Role);
public sealed record UpdateUserRequest(string? Role, bool? Disabled);
public sealed record ResetPasswordRequest(string NewPassword);
public sealed record AlertStatusRequest(AlertStatus Status, string? Note);
public sealed record AutoBlockRequest(bool Enabled);

public static partial class AdminEndpoints
{
    public const string CsrfHeader = "X-NetGuard-Csrf";
    public const string OperatorPolicy = "Operator";
    public const string AdminPolicy = "Admin";
    private const string MfaPurpose = "NetGuard.Totp.v1";
    private static readonly TimeSpan OnlineWindow = TimeSpan.FromSeconds(30);

    [GeneratedRegex("^[a-zA-Z0-9._-]{3,64}$")]
    private static partial Regex UsernameRegex();

    public static void MapAdminEndpoints(this WebApplication app)
    {
        // ─────────────── Autentificare ───────────────
        var auth = app.MapGroup("/api/auth").AddEndpointFilter(RequireCsrfHeader);

        auth.MapPost("/login", async (LoginRequest req, NetGuardDb db, HttpContext ctx,
            LoginThrottle throttle, AuditService audit, IDataProtectionProvider dp) =>
        {
            var key = $"{req.Username?.ToLowerInvariant()}|{ctx.Connection.RemoteIpAddress}";
            if (throttle.IsLocked(key))
                return Results.Problem("Prea multe încercări. Reîncearcă peste 5 minute.", statusCode: 429);

            var user = await db.Admins.FirstOrDefaultAsync(a => a.Username == req.Username);
            if (user is null || user.Disabled || !PasswordHasher.Verify(req.Password ?? "", user.PasswordHash))
            {
                throttle.Fail(key);
                await audit.LogAsync("auth.login.failed", $"Autentificare eșuată pentru '{req.Username}'", "anonymous");
                return Results.Unauthorized();
            }

            // Al doilea factor (TOTP)
            if (user.TotpEnabled)
            {
                if (string.IsNullOrWhiteSpace(req.TotpCode))
                    return Results.Ok(new { mfaRequired = true });
                var secret = dp.CreateProtector(MfaPurpose).Unprotect(user.TotpSecret!);
                var step = Totp.Verify(secret, req.TotpCode, user.TotpLastStep);
                if (step is null)
                {
                    throttle.Fail(key);
                    await audit.LogAsync("auth.mfa.failed", $"Cod MFA invalid pentru '{user.Username}'", "anonymous");
                    return Results.Problem("Cod de autentificare invalid.", statusCode: 401);
                }
                user.TotpLastStep = step.Value;
                await db.SaveChangesAsync();
            }
            throttle.Success(key);

            var identity = new ClaimsIdentity(
                [new Claim(ClaimTypes.Name, user.Username), new Claim(ClaimTypes.Role, user.Role)],
                CookieAuthenticationDefaults.AuthenticationScheme);
            await ctx.SignInAsync(new ClaimsPrincipal(identity));
            await audit.LogAsync("auth.login", user.TotpEnabled ? "Autentificare reușită (cu MFA)" : "Autentificare reușită", user.Username);
            return Results.Ok(new { username = user.Username, role = user.Role });
        }).RequireRateLimiting("strict");

        auth.MapPost("/logout", async (HttpContext ctx) =>
        {
            await ctx.SignOutAsync();
            return Results.Ok();
        });

        auth.MapGet("/me", async (ClaimsPrincipal principal, NetGuardDb db) =>
        {
            if (principal.Identity?.IsAuthenticated != true) return Results.Unauthorized();
            var u = await db.Admins.AsNoTracking().FirstOrDefaultAsync(a => a.Username == principal.Identity.Name);
            return u is null ? Results.Unauthorized() : Results.Ok(new { username = u.Username, role = u.Role, mfaEnabled = u.TotpEnabled });
        });

        auth.MapPost("/password", async (ChangePasswordRequest req, ClaimsPrincipal principal,
            NetGuardDb db, AuditService audit) =>
        {
            var user = await CurrentUser(db, principal);
            if (user is null || !PasswordHasher.Verify(req.CurrentPassword, user.PasswordHash))
                return Results.BadRequest("Parola curentă este greșită");
            if (req.NewPassword.Length < 12)
                return Results.BadRequest("Parola nouă trebuie să aibă minim 12 caractere");
            user.PasswordHash = PasswordHasher.Hash(req.NewPassword);
            await db.SaveChangesAsync();
            await audit.LogAsync("auth.password", "Parolă schimbată");
            return Results.Ok();
        }).RequireAuthorization();

        // MFA: generare secret → confirmare cu un cod → activ
        auth.MapPost("/mfa/setup", async (ClaimsPrincipal principal, NetGuardDb db, IDataProtectionProvider dp) =>
        {
            var user = await CurrentUser(db, principal);
            if (user is null) return Results.Unauthorized();
            var secret = Totp.NewSecret();
            user.TotpPendingSecret = dp.CreateProtector(MfaPurpose).Protect(secret);
            await db.SaveChangesAsync();
            return Results.Ok(new { secret, uri = Totp.ProvisioningUri("NetGuard", user.Username, secret) });
        }).RequireAuthorization();

        auth.MapPost("/mfa/enable", async (MfaCodeRequest req, ClaimsPrincipal principal, NetGuardDb db,
            IDataProtectionProvider dp, AuditService audit) =>
        {
            var user = await CurrentUser(db, principal);
            if (user?.TotpPendingSecret is null) return Results.BadRequest("Pornește întâi configurarea MFA");
            var protector = dp.CreateProtector(MfaPurpose);
            var step = Totp.Verify(protector.Unprotect(user.TotpPendingSecret), req.Code, 0);
            if (step is null) return Results.BadRequest("Cod invalid – verifică ora telefonului și reîncearcă");
            user.TotpSecret = user.TotpPendingSecret;
            user.TotpPendingSecret = null;
            user.TotpEnabled = true;
            user.TotpLastStep = step.Value;
            await db.SaveChangesAsync();
            await audit.LogAsync("auth.mfa.enable", "MFA (TOTP) activat");
            return Results.Ok();
        }).RequireAuthorization();

        auth.MapPost("/mfa/disable", async (MfaDisableRequest req, ClaimsPrincipal principal, NetGuardDb db,
            IDataProtectionProvider dp, AuditService audit) =>
        {
            var user = await CurrentUser(db, principal);
            if (user is null || !user.TotpEnabled) return Results.BadRequest("MFA nu este activ");
            if (!PasswordHasher.Verify(req.Password, user.PasswordHash) ||
                Totp.Verify(dp.CreateProtector(MfaPurpose).Unprotect(user.TotpSecret!), req.Code, user.TotpLastStep) is null)
                return Results.BadRequest("Parolă sau cod invalid");
            user.TotpEnabled = false;
            user.TotpSecret = null;
            await db.SaveChangesAsync();
            await audit.LogAsync("auth.mfa.disable", "MFA dezactivat");
            return Results.Ok();
        }).RequireAuthorization();

        // ─────────────── API (orice rol autentificat poate citi) ───────────────
        var api = app.MapGroup("/api").RequireAuthorization().AddEndpointFilter(RequireCsrfHeader);

        api.MapGet("/agents", async (NetGuardDb db, SettingsStore settings) =>
        {
            var now = DateTime.UtcNow;
            var revision = await settings.GetPolicyRevisionAsync();
            var agents = await db.Agents.AsNoTracking().OrderBy(a => a.Hostname).ToListAsync();
            var members = (await db.GroupMembers.AsNoTracking().ToListAsync()).ToLookup(m => m.AgentId, m => m.GroupId);
            return agents.Select(a => AgentView(a, now, revision, members[a.Id]));
        });

        api.MapGet("/agents/{id:guid}", async (Guid id, NetGuardDb db, LiveState live, SettingsStore settings, GeoIpService geo) =>
        {
            var a = await db.Agents.AsNoTracking().FirstOrDefaultAsync(x => x.Id == id);
            if (a is null) return Results.NotFound();
            var groupIds = await db.GroupMembers.AsNoTracking().Where(m => m.AgentId == id).Select(m => m.GroupId).ToListAsync();
            return Results.Ok(new { agent = AgentView(a, DateTime.UtcNow, await settings.GetPolicyRevisionAsync(), groupIds), snapshot = Enrich(live.GetSnapshot(id), geo) });
        });

        api.MapDelete("/agents/{id:guid}", async (Guid id, NetGuardDb db, LiveState live, AuditService audit,
            SettingsStore settings, IHubContext<LiveHub> hub) =>
        {
            var a = await db.Agents.FindAsync(id);
            if (a is null) return Results.NotFound();
            db.Agents.Remove(a);
            await db.Rules.Where(r => r.AgentId == id).ExecuteDeleteAsync();
            await db.GroupMembers.Where(m => m.AgentId == id).ExecuteDeleteAsync();
            await db.InstalledPrograms.Where(p => p.AgentId == id).ExecuteDeleteAsync();
            await db.SaveChangesAsync();
            live.Remove(id);
            await settings.BumpPolicyRevisionAsync();
            await audit.LogAsync("agent.revoke", $"Stație revocată: {a.Hostname} ({id})");
            await hub.Clients.All.SendAsync("agentsChanged");
            return Results.Ok();
        }).RequireAuthorization(AdminPolicy);

        api.MapGet("/connections", async (NetGuardDb db, GeoIpService geo, Guid? agentId, string? q, int? limit, long? beforeId,
            DateTime? from, DateTime? to) =>
        {
            var query = db.Connections.AsNoTracking().AsQueryable();
            if (agentId is not null) query = query.Where(c => c.AgentId == agentId);
            if (from is { } f) { var fu = f.ToUniversalTime(); query = query.Where(c => c.Timestamp >= fu); }
            if (to is { } t) { var tu = t.ToUniversalTime(); query = query.Where(c => c.Timestamp <= tu); }
            if (beforeId is not null) query = query.Where(c => c.Id < beforeId);
            if (!string.IsNullOrWhiteSpace(q))
            {
                var term = q.Trim();
                query = query.Where(c => c.ProcessName.Contains(term) || c.RemoteAddress.Contains(term)
                    || (c.RemoteDomain != null && c.RemoteDomain.Contains(term))
                    || (c.AsnOrg != null && c.AsnOrg.Contains(term))
                    || c.RemotePort.ToString() == term || c.LocalPort.ToString() == term);
            }
            var rows = await query.OrderByDescending(c => c.Id).Take(Math.Clamp(limit ?? 200, 1, 1000)).ToListAsync();
            // Înregistrările dinaintea bazei ASN / GeoIP: completăm la citire (căutare locală, din cache)
            foreach (var r in rows.Where(r => r.AsnOrg is null || r.Country is null))
            {
                r.Country ??= geo.Lookup(r.RemoteAddress);
                if (r.AsnOrg is null && geo.LookupAsn(r.RemoteAddress) is { } asn) { r.Asn = asn.Number; r.AsnOrg = asn.Organization; }
            }
            return rows;
        });

        // blocked: (gol) = toate; any = toate cele blocate; none = doar cele permise; cat:<id> / rules / virustotal / other = un tip anume
        api.MapGet("/dns", async (NetGuardDb db, Guid? agentId, string? q, int? limit, DateTime? from, DateTime? to, string? blocked) =>
        {
            var query = FilterDns(db.DnsQueries.AsNoTracking(), agentId, from, to, blocked);
            if (!string.IsNullOrWhiteSpace(q)) query = query.Where(d => d.QueryName.Contains(q.Trim()) || d.ProcessName.Contains(q.Trim()));
            // După ora interogării (evenimentele din coada offline a agentului ajung mai târziu, cu Id mai mare)
            return await query.OrderByDescending(d => d.Timestamp).ThenByDescending(d => d.Id).Take(Math.Clamp(limit ?? 200, 1, 2000)).ToListAsync();
        });

        // Câte interogări au fost blocate, pe categorii (pentru butoanele de filtrare)
        api.MapGet("/dns/blocked-summary", async (NetGuardDb db, Guid? agentId, DateTime? from, DateTime? to) =>
        {
            var raw = await FilterDns(db.DnsQueries.AsNoTracking(), agentId, from, to, "any")
                .GroupBy(d => d.BlockedBy!).Select(g => new { g.Key, Count = g.Count() }).ToListAsync();
            var groups = raw.GroupBy(r => IntegrationEndpoints.BlockGroup(r.Key).Key)
                .Select(g => new { key = g.Key, label = IntegrationEndpoints.BlockLabel(g.Key), count = g.Sum(x => x.Count) })
                .OrderByDescending(x => x.count).ToList();
            return new { total = groups.Sum(g => g.count), groups };
        });

        api.MapGet("/stats", async (NetGuardDb db, Guid? agentId) =>
        {
            var since = DateTime.UtcNow.AddHours(-24);
            var conns = db.Connections.AsNoTracking()
                .Where(c => c.Timestamp >= since && c.EventType == ConnectionEventType.Opened);
            if (agentId is not null) conns = conns.Where(c => c.AgentId == agentId);
            var closed = db.Connections.AsNoTracking()
                .Where(c => c.Timestamp >= since && c.EventType == ConnectionEventType.Closed);
            if (agentId is not null) closed = closed.Where(c => c.AgentId == agentId);

            var topProcesses = await conns.GroupBy(c => c.ProcessName)
                .Select(g => new { name = g.Key, count = g.Count() })
                .OrderByDescending(x => x.count).Take(10).ToListAsync();
            var topRemote = await conns.Where(c => c.Direction == TrafficDirection.Outbound)
                .GroupBy(c => c.RemoteDomain ?? c.RemoteAddress)
                .Select(g => new { name = g.Key, count = g.Count() })
                .OrderByDescending(x => x.count).Take(10).ToListAsync();
            var topPorts = await conns.Where(c => c.Direction == TrafficDirection.Outbound)
                .GroupBy(c => c.RemotePort)
                .Select(g => new { port = g.Key, count = g.Count() })
                .OrderByDescending(x => x.count).Take(10).ToListAsync();
            var topUpload = await closed.GroupBy(c => c.ProcessName)
                .Select(g => new { name = g.Key, count = g.Sum(x => x.BytesSent) })
                .OrderByDescending(x => x.count).Take(10).ToListAsync();
            var onlineSince = DateTime.UtcNow - OnlineWindow;

            return new
            {
                agentsTotal = await db.Agents.CountAsync(),
                agentsOnline = await db.Agents.CountAsync(a => a.LastSeen >= onlineSince),
                connections24h = await conns.CountAsync(),
                inbound24h = await conns.CountAsync(c => c.Direction == TrafficDirection.Inbound),
                dnsQueries24h = await db.DnsQueries.CountAsync(d => d.Timestamp >= since && (agentId == null || d.AgentId == agentId)),
                activeRules = await db.Rules.CountAsync(r => r.Enabled),
                bytesSent24h = await closed.SumAsync(c => c.BytesSent),
                bytesReceived24h = await closed.SumAsync(c => c.BytesReceived),
                openAlerts = await db.Alerts.CountAsync(a => a.Status == AlertStatus.New),
                topProcesses, topRemote, topPorts, topUpload
            };
        });

        // ─────────────── Reguli (Operator+) ───────────────
        api.MapGet("/rules", async (NetGuardDb db) =>
            await db.Rules.AsNoTracking().OrderByDescending(r => r.Id).ToListAsync());

        api.MapPost("/rules", async (CreateRuleRequest req, ClaimsPrincipal user, NetGuardDb db,
            SettingsStore settings, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var (value, error) = await ValidateRuleAsync(req, db);
            if (error is not null) return Results.BadRequest(error);

            var rule = new PolicyRule
            {
                Enabled = true,
                CreatedBy = user.Identity!.Name!,
                CreatedAt = DateTime.UtcNow
            };
            ApplyRule(rule, req, value!);
            db.Rules.Add(rule);
            await db.SaveChangesAsync();
            await settings.BumpPolicyRevisionAsync();
            await audit.LogAsync("rule.create", $"#{rule.Id} {DescribeRule(rule)}");
            await hub.Clients.All.SendAsync("rulesChanged");
            return Results.Ok(rule);
        }).RequireAuthorization(OperatorPolicy);

        // Adăugare în masă: site-uri (blocare sau excepție), câte o regulă per site, într-o singură revizie de politică
        api.MapPost("/rules/bulk", async (BulkRuleRequest req, ClaimsPrincipal user, NetGuardDb db,
            SettingsStore settings, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            if (req.Type is not (RuleType.BlockDomain or RuleType.AllowDomain))
                return Results.BadRequest("Adăugarea în masă e disponibilă pentru blocarea site-urilor și pentru excepții.");
            if (req.Values is null || req.Values.Count == 0) return Results.BadRequest("Lista de site-uri e goală.");
            if (req.Values.Count > MaxBulkRules) return Results.BadRequest($"Maxim {MaxBulkRules} de site-uri o dată.");

            // Validarea comună (țintă, program) pe primul element; fiecare valoare e validată separat mai jos
            var probe = new CreateRuleRequest(req.Type, "example.com", req.AgentId, req.GroupId, Description: req.Description, Schedule: req.Schedule, BlockResources: req.BlockResources);
            var (_, error) = await ValidateRuleAsync(probe, db);
            if (error is not null) return Results.BadRequest(error);

            var existing = (await db.Rules.AsNoTracking()
                    .Where(r => r.Type == req.Type && r.AgentId == req.AgentId && r.GroupId == req.GroupId)
                    .Select(r => r.Value).ToListAsync())
                .ToHashSet(StringComparer.Ordinal);
            var created = new List<PolicyRule>();
            var skipped = new List<object>();
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var raw in req.Values.Select(v => v?.Trim() ?? "").Where(v => v.Length > 0))
            {
                if (IgnoredHostsTokens.Contains(raw)) continue; // linii din fișiere hosts: „0.0.0.0 site.com”
                if (!RuleValidator.TryNormalize(req.Type, raw, out var value, out var err))
                {
                    skipped.Add(new { value = raw.Length > 100 ? raw[..100] : raw, reason = err });
                    continue;
                }
                if (!seen.Add(value)) continue; // duplicat în aceeași listă
                if (existing.Contains(value))
                {
                    skipped.Add(new { value, reason = "există deja o regulă identică" });
                    continue;
                }
                var rule = new PolicyRule { Enabled = true, CreatedBy = user.Identity!.Name!, CreatedAt = DateTime.UtcNow };
                ApplyRule(rule, probe with { Value = value }, value);
                created.Add(rule);
            }
            if (created.Count > 0)
            {
                db.Rules.AddRange(created);
                await db.SaveChangesAsync();
                await settings.BumpPolicyRevisionAsync();
                var sample = string.Join(", ", created.Take(20).Select(r => r.Value)) + (created.Count > 20 ? $" … (+{created.Count - 20})" : "");
                await audit.LogAsync("rule.bulk-create", $"{created.Count} reguli {req.Type} " +
                    $"scope={(req.AgentId is { } aid ? $"stație {aid}" : req.GroupId is { } gid ? $"grup #{gid}" : "global")}: {sample}");
                await hub.Clients.All.SendAsync("rulesChanged");
            }
            return Results.Ok(new { created = created.Count, skipped });
        }).RequireAuthorization(OperatorPolicy);

        // Editarea unei reguli existente (tip, valoare, țintă, direcție, protocol, descriere, program)
        api.MapPut("/rules/{id:long}", async (long id, CreateRuleRequest req, NetGuardDb db,
            SettingsStore settings, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var rule = await db.Rules.FindAsync(id);
            if (rule is null) return Results.NotFound();
            var (value, error) = await ValidateRuleAsync(req, db);
            if (error is not null) return Results.BadRequest(error);

            var before = DescribeRule(rule);
            ApplyRule(rule, req, value!);
            var after = DescribeRule(rule);
            if (before == after) return Results.Ok(rule);
            await db.SaveChangesAsync();
            await settings.BumpPolicyRevisionAsync();
            await audit.LogAsync("rule.update", $"#{rule.Id}: {before} → {after}");
            await hub.Clients.All.SendAsync("rulesChanged");
            return Results.Ok(rule);
        }).RequireAuthorization(OperatorPolicy);

        api.MapPut("/rules/{id:long}/enabled", async (long id, SetEnabledRequest req, NetGuardDb db,
            SettingsStore settings, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var rule = await db.Rules.FindAsync(id);
            if (rule is null) return Results.NotFound();
            rule.Enabled = req.Enabled;
            rule.UpdatedAt = DateTime.UtcNow;
            await db.SaveChangesAsync();
            await settings.BumpPolicyRevisionAsync();
            await audit.LogAsync(req.Enabled ? "rule.enable" : "rule.disable", $"#{rule.Id} {rule.Type} '{rule.Value}'");
            await hub.Clients.All.SendAsync("rulesChanged");
            return Results.Ok(rule);
        }).RequireAuthorization(OperatorPolicy);

        api.MapDelete("/rules/{id:long}", async (long id, NetGuardDb db, SettingsStore settings,
            AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var rule = await db.Rules.FindAsync(id);
            if (rule is null) return Results.NotFound();
            db.Rules.Remove(rule);
            await db.SaveChangesAsync();
            await settings.BumpPolicyRevisionAsync();
            await audit.LogAsync("rule.delete", $"#{rule.Id} {rule.Type} '{rule.Value}'");
            await hub.Clients.All.SendAsync("rulesChanged");
            return Results.Ok();
        }).RequireAuthorization(OperatorPolicy);

        // ─────────────── Alerte ───────────────
        api.MapGet("/alerts", async (NetGuardDb db, AlertStatus? status, AlertSeverity? severity, Guid? agentId, int? limit) =>
        {
            var q = db.Alerts.AsNoTracking().AsQueryable();
            if (status is not null) q = q.Where(a => a.Status == status);
            if (severity is not null) q = q.Where(a => a.Severity == severity);
            if (agentId is not null) q = q.Where(a => a.AgentId == agentId);
            return await q.OrderByDescending(a => a.LastSeen).Take(Math.Clamp(limit ?? 300, 1, 2000)).ToListAsync();
        });

        api.MapGet("/alerts/summary", async (NetGuardDb db) =>
        {
            var open = await db.Alerts.AsNoTracking().Where(a => a.Status == AlertStatus.New)
                .GroupBy(a => a.Severity).Select(g => new { severity = g.Key, count = g.Count() }).ToListAsync();
            return new { total = open.Sum(x => x.count), bySeverity = open };
        });

        api.MapPut("/alerts/{id:long}/status", async (long id, AlertStatusRequest req, ClaimsPrincipal user,
            NetGuardDb db, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var alert = await db.Alerts.FindAsync(id);
            if (alert is null) return Results.NotFound();
            alert.Status = req.Status;
            alert.HandledBy = user.Identity!.Name;
            if (req.Note is not null) alert.Note = req.Note.Length > 1000 ? req.Note[..1000] : req.Note;
            await db.SaveChangesAsync();
            // Incidentul se închide singur când toate alertele lui sunt rezolvate (și se redeschide cu ele)
            if (alert.IncidentId is { } incId && await db.Incidents.FindAsync(incId) is { } inc)
            {
                var allResolved = !await db.Alerts.AnyAsync(a => a.IncidentId == incId && a.Status != AlertStatus.Resolved);
                if (allResolved && inc.Status != AlertStatus.Resolved) { inc.Status = AlertStatus.Resolved; inc.HandledBy = alert.HandledBy; }
                else if (!allResolved && inc.Status == AlertStatus.Resolved) inc.Status = AlertStatus.Acknowledged;
                await db.SaveChangesAsync();
                await hub.Clients.All.SendAsync("incidentsChanged");
            }
            await audit.LogAsync("alert.status", $"#{alert.Id} '{alert.Title}' → {req.Status}" + (req.Note is null ? "" : $" ({req.Note})"));
            await hub.Clients.All.SendAsync("alertsChanged");
            return Results.Ok(alert);
        }).RequireAuthorization(OperatorPolicy);

        // ─────────────── Threat intel ───────────────
        api.MapGet("/threatintel", async (ThreatIntelService ti, SettingsStore settings) => new
        {
            feeds = ti.Status(),
            autoBlock = await settings.GetAsync(SettingsStore.ThreatIntelAutoBlockKey) == "true",
            blockListSize = ti.GetBlockList().Count
        });

        api.MapPost("/threatintel/refresh", async (ThreatIntelService ti, AuditService audit) =>
        {
            await ti.RefreshAsync();
            await audit.LogAsync("threatintel.refresh", "Feed-uri threat intel actualizate manual");
            return Results.Ok(ti.Status());
        }).RequireAuthorization(AdminPolicy);

        api.MapPut("/threatintel/autoblock", async (AutoBlockRequest req, SettingsStore settings, AuditService audit,
            IHubContext<LiveHub> hub) =>
        {
            await settings.SetAsync(SettingsStore.ThreatIntelAutoBlockKey, req.Enabled ? "true" : "false");
            await settings.BumpPolicyRevisionAsync();
            await audit.LogAsync("threatintel.autoblock", req.Enabled ? "Blocare automată threat intel ACTIVATĂ" : "Blocare automată threat intel dezactivată");
            await hub.Clients.All.SendAsync("rulesChanged");
            return Results.Ok();
        }).RequireAuthorization(AdminPolicy);

        // ─────────────── Audit & setări ───────────────
        api.MapGet("/audit", async (NetGuardDb db, int? limit) =>
            await db.Audit.AsNoTracking().OrderByDescending(a => a.Id).Take(Math.Clamp(limit ?? 300, 1, 2000)).ToListAsync())
            .RequireAuthorization(OperatorPolicy);

        api.MapGet("/settings", async (SettingsStore settings, IConfiguration config, ClaimsPrincipal user, PolicySigningKey key) => new
        {
            enrollmentToken = user.IsInRole(Roles.Admin) ? await settings.GetAsync(SettingsStore.EnrollmentTokenKey) : null,
            policyRevision = await settings.GetPolicyRevisionAsync(),
            retentionDays = config.GetValue("NetGuard:RetentionDays", 30),
            policySigningKey = key.PublicKey
        });

        api.MapPost("/settings/enrollment-token/rotate", async (SettingsStore settings, AuditService audit) =>
        {
            var token = Secrets.NewToken();
            await settings.SetAsync(SettingsStore.EnrollmentTokenKey, token);
            await audit.LogAsync("settings.enrollment-token.rotate", "Token de înrolare regenerat");
            return Results.Ok(new { enrollmentToken = token });
        }).RequireAuthorization(AdminPolicy);

        // ─────────────── Utilizatori (Admin) ───────────────
        var users = api.MapGroup("/users").RequireAuthorization(AdminPolicy);

        users.MapGet("", async (NetGuardDb db) => await db.Admins.AsNoTracking().OrderBy(u => u.Username)
            .Select(u => new { u.Id, u.Username, u.Role, u.Disabled, mfaEnabled = u.TotpEnabled, u.CreatedAt }).ToListAsync());

        users.MapPost("", async (CreateUserRequest req, NetGuardDb db, AuditService audit) =>
        {
            if (!UsernameRegex().IsMatch(req.Username ?? "")) return Results.BadRequest("Nume de utilizator invalid (3-64 caractere: litere, cifre, . _ -)");
            if ((req.Password ?? "").Length < 12) return Results.BadRequest("Parola trebuie să aibă minim 12 caractere");
            if (!Roles.All.Contains(req.Role)) return Results.BadRequest("Rol invalid");
            if (await db.Admins.AnyAsync(u => u.Username == req.Username)) return Results.BadRequest("Utilizatorul există deja");
            var u = new AdminUser { Username = req.Username!, PasswordHash = PasswordHasher.Hash(req.Password!), Role = req.Role, CreatedAt = DateTime.UtcNow };
            db.Admins.Add(u);
            await db.SaveChangesAsync();
            await audit.LogAsync("user.create", $"Utilizator creat: {u.Username} ({u.Role})");
            return Results.Ok(new { u.Id });
        });

        users.MapPut("/{id:int}", async (int id, UpdateUserRequest req, ClaimsPrincipal me, NetGuardDb db, AuditService audit) =>
        {
            var u = await db.Admins.FindAsync(id);
            if (u is null) return Results.NotFound();
            var self = u.Username == me.Identity!.Name;
            if (req.Role is not null && !Roles.All.Contains(req.Role)) return Results.BadRequest("Rol invalid");
            if (self && ((req.Role is not null && req.Role != Roles.Admin) || req.Disabled == true))
                return Results.BadRequest("Nu îți poți elimina propriile drepturi de Admin");
            if (u.Role == Roles.Admin && (req.Role is not null && req.Role != Roles.Admin || req.Disabled == true) &&
                await db.Admins.CountAsync(x => x.Role == Roles.Admin && !x.Disabled) <= 1)
                return Results.BadRequest("Trebuie să rămână cel puțin un Admin activ");
            if (req.Role is not null) u.Role = req.Role;
            if (req.Disabled is not null) u.Disabled = req.Disabled.Value;
            await db.SaveChangesAsync();
            await audit.LogAsync("user.update", $"{u.Username}: rol={u.Role}, dezactivat={u.Disabled}");
            return Results.Ok();
        });

        users.MapPost("/{id:int}/password", async (int id, ResetPasswordRequest req, NetGuardDb db, AuditService audit) =>
        {
            var u = await db.Admins.FindAsync(id);
            if (u is null) return Results.NotFound();
            if (req.NewPassword.Length < 12) return Results.BadRequest("Parola trebuie să aibă minim 12 caractere");
            u.PasswordHash = PasswordHasher.Hash(req.NewPassword);
            await db.SaveChangesAsync();
            await audit.LogAsync("user.password.reset", $"Parolă resetată pentru {u.Username}");
            return Results.Ok();
        });

        users.MapPost("/{id:int}/reset-mfa", async (int id, NetGuardDb db, AuditService audit) =>
        {
            var u = await db.Admins.FindAsync(id);
            if (u is null) return Results.NotFound();
            u.TotpEnabled = false;
            u.TotpSecret = null;
            u.TotpPendingSecret = null;
            await db.SaveChangesAsync();
            await audit.LogAsync("user.mfa.reset", $"MFA resetat pentru {u.Username}");
            return Results.Ok();
        });

        users.MapDelete("/{id:int}", async (int id, ClaimsPrincipal me, NetGuardDb db, AuditService audit) =>
        {
            var u = await db.Admins.FindAsync(id);
            if (u is null) return Results.NotFound();
            if (u.Username == me.Identity!.Name) return Results.BadRequest("Nu îți poți șterge propriul cont");
            if (u.Role == Roles.Admin && await db.Admins.CountAsync(x => x.Role == Roles.Admin && !x.Disabled) <= 1)
                return Results.BadRequest("Trebuie să rămână cel puțin un Admin activ");
            db.Admins.Remove(u);
            await db.SaveChangesAsync();
            await audit.LogAsync("user.delete", $"Utilizator șters: {u.Username}");
            return Results.Ok();
        });
    }

    private static Task<AdminUser?> CurrentUser(NetGuardDb db, ClaimsPrincipal p) =>
        db.Admins.FirstOrDefaultAsync(a => a.Username == p.Identity!.Name);

    /// <summary>Instantaneul live vine de la agent: adăugăm țara și organizația fiecărei adrese remote.</summary>
    private static NetworkSnapshot? Enrich(NetworkSnapshot? s, GeoIpService geo)
    {
        if (s is null) return null;
        ConnectionEvent E(ConnectionEvent c)
        {
            var asn = geo.LookupAsn(c.RemoteAddress);
            return c with { Country = geo.Lookup(c.RemoteAddress), Asn = asn?.Number, AsnOrg = asn?.Organization };
        }
        return s with { OpenConnections = s.OpenConnections.Select(E).ToList(), ListeningPorts = s.ListeningPorts };
    }

    private const int MaxBulkRules = 5000;
    private static readonly HashSet<string> IgnoredHostsTokens = new(StringComparer.OrdinalIgnoreCase)
        { "0.0.0.0", "127.0.0.1", "::", "::1", "localhost", "localhost.localdomain", "broadcasthost" };

    private static async Task<(string? Value, string? Error)> ValidateRuleAsync(CreateRuleRequest req, NetGuardDb db)
    {
        if (!RuleValidator.TryNormalize(req.Type, req.Value, out var value, out var error)) return (null, error);
        if (!RuleValidator.TryValidateSchedule(req.Schedule, out error)) return (null, error);
        if (req.Type == RuleType.BlockCategory && !CategoryService.Exists(value)) return (null, "Categorie necunoscută");
        if (req.AgentId is not null && req.GroupId is not null) return (null, "Alege fie o stație, fie un grup, nu ambele.");
        if (req.Type == RuleType.Isolate && req.AgentId is null && req.GroupId is null)
            return (null, "Izolarea se aplică doar pe o stație sau un grup, nu global.");
        if (req.AgentId is not null && !await db.Agents.AnyAsync(a => a.Id == req.AgentId)) return (null, "Stație inexistentă");
        if (req.GroupId is not null && !await db.Groups.AnyAsync(g => g.Id == req.GroupId)) return (null, "Grup inexistent");
        return (value, null);
    }

    private static void ApplyRule(PolicyRule rule, CreateRuleRequest req, string value)
    {
        var scheduled = req.Schedule is not null && req.Type is not (RuleType.AllowDomain or RuleType.Isolate);
        rule.AgentId = req.AgentId;
        rule.GroupId = req.GroupId;
        rule.Type = req.Type;
        rule.Value = value;
        rule.Direction = req.Type is RuleType.BlockDomain or RuleType.AllowDomain or RuleType.Isolate or RuleType.BlockCategory
            ? TrafficDirection.Outbound : req.Direction;
        rule.Protocol = req.Type == RuleType.BlockPort ? req.Protocol : NetProtocol.Any;
        rule.Description = string.IsNullOrWhiteSpace(req.Description) ? null
            : req.Description.Length > 500 ? req.Description[..500] : req.Description;
        rule.ScheduleDays = scheduled ? string.Join(",", req.Schedule!.Days.Distinct().Order()) : null;
        rule.ScheduleStart = scheduled ? req.Schedule!.Start : null;
        rule.ScheduleEnd = scheduled ? req.Schedule!.End : null;
        rule.BlockResources = req.Type == RuleType.BlockDomain && req.BlockResources;
        rule.UpdatedAt = DateTime.UtcNow;
    }

    private static string DescribeRule(PolicyRule r) =>
        $"{r.Type} '{r.Value}' dir={r.Direction} proto={r.Protocol} " +
        $"scope={(r.AgentId is { } aid ? $"stație {aid}" : r.GroupId is { } gid ? $"grup #{gid}" : "global")}" +
        (r.ScheduleDays is null ? "" : $" program={r.ScheduleDays} {r.ScheduleStart}-{r.ScheduleEnd}") +
        (r.BlockResources ? " blocare-totală" : "") +
        (r.Description is null ? "" : $" „{r.Description}”");

    private static IQueryable<DnsRecord> FilterDns(IQueryable<DnsRecord> q, Guid? agentId, DateTime? from, DateTime? to, string? blocked)
    {
        if (agentId is not null) q = q.Where(d => d.AgentId == agentId);
        if (from is { } f) { var fu = f.ToUniversalTime(); q = q.Where(d => d.Timestamp >= fu); }
        if (to is { } t) { var tu = t.ToUniversalTime(); q = q.Where(d => d.Timestamp <= tu); }
        switch (blocked)
        {
            case null or "": break;
            case "any": q = q.Where(d => d.BlockedBy != null); break;
            case "none": q = q.Where(d => d.BlockedBy == null); break;
            case "rules": q = q.Where(d => d.BlockedBy!.StartsWith("domeniu: ")); break;
            case "virustotal": q = q.Where(d => d.BlockedBy!.StartsWith("virustotal")); break;
            case "other":
                q = q.Where(d => d.BlockedBy != null && !d.BlockedBy.StartsWith("domeniu: ") && !d.BlockedBy.StartsWith("virustotal")
                                 && !d.BlockedBy.StartsWith("categorie: "));
                break;
            default:
                if (blocked.StartsWith("cat:")) { var reason = "categorie: " + blocked[4..]; q = q.Where(d => d.BlockedBy == reason); }
                break;
        }
        return q;
    }

    private static object AgentView(AgentEntity a, DateTime now, long revision, IEnumerable<int> groupIds) => new
    {
        groupIds = groupIds.ToList(),
        a.Id, a.Hostname, a.OsVersion, a.AgentVersion, a.LoggedUser, a.LastIp,
        a.EnrolledAt, a.LastSeen, a.AppliedRevision, a.PolicyError,
        hasCertificate = a.CertThumbprint != null, a.CertNotAfter,
        online = now - a.LastSeen < OnlineWindow,
        policyInSync = a.AppliedRevision == revision
    };

    /// <summary>
    /// Protecție CSRF: cererile care modifică starea trebuie să aibă un header custom.
    /// Un site străin nu poate trimite headere custom cross-origin fără CORS (pe care nu îl activăm),
    /// iar cookie-ul de sesiune este SameSite=Strict.
    /// </summary>
    internal static async ValueTask<object?> RequireCsrfHeader(EndpointFilterInvocationContext ctx, EndpointFilterDelegate next)
    {
        var req = ctx.HttpContext.Request;
        if (!HttpMethods.IsGet(req.Method) && !HttpMethods.IsHead(req.Method) && req.Headers[CsrfHeader] != "1")
            return Results.Problem("Lipsește headerul anti-CSRF", statusCode: 400);
        return await next(ctx);
    }
}


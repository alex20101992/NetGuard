using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Services;
using NetGuard.Shared;

namespace NetGuard.Server.Endpoints;

public sealed record AppInternetRequest(string Target, string? Name, bool Allowed);
public sealed record ProgramRemoveRequest(string RegistryKey, string Mode);

/// <summary>
/// Controlul accesului la internet per aplicație: lista programelor instalate pe o stație (plus aplicațiile portabile
/// văzute în rețea) și un comutator permis/blocat, care creează sau șterge o regulă BlockApp pe acea stație.
/// </summary>
public static class AppControlEndpoints
{
    public static void MapAppControlEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);

        api.MapGet("/agents/{id:guid}/programs", async (Guid id, NetGuardDb db, int? days, DateTime? from, DateTime? to) =>
        {
            if (!await db.Agents.AnyAsync(a => a.Id == id)) return Results.NotFound();
            var programs = await db.InstalledPrograms.AsNoTracking().Where(p => p.AgentId == id).OrderBy(p => p.Name).ToListAsync();
            var catalog = await db.Applications.AsNoTracking().Where(a => a.AgentId == id).ToListAsync();
            var rules = await ApplicableAppRulesAsync(db, id);
            var runRules = await ApplicableAppRulesAsync(db, id, RuleType.BlockAppRun);
            var agentVersion = await db.Agents.Where(a => a.Id == id).Select(a => a.AgentVersion).FirstAsync();
            var commands = (await db.Commands.AsNoTracking().Where(c => c.AgentId == id).OrderByDescending(c => c.CreatedAt).Take(200).ToListAsync())
                .Where(c => c.RegistryKey != null).GroupBy(c => c.RegistryKey!).ToDictionary(g => g.Key, g => g.First());
            var groups = await db.Groups.AsNoTracking().ToDictionaryAsync(g => g.Id, g => g.Name);

            // Utilizarea reală a rețelei: din conexiunile raportate (ultimele 30 de zile), nu din momentul inventarierii fișierului
            var since = DateTime.UtcNow.AddDays(-30);
            var usage = (await db.Connections.AsNoTracking()
                    .Where(c => c.AgentId == id && c.Timestamp >= since && c.ProcessPath != null)
                    .GroupBy(c => c.ProcessPath!)
                    .Select(g => new { Path = g.Key, Last = g.Max(c => c.Timestamp), Count = g.Count() })
                    .ToListAsync())
                .GroupBy(u => u.Path, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => (Last: g.Max(x => x.Last), Count: g.Sum(x => x.Count)), StringComparer.OrdinalIgnoreCase);
            // Trafic (octeți trimiși / primiți) în perioada aleasă: raportat de agent la închiderea fiecărei conexiuni
            // Perioada: interval explicit (from/to, din selectorul paginii) sau ultimele N zile
            var trafficSince = from?.ToUniversalTime() ?? DateTime.UtcNow.AddDays(-Math.Clamp(days ?? 1, 1, 30));
            var trafficUntil = to?.ToUniversalTime() ?? DateTime.UtcNow.AddMinutes(1);
            var traffic = (await db.Connections.AsNoTracking()
                    .Where(c => c.AgentId == id && c.EventType == ConnectionEventType.Closed && c.Timestamp >= trafficSince
                                && c.Timestamp <= trafficUntil && c.ProcessPath != null)
                    .GroupBy(c => c.ProcessPath!)
                    .Select(g => new { Path = g.Key, Sent = g.Sum(c => c.BytesSent), Received = g.Sum(c => c.BytesReceived) })
                    .ToListAsync())
                .GroupBy(t => t.Path, StringComparer.OrdinalIgnoreCase)
                .ToDictionary(g => g.Key, g => (Sent: g.Sum(x => x.Sent), Received: g.Sum(x => x.Received)), StringComparer.OrdinalIgnoreCase);
            // Aplicații văzute în rețea: catalogul (cu semnătură) + căile din conexiuni care nu au intrat încă în catalog
            var byPath = catalog.GroupBy(a => a.Path, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
            var networkPaths = byPath.Keys.Union(usage.Keys, StringComparer.OrdinalIgnoreCase).Union(traffic.Keys, StringComparer.OrdinalIgnoreCase).ToList();

            object? RunBlock(string? target) => Block(target, runRules);
            object? Block(string? target, List<PolicyRule>? source = null)
            {
                if (target is null) return null;
                var r = (source ?? rules).FirstOrDefault(r => Covers(r.Value, target));
                if (r is null) return null;
                return new
                {
                    ruleId = r.Id,
                    scope = r.AgentId is not null ? "agent" : r.GroupId is not null ? "group" : "global",
                    group = r.GroupId is { } g ? groups.GetValueOrDefault(g) : null,
                    exact = string.Equals(r.Value, target, StringComparison.OrdinalIgnoreCase) && r.AgentId == id
                };
            }

            var covered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var list = programs.Select(p =>
            {
                var target = p.InstallLocation ?? p.MainExe;
                var used = networkPaths.Where(path => (p.InstallLocation is not null && path.StartsWith(p.InstallLocation, StringComparison.OrdinalIgnoreCase))
                                                      || string.Equals(path, p.MainExe, StringComparison.OrdinalIgnoreCase)).ToList();
                foreach (var u in used) covered.Add(u);
                var stats = used.Select(u => usage.GetValueOrDefault(u)).Where(x => x.Count > 0).ToList();
                return new
                {
                    p.Name, p.Publisher, p.Version, p.InstallLocation, p.MainExe, p.Scope, p.InstallDate,
                    target, blockable = target is not null && RuleValidator.TryNormalize(RuleType.BlockApp, target, out _, out _),
                    protectedReason = target is null ? "Programul nu are un dosar propriu cunoscut" : RuleValidator.ProtectedAppPath(target),
                    blocked = Block(target),
                    runBlocked = RunBlock(target),
                    p.RegistryKey,
                    uninstallable = p.RegistryKey is not null && (p.WindowsInstaller || p.UninstallString is not null || p.QuietUninstallString is not null),
                    lastCommand = p.RegistryKey is not null && commands.GetValueOrDefault(p.RegistryKey) is { } lc
                        ? new { lc.Id, lc.Type, lc.Status, lc.CreatedAt, lc.CompletedAt, lc.Output } : null,
                    lastNetwork = stats.Count == 0 ? (DateTime?)null : stats.Max(x => x.Last),
                    connections = stats.Sum(x => x.Count),
                    catalogSeen = used.Select(u => byPath.GetValueOrDefault(u)?.LastSeen).Max(),
                    sent = used.Sum(u => traffic.GetValueOrDefault(u).Sent),
                    received = used.Sum(u => traffic.GetValueOrDefault(u).Received),
                    networkExes = used.Select(System.IO.Path.GetFileName).Distinct(StringComparer.OrdinalIgnoreCase).Take(10)
                };
            }).ToList();

            // Restul: aplicații portabile, din alte dosare, componente Windows. Versiunile multiple ale aceluiași
            // executabil (dosare versionate: Teams, Defender…) sunt grupate într-un singur rând – cea mai recentă cale.
            var others = networkPaths.Where(path => !covered.Contains(path))
                .Select(path =>
                {
                    var app = byPath.GetValueOrDefault(path);
                    var use = usage.GetValueOrDefault(path);
                    return new { Path = path, App = app, Last = use.Count > 0 ? use.Last : (DateTime?)null, use.Count };
                })
                .GroupBy(x => (File: System.IO.Path.GetFileName(x.Path).ToLowerInvariant(), Folder: VersionlessFolder(x.Path)))
                .Select(g =>
                {
                    var latest = g.OrderByDescending(x => x.Last ?? DateTime.MinValue).ThenByDescending(x => x.App?.LastSeen).First();
                    var a = latest.App;
                    var file = System.IO.Path.GetFileName(latest.Path);
                    var kind = Kind(latest.Path);
                    return new
                    {
                        name = file,
                        description = a?.FileDescription is { Length: > 0 } d && !d.All(c => char.IsDigit(c) || c is '.' or '-') ? d : a?.ProductName,
                        publisher = a?.CompanyName, version = a?.FileVersion, target = latest.Path,
                        signature = a?.Signature ?? "Unknown", signer = a?.Signer, kind,
                        suspicious = SuspiciousReason(latest.Path, a),
                        blockable = RuleValidator.TryNormalize(RuleType.BlockApp, latest.Path, out _, out _),
                        protectedReason = RuleValidator.ProtectedAppPath(latest.Path),
                        versioned = kind == "store" || g.Count() > 1 || !string.Equals(g.Key.Folder, System.IO.Path.GetDirectoryName(latest.Path), StringComparison.OrdinalIgnoreCase),
                        versions = g.Count(),
                        blocked = Block(latest.Path),
                        runBlocked = RunBlock(latest.Path),
                        lastNetwork = g.Max(x => x.Last),
                        connections = g.Sum(x => x.Count),
                        catalogSeen = g.Max(x => x.App?.LastSeen),
                        sent = g.Sum(x => traffic.GetValueOrDefault(x.Path).Sent),
                        received = g.Sum(x => traffic.GetValueOrDefault(x.Path).Received)
                    };
                })
                .OrderByDescending(x => x.suspicious is not null).ThenBy(x => x.kind == "app" ? 0 : 1)
                .ThenByDescending(x => x.lastNetwork ?? DateTime.MinValue).ToList();

            return Results.Ok(new
            {
                reportedAt = programs.FirstOrDefault()?.ReportedAt, days = Math.Clamp(days ?? 1, 1, 30), programs = list, others,
                appManagement = AgentEndpoints.SupportsAppManagement(agentVersion), agentVersion
            });
        });

        api.MapPut("/agents/{id:guid}/programs/internet", async (Guid id, AppInternetRequest req, NetGuardDb db,
            System.Security.Claims.ClaimsPrincipal user, SettingsStore settings, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var agent = await db.Agents.FindAsync(id);
            if (agent is null) return Results.NotFound();
            if (!RuleValidator.TryNormalize(RuleType.BlockApp, req.Target ?? "", out var target, out var error))
                return Results.BadRequest(error);
            var name = string.IsNullOrWhiteSpace(req.Name) ? System.IO.Path.GetFileName(target.TrimEnd('\\')) : req.Name.Trim();
            if (name.Length > 150) name = name[..150];

            var own = (await db.Rules.Where(r => r.Type == RuleType.BlockApp && r.AgentId == id).ToListAsync())
                .Where(r => string.Equals(r.Value, target, StringComparison.OrdinalIgnoreCase)).ToList();
            if (req.Allowed)
            {
                db.Rules.RemoveRange(own);
            }
            else if (own.Count > 0)
            {
                foreach (var r in own) { r.Enabled = true; r.UpdatedAt = DateTime.UtcNow; }
            }
            else
            {
                db.Rules.Add(new PolicyRule
                {
                    AgentId = id, Type = RuleType.BlockApp, Value = target, Direction = TrafficDirection.Both,
                    Description = $"Internet blocat: {name}", Enabled = true, CreatedBy = user.Identity!.Name!,
                    CreatedAt = DateTime.UtcNow, UpdatedAt = DateTime.UtcNow
                });
            }
            await db.SaveChangesAsync();
            await settings.BumpPolicyRevisionAsync();
            await audit.LogAsync("app.internet", $"{agent.Hostname}: {name} → internet {(req.Allowed ? "PERMIS" : "BLOCAT")} ({target})");
            await hub.Clients.All.SendAsync("rulesChanged");

            if (req.Allowed)
            {
                // Poate fi blocată în continuare de o regulă de grup / globală
                var inherited = (await ApplicableAppRulesAsync(db, id)).FirstOrDefault(r => Covers(r.Value, target));
                if (inherited is not null)
                    return Results.Conflict($"Aplicația rămâne blocată de regula #{inherited.Id} " +
                        $"({(inherited.GroupId is not null ? "regulă de grup" : inherited.AgentId is not null ? "regulă a stației" : "regulă globală")}). " +
                        "Modific-o din Politici.");
            }
            return Results.Ok();
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);

        // Pornire permisă / interzisă pentru o aplicație (dosar sau executabil) pe stație: regulă BlockAppRun
        api.MapPut("/agents/{id:guid}/programs/launch", async (Guid id, AppInternetRequest req, NetGuardDb db,
            System.Security.Claims.ClaimsPrincipal user, SettingsStore settings, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var agent = await db.Agents.FindAsync(id);
            if (agent is null) return Results.NotFound();
            if (!RuleValidator.TryNormalize(RuleType.BlockAppRun, req.Target ?? "", out var target, out var error))
                return Results.BadRequest(error);
            var name = string.IsNullOrWhiteSpace(req.Name) ? System.IO.Path.GetFileName(target.TrimEnd('\\')) : req.Name.Trim();
            if (name.Length > 150) name = name[..150];
            var own = (await db.Rules.Where(r => r.Type == RuleType.BlockAppRun && r.AgentId == id).ToListAsync())
                .Where(r => string.Equals(r.Value, target, StringComparison.OrdinalIgnoreCase)).ToList();
            if (req.Allowed) db.Rules.RemoveRange(own);
            else if (own.Count > 0) foreach (var r in own) { r.Enabled = true; r.UpdatedAt = DateTime.UtcNow; }
            else
                db.Rules.Add(new PolicyRule
                {
                    AgentId = id, Type = RuleType.BlockAppRun, Value = target, Direction = TrafficDirection.Both,
                    Description = $"Pornire interzisă: {name}", Enabled = true, CreatedBy = user.Identity!.Name!,
                    CreatedAt = DateTime.UtcNow, UpdatedAt = DateTime.UtcNow
                });
            await db.SaveChangesAsync();
            await settings.BumpPolicyRevisionAsync();
            await audit.LogAsync("app.launch", $"{agent.Hostname}: {name} → pornire {(req.Allowed ? "PERMISĂ" : "INTERZISĂ")} ({target})");
            await hub.Clients.All.SendAsync("rulesChanged");
            if (req.Allowed && (await ApplicableAppRulesAsync(db, id, RuleType.BlockAppRun)).FirstOrDefault(r => Covers(r.Value, target)) is { } inherited)
                return Results.Conflict($"Aplicația rămâne interzisă de regula #{inherited.Id} " +
                    $"({(inherited.GroupId is not null ? "regulă de grup" : inherited.AgentId is not null ? "regulă a stației" : "regulă globală")}). Modific-o din Politici.");
            return Results.Ok(new
            {
                warning = !req.Allowed && !AgentEndpoints.SupportsAppManagement(agent.AgentVersion)
                    ? $"Agentul de pe {agent.Hostname} are versiunea {agent.AgentVersion}: interzicerea pornirii se aplică după actualizarea la 0.6.0." : null
            });
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);

        // Ce ar elimina „Eliminare completă” (din ce știe serverul)
        api.MapGet("/agents/{id:guid}/programs/removal-preview", async (Guid id, string registryKey, NetGuardDb db) =>
        {
            var p = await db.InstalledPrograms.AsNoTracking().FirstOrDefaultAsync(x => x.AgentId == id && x.RegistryKey == registryKey);
            if (p is null) return Results.NotFound("Programul nu mai apare în inventarul stației");
            var folder = p.InstallLocation ?? (p.MainExe is null ? null : System.IO.Path.GetDirectoryName(p.MainExe) + "\\");
            var autoruns = folder is null ? [] : (await db.Autoruns.AsNoTracking().Where(a => a.AgentId == id).ToListAsync())
                .Where(a => a.Command.Contains(folder.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
                .Select(a => new { a.Location, a.Name, a.Command }).ToList();
            var since = DateTime.UtcNow.AddDays(-7);
            var running = folder is null ? 0 : await db.ProcessStarts.AsNoTracking()
                .CountAsync(s => s.AgentId == id && s.Path != null && s.Path.StartsWith(folder) && s.Timestamp >= since);
            return Results.Ok(new { p.Name, p.Publisher, p.Version, folder, autoruns, recentStarts = running });
        });

        // Dezinstalare sau eliminare completă: comandă semnată pentru agent
        api.MapPost("/agents/{id:guid}/programs/remove", async (Guid id, ProgramRemoveRequest req, NetGuardDb db,
            System.Security.Claims.ClaimsPrincipal user, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var agent = await db.Agents.FindAsync(id);
            if (agent is null) return Results.NotFound();
            if (req.Mode is not ("uninstall" or "remove")) return Results.BadRequest("Mod invalid (uninstall sau remove)");
            if (!AgentEndpoints.SupportsAppManagement(agent.AgentVersion))
                return Results.BadRequest($"Agentul de pe {agent.Hostname} are versiunea {agent.AgentVersion}: dezinstalarea de la distanță necesită 0.6.0.");
            var p = await db.InstalledPrograms.AsNoTracking().FirstOrDefaultAsync(x => x.AgentId == id && x.RegistryKey == req.RegistryKey);
            if (p is null) return Results.NotFound("Programul nu mai apare în inventarul stației");
            if (p.Name.Contains("netguard", StringComparison.OrdinalIgnoreCase)) return Results.BadRequest("Agentul NetGuard nu poate fi dezinstalat de aici.");
            if (req.Mode == "uninstall" && !(p.WindowsInstaller || p.UninstallString is not null || p.QuietUninstallString is not null))
                return Results.BadRequest("Programul nu are o comandă de dezinstalare – folosește Eliminare completă.");
            if (await db.Commands.AnyAsync(c => c.AgentId == id && c.RegistryKey == req.RegistryKey && (c.Status == "pending" || c.Status == "sent" || c.Status == "running")))
                return Results.Conflict("Există deja o comandă în curs pentru acest program.");
            var program = new ProgramRef(p.Name, p.RegistryKey, p.Publisher, p.InstallLocation, p.MainExe, p.Scope);
            var cmd = new AgentCommandRecord
            {
                Id = Guid.NewGuid(), AgentId = id, Type = req.Mode, ProgramName = p.Name, RegistryKey = p.RegistryKey,
                Payload = System.Text.Json.JsonSerializer.Serialize(program, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web)),
                CreatedBy = user.Identity!.Name!, CreatedAt = DateTime.UtcNow
            };
            db.Commands.Add(cmd);
            await db.SaveChangesAsync();
            await audit.LogAsync("program." + req.Mode, $"{agent.Hostname}: {(req.Mode == "remove" ? "ELIMINARE COMPLETĂ" : "dezinstalare")} „{p.Name}” {p.Version} ({p.InstallLocation ?? p.MainExe ?? p.RegistryKey})");
            await hub.Clients.All.SendAsync("commandsChanged", id);
            return Results.Ok(new { cmd.Id, cmd.Status });
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        api.MapGet("/agents/{id:guid}/commands", async (Guid id, NetGuardDb db) =>
            await db.Commands.AsNoTracking().Where(c => c.AgentId == id).OrderByDescending(c => c.CreatedAt).Take(50)
                .Select(c => new { c.Id, c.Type, c.ProgramName, c.Status, c.Output, c.CreatedBy, c.CreatedAt, c.SentAt, c.CompletedAt }).ToListAsync());
    }

    private static readonly string[] SuspiciousParts =
        [@"\users\public\", @"\appdata\local\temp\", @"\windows\temp\", @"\downloads\", @"\$recycle.bin\", @"\programdata\temp\"];

    /// <summary>Componentă Windows / aplicație Microsoft Store / aplicație obișnuită.</summary>
    private static string Kind(string path)
    {
        var p = path.ToLowerInvariant();
        if (p.Contains(@"\program files\windowsapps\")) return "store";
        if (p.Length > 3 && p[1] == ':' && (p[3..].StartsWith(@"windows\") || p.Contains(@"\programdata\microsoft\windows defender\")
            || p.Contains(@"\program files\windows defender\"))) return "windows";
        return "app";
    }

    /// <summary>De ce merită atenție: nesemnat / semnătură invalidă / rulează dintr-o locație folosită de malware.</summary>
    private static string? SuspiciousReason(string path, AppRecord? a)
    {
        var p = path.ToLowerInvariant();
        var reasons = new List<string>();
        if (a?.Signature == "Invalid") reasons.Add("semnătură digitală invalidă (fișier modificat)");
        else if (a?.Signature == "Unsigned" && !p.Contains("netguard")) reasons.Add("nesemnat digital");
        if (SuspiciousParts.Any(p.Contains)) reasons.Add("rulează dintr-o locație folosită frecvent de malware");
        return reasons.Count == 0 ? null : string.Join("; ", reasons);
    }

    /// <summary>Dosarul fără segmentele de versiune (ex. …\Platform\4.18.26100.4-0\ → …\Platform), pentru gruparea versiunilor.</summary>
    private static string VersionlessFolder(string path)
    {
        var dir = System.IO.Path.GetDirectoryName(path) ?? "";
        var parts = dir.Split('\\').Select(seg =>
            System.Text.RegularExpressions.Regex.IsMatch(seg, @"^v?\d+(\.\d+){1,4}([-+_.][\w.+-]*)?$") ? "*"
            : System.Text.RegularExpressions.Regex.Replace(seg, @"_\d+(\.\d+){2,3}_", "_*_")); // pachete Store: Nume_1.2.3.4_x64__id
        return string.Join('\\', parts).ToLowerInvariant();
    }

    /// <summary>Regula (executabil sau dosar) acoperă ținta? Un dosar acoperă tot ce e în el.</summary>
    private static bool Covers(string ruleValue, string target) =>
        string.Equals(ruleValue, target, StringComparison.OrdinalIgnoreCase)
        || (ruleValue.EndsWith('\\') && target.StartsWith(ruleValue, StringComparison.OrdinalIgnoreCase));

    private static async Task<List<PolicyRule>> ApplicableAppRulesAsync(NetGuardDb db, Guid agentId, RuleType type = RuleType.BlockApp)
    {
        var groupIds = await db.GroupMembers.AsNoTracking().Where(m => m.AgentId == agentId).Select(m => m.GroupId).ToListAsync();
        return await db.Rules.AsNoTracking()
            .Where(r => r.Enabled && r.Type == type &&
                        ((r.AgentId == null && r.GroupId == null) || r.AgentId == agentId || (r.GroupId != null && groupIds.Contains(r.GroupId.Value))))
            .OrderBy(r => r.AgentId == agentId ? 0 : 1).ToListAsync();
    }
}

public sealed record UrlScanRequest(string Url);

/// <summary>Setările VirusTotal, verificarea manuală a unui link și istoricul verificărilor.</summary>
public static class VirusTotalEndpoints
{
    public static void MapVirusTotalEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api/virustotal").RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);

        api.MapGet("", async (Detection.VirusTotalService vt, NetGuardDb db) =>
        {
            var since = DateTime.UtcNow.AddDays(-30);
            var counts = await db.DomainReputations.AsNoTracking().Where(r => r.CheckedAt >= since)
                .GroupBy(r => r.Verdict).Select(g => new { verdict = g.Key, count = g.Count() }).ToListAsync();
            return Results.Ok(new
            {
                settings = vt.Masked(), active = vt.Active, usedToday = vt.UsedToday, queue = vt.QueueLength,
                verdicts30d = counts
            });
        });

        api.MapPut("", async (Detection.VirusTotalSettings req, Detection.VirusTotalService vt, SettingsStore settings, AuditService audit,
            IHubContext<LiveHub> hub) =>
        {
            if (await vt.SaveAsync(req) is { } error) return Results.BadRequest(error);
            await settings.BumpPolicyRevisionAsync();
            await audit.LogAsync("virustotal.update", vt.Active
                ? $"Verificare VirusTotal activă ({(vt.Settings.BlockBeforeOpen ? "blocare înainte de deschidere" : "doar alertă")}, prag {vt.Settings.MinDetections} detecții)"
                : "Verificare VirusTotal dezactivată");
            await hub.Clients.All.SendAsync("rulesChanged");
            return Results.Ok(vt.Masked());
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        api.MapPost("/test", async (UrlScanRequest? req, Detection.VirusTotalService vt, CancellationToken ct) =>
        {
            var error = await vt.TestAsync(req?.Url, ct);
            return Results.Ok(new { ok = error is null, error });
        }).RequireAuthorization(AdminEndpoints.AdminPolicy).RequireRateLimiting("strict");

        // Verificarea manuală a unui link (ex. dintr-un e-mail suspect raportat de un utilizator)
        api.MapPost("/scan-url", async (UrlScanRequest req, Detection.VirusTotalService vt, AuditService audit, CancellationToken ct) =>
        {
            var url = req.Url?.Trim() ?? "";
            if (!url.Contains("://")) url = "http://" + url;
            if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || u.Scheme is not ("http" or "https") || url.Length > 2000)
                return Results.BadRequest("Link invalid");
            try
            {
                var result = await vt.ScanUrlAsync(u.ToString(), ct);
                await audit.LogAsync("virustotal.scan-url", $"{u.Host}: {result.Malicious}/{result.Total} detecții");
                return Results.Ok(result);
            }
            catch (InvalidOperationException ex) { return Results.BadRequest(ex.Message); }
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy).RequireRateLimiting("strict");

        // Ultimele verificări (filtrabile după verdict)
        api.MapGet("/domains", async (NetGuardDb db, string? verdict, string? q, int? limit) =>
        {
            var query = db.DomainReputations.AsNoTracking().AsQueryable();
            if (!string.IsNullOrEmpty(verdict)) query = query.Where(r => r.Verdict == verdict);
            if (!string.IsNullOrWhiteSpace(q)) query = query.Where(r => r.Domain.Contains(q.Trim().ToLower()));
            var rows = await query.OrderByDescending(r => r.CheckedAt).Take(Math.Clamp(limit ?? 200, 1, 1000)).ToListAsync();
            var hosts = await db.Agents.AsNoTracking().ToDictionaryAsync(a => a.Id, a => a.Hostname);
            return rows.Select(r => new
            {
                r.Domain, r.Verdict, r.Malicious, r.Suspicious, r.Harmless, r.Undetected, r.Total, r.Reputation, r.Categories,
                r.CheckedAt, r.FirstSeen, firstHost = r.FirstAgentId is { } id ? hosts.GetValueOrDefault(id) : null
            });
        });

        // Fals pozitiv: șterge verdictul (și, opțional, deblochează prin excepție din Politici)
        api.MapDelete("/domains/{domain}", async (string domain, Detection.VirusTotalService vt, AuditService audit) =>
        {
            await vt.ForgetAsync(domain.ToLowerInvariant());
            await audit.LogAsync("virustotal.forget", $"Verdict VirusTotal șters pentru {domain} (va fi re-verificat)");
            return Results.Ok();
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);
    }
}

public sealed record TrafficAlertRequest(Guid? AgentId, string? AppPath, string? AppName, int ThresholdMb, string Direction, int WindowMinutes, bool Enabled = true);

/// <summary>Alarmele de consum de trafic (MB) per aplicație.</summary>
public static class TrafficAlertEndpoints
{
    public static void MapTrafficAlertEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api/traffic-alerts").RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);

        // Alarmele care privesc o stație: ale ei + cele pentru toate stațiile
        api.MapGet("", async (NetGuardDb db, Guid? agentId) =>
        {
            var q = db.TrafficAlerts.AsNoTracking().AsQueryable();
            if (agentId is not null) q = q.Where(r => r.AgentId == null || r.AgentId == agentId);
            var hosts = await db.Agents.AsNoTracking().ToDictionaryAsync(a => a.Id, a => a.Hostname);
            return (await q.OrderBy(r => r.Id).ToListAsync()).Select(r => new
            {
                r.Id, r.AgentId, hostname = r.AgentId is { } id ? hosts.GetValueOrDefault(id) : null, r.AppPath, r.AppName,
                r.ThresholdMb, r.Direction, r.WindowMinutes, window = Detection.TrafficAlertService.WindowLabel(r.WindowMinutes),
                r.Enabled, r.CreatedBy, r.CreatedAt, r.LastTriggeredAt
            });
        });

        api.MapPost("", async (TrafficAlertRequest req, NetGuardDb db, System.Security.Claims.ClaimsPrincipal user, AuditService audit) =>
        {
            if (Validate(req, out var path) is { } error) return Results.BadRequest(error);
            if (req.AgentId is not null && !await db.Agents.AnyAsync(a => a.Id == req.AgentId)) return Results.BadRequest("Stație inexistentă");
            var rule = new TrafficAlertRule
            {
                AgentId = req.AgentId, AppPath = path, AppName = Name(req, path), ThresholdMb = req.ThresholdMb, Direction = req.Direction,
                WindowMinutes = req.WindowMinutes, Enabled = req.Enabled, CreatedBy = user.Identity!.Name!, CreatedAt = DateTime.UtcNow
            };
            db.TrafficAlerts.Add(rule);
            await db.SaveChangesAsync();
            await audit.LogAsync("traffic-alert.create", Describe(rule));
            return Results.Ok(rule);
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);

        api.MapPut("/{id:long}", async (long id, TrafficAlertRequest req, NetGuardDb db, AuditService audit) =>
        {
            var rule = await db.TrafficAlerts.FindAsync(id);
            if (rule is null) return Results.NotFound();
            if (Validate(req, out var path) is { } error) return Results.BadRequest(error);
            rule.AgentId = req.AgentId; rule.AppPath = path; rule.AppName = Name(req, path); rule.ThresholdMb = req.ThresholdMb;
            rule.Direction = req.Direction; rule.WindowMinutes = req.WindowMinutes; rule.Enabled = req.Enabled;
            await db.SaveChangesAsync();
            await audit.LogAsync("traffic-alert.update", Describe(rule));
            return Results.Ok(rule);
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);

        api.MapDelete("/{id:long}", async (long id, NetGuardDb db, AuditService audit) =>
        {
            var rule = await db.TrafficAlerts.FindAsync(id);
            if (rule is null) return Results.NotFound();
            db.TrafficAlerts.Remove(rule);
            await db.SaveChangesAsync();
            await audit.LogAsync("traffic-alert.delete", Describe(rule));
            return Results.Ok();
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);

        // Evaluare imediată (altfel rulează automat la 5 minute)
        api.MapPost("/evaluate", async (Detection.TrafficAlertService svc) => Results.Ok(new { alerts = await svc.EvaluateAsync() }))
            .RequireAuthorization(AdminEndpoints.OperatorPolicy);
    }

    private static string? Validate(TrafficAlertRequest req, out string? path)
    {
        path = null;
        if (req.ThresholdMb is < 1 or > 10_000_000) return "Pragul trebuie să fie între 1 MB și 10 TB";
        if (req.Direction is not ("total" or "sent" or "received")) return "Direcție invalidă";
        if (!Detection.TrafficAlertService.Windows.Contains(req.WindowMinutes)) return "Interval invalid (1 oră, 24 de ore sau 7 zile)";
        if (!string.IsNullOrWhiteSpace(req.AppPath))
        {
            // Aceeași validare de cale ca la blocare, dar alarmele sunt permise și pe procesele protejate (doar monitorizare)
            var p = req.AppPath.Trim().Trim('"');
            if (p.Length > 400 || !(p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || p.EndsWith('\\')) || !(p.Length > 3 && p[1] == ':'))
                return "Calea aplicației trebuie să fie un executabil sau un dosar complet";
            path = p;
        }
        return null;
    }

    private static string? Name(TrafficAlertRequest req, string? path) =>
        string.IsNullOrWhiteSpace(req.AppName) ? (path is null ? null : Path.GetFileName(path.TrimEnd('\\'))) : req.AppName.Trim()[..Math.Min(150, req.AppName.Trim().Length)];

    private static string Describe(TrafficAlertRule r) =>
        $"#{r.Id} {(r.AppName ?? "orice aplicație")} > {r.ThresholdMb} MB ({r.Direction}) în {Detection.TrafficAlertService.WindowLabel(r.WindowMinutes)}, " +
        $"{(r.AgentId is null ? "toate stațiile" : $"stația {r.AgentId}")}{(r.Enabled ? "" : " (dezactivată)")}";
}

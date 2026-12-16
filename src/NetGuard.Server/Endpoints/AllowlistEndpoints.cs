using System.Security.Claims;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Services;
using NetGuard.Shared;

namespace NetGuard.Server.Endpoints;

public sealed record AllowlistModeRequest(string Mode);
public sealed record AllowItem(string Path, string? Name);
public sealed record AllowRequest(Guid? AgentId, int? GroupId, List<AllowItem> Items);
public sealed record ApproveSeenRequest(int Days = 30);

/// <summary>
/// Lista albă de aplicații („doar aplicațiile aprobate pornesc”): aprobările (pe stație, grup sau toate stațiile),
/// modul (dezactivat / doar raportare / blocare) și aplicațiile detectate pe stație, cu starea fiecăreia.
/// </summary>
public static class AllowlistEndpoints
{
    public static readonly string[] Modes = ["off", AppAllowlistPolicy.Audit, AppAllowlistPolicy.Enforce];

    /// <summary>Componente mereu permise pe stație (aproximare pe server a listei Essential a agentului).</summary>
    public static bool IsEssential(string path)
    {
        var p = path.ToLowerInvariant();
        return (p.Length > 3 && p[1] == ':' && p[2..].StartsWith(@"\windows\")) || p.Contains(@"\windows defender")
               || p.Contains(@"\netguard\") || p.Contains(@"\windows defender advanced threat protection\");
    }

    private static bool Covers(string entry, string target) =>
        string.Equals(entry, target, StringComparison.OrdinalIgnoreCase)
        || (entry.EndsWith('\\') && target.StartsWith(entry, StringComparison.OrdinalIgnoreCase));

    /// <summary>Modul efectiv: al stației sau cel implicit (toate stațiile).</summary>
    private static async Task<(string Effective, string? Own, string Default)> ModeAsync(NetGuardDb db, Guid agentId)
    {
        var rows = await db.AllowlistModes.AsNoTracking().Where(m => m.AgentId == agentId || m.AgentId == null).ToListAsync();
        var own = rows.FirstOrDefault(m => m.AgentId == agentId)?.Mode;
        var def = rows.FirstOrDefault(m => m.AgentId == null)?.Mode ?? "off";
        return (own ?? def, own, def);
    }

    private static async Task<List<AppAllowEntry>> EntriesAsync(NetGuardDb db, Guid agentId, List<int>? groupIds = null)
    {
        groupIds ??= await db.GroupMembers.AsNoTracking().Where(m => m.AgentId == agentId).Select(m => m.GroupId).ToListAsync();
        return await db.AllowEntries.AsNoTracking()
            .Where(e => (e.AgentId == null && e.GroupId == null) || e.AgentId == agentId || (e.GroupId != null && groupIds.Contains(e.GroupId.Value)))
            .ToListAsync();
    }

    /// <summary>Partea din politica semnată a stației (null = dezactivată).</summary>
    public static async Task<AppAllowlistPolicy?> PolicyForAsync(NetGuardDb db, Guid agentId, List<int> groupIds)
    {
        var (mode, _, _) = await ModeAsync(db, agentId);
        if (mode == "off") return null;
        var entries = await EntriesAsync(db, agentId, groupIds);
        return new AppAllowlistPolicy(mode, entries.Select(e => e.Path).Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(p => p).ToList());
    }

    public static void MapAllowlistEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);

        api.MapGet("/agents/{id:guid}/allowlist", async (Guid id, NetGuardDb db, int? days) =>
        {
            var agent = await db.Agents.AsNoTracking().FirstOrDefaultAsync(a => a.Id == id);
            if (agent is null) return Results.NotFound();
            var (effective, own, def) = await ModeAsync(db, id);
            var entries = await EntriesAsync(db, id);
            var groups = await db.Groups.AsNoTracking().ToDictionaryAsync(g => g.Id, g => g.Name);
            var since = DateTime.UtcNow.AddDays(-Math.Clamp(days ?? 30, 1, 90));
            var starts = await db.ProcessStarts.AsNoTracking()
                .Where(p => p.AgentId == id && p.Timestamp >= since && !p.SystemAccount && p.Path != null)
                .GroupBy(p => p.Path!)
                .Select(g => new
                {
                    Path = g.Key, Count = g.Count(p => !p.Blocked), Last = g.Max(p => p.Timestamp),
                    WouldBlock = g.Count(p => p.NotAllowed && !p.Blocked), Blocked = g.Count(p => p.NotAllowed && p.Blocked)
                }).ToListAsync();
            var catalog = (await db.Applications.AsNoTracking().Where(a => a.AgentId == id)
                    .Select(a => new { a.Path, a.FileDescription, a.ProductName, a.CompanyName, a.Signature, a.Signer }).ToListAsync())
                .GroupBy(a => a.Path, StringComparer.OrdinalIgnoreCase).ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);
            var programs = await db.InstalledPrograms.AsNoTracking().Where(p => p.AgentId == id).ToListAsync();

            object? Approval(string target)
            {
                var e = entries.OrderBy(x => x.AgentId == id ? 0 : x.GroupId is not null ? 1 : 2).FirstOrDefault(x => Covers(x.Path, target));
                if (e is null) return null;
                return new
                {
                    entryId = e.Id, e.Path, exact = e.AgentId == id && string.Equals(e.Path, target, StringComparison.OrdinalIgnoreCase),
                    scope = e.AgentId is not null ? "agent" : e.GroupId is not null ? "group" : "global",
                    group = e.GroupId is { } g ? groups.GetValueOrDefault(g) : null
                };
            }

            var essential = starts.Where(s => IsEssential(s.Path)).ToList();
            var rest = starts.Where(s => !IsEssential(s.Path)).ToList();
            var used = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var rows = new List<object>();
            // Programele instalate: aprobate pe dosar (toate executabilele lor, și după actualizări)
            foreach (var p in programs.Where(p => p.InstallLocation is not null && !IsEssential(p.InstallLocation)))
            {
                var folder = p.InstallLocation!;
                if (!RuleValidator.TryNormalize(RuleType.BlockApp, folder, out _, out _)) continue;
                var s = rest.Where(x => x.Path.StartsWith(folder, StringComparison.OrdinalIgnoreCase)).ToList();
                foreach (var x in s) used.Add(x.Path);
                rows.Add(new
                {
                    target = folder, kind = "installed", name = p.Name, publisher = p.Publisher, p.Version, signature = (string?)null,
                    starts = s.Sum(x => x.Count), last = s.Count == 0 ? (DateTime?)null : s.Max(x => x.Last),
                    wouldBlock = s.Sum(x => x.WouldBlock), blocked = s.Sum(x => x.Blocked),
                    exes = s.Select(x => System.IO.Path.GetFileName(x.Path)).Distinct(StringComparer.OrdinalIgnoreCase).Take(8),
                    approval = Approval(folder)
                });
            }
            // Restul: executabile pornite din afara programelor instalate (portabile, Descărcări…)
            foreach (var s in rest.Where(x => !used.Contains(x.Path)))
            {
                var a = catalog.GetValueOrDefault(s.Path);
                rows.Add(new
                {
                    target = s.Path, kind = "other",
                    name = a?.FileDescription is { Length: > 0 } d ? d : a?.ProductName ?? System.IO.Path.GetFileName(s.Path),
                    publisher = a?.CompanyName, Version = (string?)null, signature = a?.Signature,
                    starts = s.Count, last = (DateTime?)s.Last, wouldBlock = s.WouldBlock, blocked = s.Blocked,
                    exes = (IEnumerable<string>)[System.IO.Path.GetFileName(s.Path)], approval = Approval(s.Path)
                });
            }
            return Results.Ok(new
            {
                mode = effective, ownMode = own, defaultMode = def,
                supported = AgentEndpoints.SupportsAllowlist(agent.AgentVersion), agent.AgentVersion,
                essential = new { count = essential.Count, starts = essential.Sum(x => x.Count) },
                entries = entries.Select(e => new
                {
                    e.Id, e.Path, e.Name, e.CreatedBy, e.CreatedAt,
                    scope = e.AgentId is not null ? "agent" : e.GroupId is not null ? "group" : "global",
                    group = e.GroupId is { } g ? groups.GetValueOrDefault(g) : null
                }),
                apps = rows
            });
        });

        api.MapPut("/agents/{id:guid}/allowlist/mode", async (Guid id, AllowlistModeRequest req, NetGuardDb db, ClaimsPrincipal user,
            SettingsStore settings, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var agent = await db.Agents.FindAsync(id);
            if (agent is null) return Results.NotFound();
            return await SetModeAsync(db, id, agent.Hostname, req.Mode, user, settings, audit, hub);
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        api.MapPut("/allowlist/default-mode", async (AllowlistModeRequest req, NetGuardDb db, ClaimsPrincipal user,
            SettingsStore settings, AuditService audit, IHubContext<LiveHub> hub) =>
            await SetModeAsync(db, null, "toate stațiile (implicit)", req.Mode, user, settings, audit, hub))
            .RequireAuthorization(AdminEndpoints.AdminPolicy);

        api.MapPost("/allowlist", async (AllowRequest req, NetGuardDb db, ClaimsPrincipal user, SettingsStore settings,
            AuditService audit, IHubContext<LiveHub> hub) =>
        {
            if (req.Items is null || req.Items.Count == 0) return Results.BadRequest("Nicio aplicație selectată");
            if (req.Items.Count > 2000) return Results.BadRequest("Cel mult 2000 de aplicații o dată");
            if (req.AgentId is not null && !await db.Agents.AnyAsync(a => a.Id == req.AgentId)) return Results.BadRequest("Stație inexistentă");
            if (req.AgentId is null && req.GroupId is not null && !await db.Groups.AnyAsync(g => g.Id == req.GroupId)) return Results.BadRequest("Grup inexistent");
            var groupId = req.AgentId is null ? req.GroupId : null;
            var existing = await db.AllowEntries.Where(e => e.AgentId == req.AgentId && e.GroupId == groupId).Select(e => e.Path).ToListAsync();
            var have = existing.ToHashSet(StringComparer.OrdinalIgnoreCase);
            var added = new List<string>();
            foreach (var item in req.Items)
            {
                // Aceeași validare ca la blocare: cale completă, fără rădăcini largi (C:\, Program Files, profiluri, AppData)
                if (!RuleValidator.TryNormalize(RuleType.BlockApp, item.Path, out var path, out var error))
                    return Results.BadRequest($"{item.Path}: {error}");
                if (!have.Add(path)) continue;
                var name = string.IsNullOrWhiteSpace(item.Name) ? System.IO.Path.GetFileName(path.TrimEnd('\\')) : item.Name.Trim();
                db.AllowEntries.Add(new AppAllowEntry
                {
                    AgentId = req.AgentId, GroupId = groupId, Path = path, Name = name.Length > 200 ? name[..200] : name,
                    CreatedBy = user.Identity!.Name!, CreatedAt = DateTime.UtcNow
                });
                added.Add(name);
            }
            await db.SaveChangesAsync();
            if (added.Count > 0)
            {
                await settings.BumpPolicyRevisionAsync();
                await audit.LogAsync("allowlist.add", $"{await ScopeLabel(db, req.AgentId, groupId)}: aprobate {added.Count} aplicații ({string.Join(", ", added.Take(20))}{(added.Count > 20 ? "…" : "")})");
                await hub.Clients.All.SendAsync("rulesChanged");
            }
            return Results.Ok(new { added = added.Count });
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        api.MapDelete("/allowlist/{id:long}", async (long id, NetGuardDb db, SettingsStore settings, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var e = await db.AllowEntries.FindAsync(id);
            if (e is null) return Results.NotFound();
            db.AllowEntries.Remove(e);
            await db.SaveChangesAsync();
            await settings.BumpPolicyRevisionAsync();
            await audit.LogAsync("allowlist.remove", $"{await ScopeLabel(db, e.AgentId, e.GroupId)}: aprobare retrasă pentru {e.Name} ({e.Path})");
            await hub.Clients.All.SendAsync("rulesChanged");
            return Results.Ok();
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);

        // „Aprobă tot ce s-a folosit”: aplicațiile pornite de utilizatori în ultimele N zile (referința de pornire)
        api.MapPost("/agents/{id:guid}/allowlist/approve-seen", async (Guid id, ApproveSeenRequest req, NetGuardDb db, ClaimsPrincipal user,
            SettingsStore settings, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var agent = await db.Agents.FindAsync(id);
            if (agent is null) return Results.NotFound();
            var since = DateTime.UtcNow.AddDays(-Math.Clamp(req.Days, 1, 90));
            var paths = await db.ProcessStarts.AsNoTracking()
                .Where(p => p.AgentId == id && p.Timestamp >= since && !p.SystemAccount && p.Path != null && !p.Blocked)
                .Select(p => p.Path!).Distinct().ToListAsync();
            var programs = await db.InstalledPrograms.AsNoTracking().Where(p => p.AgentId == id && p.InstallLocation != null).ToListAsync();
            var entries = await EntriesAsync(db, id);
            var targets = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var path in paths.Where(p => !IsEssential(p)))
            {
                if (entries.Any(e => Covers(e.Path, path))) continue;
                var prog = programs.FirstOrDefault(p => path.StartsWith(p.InstallLocation!, StringComparison.OrdinalIgnoreCase)
                                                        && RuleValidator.TryNormalize(RuleType.BlockApp, p.InstallLocation!, out _, out _));
                if (prog is not null) targets[prog.InstallLocation!] = prog.Name;
                else if (RuleValidator.TryNormalize(RuleType.BlockApp, path, out var exe, out _)) targets[exe] = System.IO.Path.GetFileName(exe);
            }
            var have = entries.Where(e => e.AgentId == id).Select(e => e.Path).ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var (path, name) in targets.Where(t => !have.Contains(t.Key)))
                db.AllowEntries.Add(new AppAllowEntry { AgentId = id, Path = path, Name = name.Length > 200 ? name[..200] : name, CreatedBy = user.Identity!.Name!, CreatedAt = DateTime.UtcNow });
            await db.SaveChangesAsync();
            if (targets.Count > 0)
            {
                await settings.BumpPolicyRevisionAsync();
                await audit.LogAsync("allowlist.add", $"{agent.Hostname}: aprobate {targets.Count} aplicații folosite în ultimele {req.Days} zile");
                await hub.Clients.All.SendAsync("rulesChanged");
            }
            return Results.Ok(new { added = targets.Count });
        }).RequireAuthorization(AdminEndpoints.AdminPolicy);
    }

    private static async Task<IResult> SetModeAsync(NetGuardDb db, Guid? agentId, string label, string mode, ClaimsPrincipal user,
        SettingsStore settings, AuditService audit, IHubContext<LiveHub> hub)
    {
        if (!(Modes.Contains(mode) || (mode == "inherit" && agentId is not null)))
            return Results.BadRequest("Mod invalid (off, audit, enforce" + (agentId is null ? "" : ", inherit") + ")");
        var row = await db.AllowlistModes.FirstOrDefaultAsync(m => m.AgentId == agentId);
        if (mode == "inherit") { if (row is not null) db.AllowlistModes.Remove(row); }
        else
        {
            if (row is null) db.AllowlistModes.Add(row = new AppAllowlistMode { AgentId = agentId });
            row.Mode = mode;
            row.UpdatedBy = user.Identity!.Name!;
            row.UpdatedAt = DateTime.UtcNow;
        }
        await db.SaveChangesAsync();
        await settings.BumpPolicyRevisionAsync();
        var text = mode switch { "off" => "dezactivată", "audit" => "DOAR RAPORTARE", "enforce" => "BLOCARE", _ => "moștenită (implicit)" };
        await audit.LogAsync("allowlist.mode", $"{label}: lista albă de aplicații → {text}");
        await hub.Clients.All.SendAsync("rulesChanged");
        return Results.Ok();
    }

    private static async Task<string> ScopeLabel(NetGuardDb db, Guid? agentId, int? groupId) =>
        agentId is { } a ? (await db.Agents.FindAsync(a))?.Hostname ?? a.ToString()
        : groupId is { } g ? "grupul " + ((await db.Groups.FindAsync(g))?.Name ?? g.ToString())
        : "toate stațiile";
}

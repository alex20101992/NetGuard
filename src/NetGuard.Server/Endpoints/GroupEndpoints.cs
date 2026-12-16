using System.Text.RegularExpressions;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Services;

namespace NetGuard.Server.Endpoints;

public sealed record GroupRequest(string Name, string? Description, string? Color);
public sealed record GroupMembersRequest(List<Guid> AgentIds);
public sealed record AgentGroupsRequest(List<int> GroupIds);

/// <summary>
/// Grupuri de stații: o regulă poate ținti toate stațiile, un grup sau o singură stație.
/// Orice schimbare de apartenență modifică politica stațiilor afectate, deci incrementează revizia.
/// </summary>
public static partial class GroupEndpoints
{
    [GeneratedRegex("^#[0-9a-fA-F]{6}$")]
    private static partial Regex ColorRegex();

    public static void MapGroupEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);

        api.MapGet("/groups", async (NetGuardDb db) =>
        {
            var groups = await db.Groups.AsNoTracking().OrderBy(g => g.Name).ToListAsync();
            var members = await db.GroupMembers.AsNoTracking().ToListAsync();
            var ruleCounts = await db.Rules.AsNoTracking().Where(r => r.GroupId != null)
                .GroupBy(r => r.GroupId!.Value).Select(g => new { id = g.Key, count = g.Count() })
                .ToDictionaryAsync(x => x.id, x => x.count);
            return groups.Select(g => new
            {
                g.Id, g.Name, g.Description, g.Color, g.CreatedAt,
                agentIds = members.Where(m => m.GroupId == g.Id).Select(m => m.AgentId).ToList(),
                ruleCount = ruleCounts.GetValueOrDefault(g.Id)
            });
        });

        api.MapPost("/groups", async (GroupRequest req, NetGuardDb db, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            if (Validate(req) is { } error) return Results.BadRequest(error);
            var name = req.Name.Trim();
            if (await db.Groups.AnyAsync(g => g.Name == name)) return Results.BadRequest("Există deja un grup cu acest nume");
            var group = new AgentGroup
            {
                Name = name, Description = Trim(req.Description), Color = req.Color, CreatedAt = DateTime.UtcNow
            };
            db.Groups.Add(group);
            await db.SaveChangesAsync();
            await audit.LogAsync("group.create", $"Grup creat: {group.Name} (#{group.Id})");
            await hub.Clients.All.SendAsync("groupsChanged");
            return Results.Ok(group);
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);

        api.MapPut("/groups/{id:int}", async (int id, GroupRequest req, NetGuardDb db, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            if (Validate(req) is { } error) return Results.BadRequest(error);
            var group = await db.Groups.FindAsync(id);
            if (group is null) return Results.NotFound();
            var name = req.Name.Trim();
            if (await db.Groups.AnyAsync(g => g.Name == name && g.Id != id)) return Results.BadRequest("Există deja un grup cu acest nume");
            var old = group.Name;
            group.Name = name;
            group.Description = Trim(req.Description);
            group.Color = req.Color;
            await db.SaveChangesAsync();
            await audit.LogAsync("group.update", old == name ? $"Grup modificat: {name} (#{id})" : $"Grup redenumit: {old} → {name} (#{id})");
            await hub.Clients.All.SendAsync("groupsChanged");
            return Results.Ok(group);
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);

        api.MapDelete("/groups/{id:int}", async (int id, NetGuardDb db, SettingsStore settings, AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var group = await db.Groups.FindAsync(id);
            if (group is null) return Results.NotFound();
            // Regulile grupului dispar odată cu el (altfel ar deveni, din greșeală, reguli globale)
            var rules = await db.Rules.Where(r => r.GroupId == id).ExecuteDeleteAsync();
            await db.GroupMembers.Where(m => m.GroupId == id).ExecuteDeleteAsync();
            db.Groups.Remove(group);
            await db.SaveChangesAsync();
            await settings.BumpPolicyRevisionAsync();
            await audit.LogAsync("group.delete", $"Grup șters: {group.Name} (#{id}), {rules} reguli ale grupului șterse");
            await hub.Clients.All.SendAsync("groupsChanged");
            await hub.Clients.All.SendAsync("rulesChanged");
            return Results.Ok();
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);

        // Setează lista completă de membri ai grupului
        api.MapPut("/groups/{id:int}/members", async (int id, GroupMembersRequest req, NetGuardDb db, SettingsStore settings,
            AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var group = await db.Groups.FindAsync(id);
            if (group is null) return Results.NotFound();
            var wanted = req.AgentIds.Distinct().ToHashSet();
            var known = await db.Agents.Where(a => wanted.Contains(a.Id)).Select(a => new { a.Id, a.Hostname }).ToListAsync();
            if (known.Count != wanted.Count) return Results.BadRequest("Stație inexistentă în listă");

            var current = await db.GroupMembers.Where(m => m.GroupId == id).ToListAsync();
            var added = wanted.Except(current.Select(m => m.AgentId)).ToList();
            var removed = current.Where(m => !wanted.Contains(m.AgentId)).ToList();
            if (added.Count == 0 && removed.Count == 0) return Results.Ok();

            db.GroupMembers.RemoveRange(removed);
            db.GroupMembers.AddRange(added.Select(a => new AgentGroupMember { GroupId = id, AgentId = a }));
            await db.SaveChangesAsync();
            await settings.BumpPolicyRevisionAsync();

            var hosts = await db.Agents.AsNoTracking().ToDictionaryAsync(a => a.Id, a => a.Hostname);
            string Names(IEnumerable<Guid> ids) => string.Join(", ", ids.Select(i => hosts.GetValueOrDefault(i, i.ToString())));
            await audit.LogAsync("group.members", $"Grup {group.Name}: " +
                (added.Count > 0 ? $"adăugate {Names(added)}" : "") +
                (added.Count > 0 && removed.Count > 0 ? "; " : "") +
                (removed.Count > 0 ? $"scoase {Names(removed.Select(r => r.AgentId))}" : ""));
            await hub.Clients.All.SendAsync("groupsChanged");
            await hub.Clients.All.SendAsync("agentsChanged");
            return Results.Ok();
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);

        // Setează grupurile unei stații (din pagina stației)
        api.MapPut("/agents/{id:guid}/groups", async (Guid id, AgentGroupsRequest req, NetGuardDb db, SettingsStore settings,
            AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var agent = await db.Agents.FindAsync(id);
            if (agent is null) return Results.NotFound();
            var wanted = req.GroupIds.Distinct().ToHashSet();
            var groups = await db.Groups.AsNoTracking().Where(g => wanted.Contains(g.Id)).ToDictionaryAsync(g => g.Id, g => g.Name);
            if (groups.Count != wanted.Count) return Results.BadRequest("Grup inexistent în listă");

            var current = await db.GroupMembers.Where(m => m.AgentId == id).ToListAsync();
            var added = wanted.Except(current.Select(m => m.GroupId)).ToList();
            var removed = current.Where(m => !wanted.Contains(m.GroupId)).ToList();
            if (added.Count == 0 && removed.Count == 0) return Results.Ok();

            db.GroupMembers.RemoveRange(removed);
            db.GroupMembers.AddRange(added.Select(g => new AgentGroupMember { GroupId = g, AgentId = id }));
            await db.SaveChangesAsync();
            await settings.BumpPolicyRevisionAsync();
            var all = await db.Groups.AsNoTracking().ToDictionaryAsync(g => g.Id, g => g.Name);
            await audit.LogAsync("agent.groups", $"Stația {agent.Hostname}: grupuri = " +
                (wanted.Count == 0 ? "niciunul" : string.Join(", ", wanted.Select(g => all[g]))));
            await hub.Clients.All.SendAsync("groupsChanged");
            await hub.Clients.All.SendAsync("agentsChanged");
            return Results.Ok();
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);
    }

    private static string? Validate(GroupRequest req)
    {
        var name = req.Name?.Trim() ?? "";
        if (name.Length is 0 or > 64) return "Numele grupului e obligatoriu (max. 64 de caractere)";
        if (req.Color is not null && !ColorRegex().IsMatch(req.Color)) return "Culoare invalidă (#rrggbb)";
        if (req.Description?.Length > 500) return "Descrierea are maxim 500 de caractere";
        return null;
    }

    private static string? Trim(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();
}

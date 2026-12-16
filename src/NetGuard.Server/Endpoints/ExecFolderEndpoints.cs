using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Shared;

namespace NetGuard.Server.Endpoints;

/// <summary>
/// Dosarele în care execuția e interzisă pe o stație (regulile BlockExecFolder ale stației, grupurilor ei și globale),
/// propunerile uzuale și impactul: ce programe / scripturi au rulat de acolo în ultimele 30 de zile (ar fi blocate)
/// și încercările deja blocate. Regulile se creează / șterg prin API-ul obișnuit de reguli.
/// </summary>
public static class ExecFolderEndpoints
{
    public sealed record Preset(string Value, string Label, string Hint, bool Recommended);

    public static readonly Preset[] Presets =
    [
        new(@"%USERPROFILE%\Downloads\", "Descărcări", "Fișierele descărcate din browser – cea mai frecventă cale a programelor malițioase.", true),
        new(ExecFolders.Removable, "Unități amovibile", "Stick-uri USB, CD/DVD și imagini ISO montate (rulate direct de pe ele).", true),
        new(@"%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook\", "Atașamente Outlook", "Atașamentele deschise direct din Outlook.", true),
        new(@"C:\$Recycle.Bin\", "Coșul de reciclare", "Nimic legitim nu rulează din coș; folosit de unele programe malițioase.", true),
        new(@"%PUBLIC%\", "Dosarul Public", "Dosar scriibil de toți utilizatorii; folosit des pentru a ascunde programe.", true),
        new(@"%TEMP%\", "Temp", "Mulți viruși rulează de aici, dar și unele instalatoare legitime se despachetează aici – verifică impactul.", false),
        new(@"%APPDATA%\", "AppData\\Roaming", "Blochează și aplicațiile instalate per utilizator (ex. Telegram, Zoom) – verifică impactul.", false),
        new(@"%USERPROFILE%\Desktop\", "Desktop", "Programe portabile copiate pe Desktop (scurtăturile rămân funcționale).", false),
        new(ExecFolders.Network, "Partajări de rețea", "Programe rulate direct de pe \\\\server\\… sau de pe unități mapate.", false),
    ];

    public static void MapExecFolderEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);

        api.MapGet("/agents/{id:guid}/exec-folders", async (Guid id, NetGuardDb db) =>
        {
            var agent = await db.Agents.AsNoTracking().FirstOrDefaultAsync(a => a.Id == id);
            if (agent is null) return Results.NotFound();
            var groupIds = await db.GroupMembers.AsNoTracking().Where(m => m.AgentId == id).Select(m => m.GroupId).ToListAsync();
            var groups = await db.Groups.AsNoTracking().ToDictionaryAsync(g => g.Id, g => g.Name);
            var rules = await db.Rules.AsNoTracking()
                .Where(r => r.Type == RuleType.BlockExecFolder &&
                            ((r.AgentId == null && r.GroupId == null) || r.AgentId == id || (r.GroupId != null && groupIds.Contains(r.GroupId.Value))))
                .OrderBy(r => r.AgentId == id ? 0 : r.GroupId != null ? 1 : 2).ThenBy(r => r.Id).ToListAsync();

            // Ce a rulat pe stație în ultimele 30 de zile (fără conturile de sistem)
            var since = DateTime.UtcNow.AddDays(-30);
            var starts = await db.ProcessStarts.AsNoTracking()
                .Where(s => s.AgentId == id && s.Timestamp >= since && !s.SystemAccount && !s.Blocked)
                .OrderByDescending(s => s.Timestamp).Take(20_000)
                .Select(s => new { s.Name, s.Path, s.CommandLine, s.User, s.Timestamp }).ToListAsync();
            var candidates = rules.Select(r => r.Value).Concat(Presets.Select(p => p.Value)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            var impact = candidates.ToDictionary(c => c, c =>
            {
                var hits = new List<(string File, string? User, DateTime At)>();
                foreach (var s in starts)
                {
                    if (s.Path is not null && ExecFolders.MatchesAnyProfile(c, s.Path)) { hits.Add((s.Path, s.User, s.Timestamp)); continue; }
                    if (!ExecFolders.Hosts.Contains(s.Name)) continue;
                    var f = ExecFolders.FilesInCommandLine(s.CommandLine).FirstOrDefault(x => ExecFolders.MatchesAnyProfile(c, x));
                    if (f is not null) hits.Add((f, s.User, s.Timestamp));
                }
                return hits.GroupBy(h => h.File, StringComparer.OrdinalIgnoreCase)
                    .Select(g => new { file = g.Key, name = System.IO.Path.GetFileName(g.Key), starts = g.Count(), last = g.Max(x => x.At),
                                       users = g.Select(x => x.User).Where(u => u != null).Distinct().Take(3).ToList() })
                    .OrderByDescending(x => x.starts).Take(20).ToList();
            }, StringComparer.OrdinalIgnoreCase);

            var blocked = await db.ProcessStarts.AsNoTracking()
                .Where(s => s.AgentId == id && s.Timestamp >= since && s.BlockedFile != null)
                .OrderByDescending(s => s.Timestamp).Take(100)
                .Select(s => new { s.Timestamp, s.Name, s.BlockedFile, s.BlockedFolder, s.User, s.ParentName }).ToListAsync();

            return Results.Ok(new
            {
                supported = AgentEndpoints.SupportsExecFolders(agent.AgentVersion), agentVersion = agent.AgentVersion,
                presets = Presets.Select(p => new { p.Value, p.Label, p.Hint, p.Recommended, impact = impact[p.Value] }),
                rules = rules.Select(r => new
                {
                    r.Id, r.Value, label = ExecFolders.Label(r.Value), r.Enabled, r.Description, r.CreatedBy, r.CreatedAt,
                    scope = r.AgentId == id ? "agent" : r.GroupId != null ? "group" : "global",
                    group = r.GroupId is { } g ? groups.GetValueOrDefault(g) : null,
                    impact = impact[r.Value]
                }),
                blocked
            });
        });
    }
}

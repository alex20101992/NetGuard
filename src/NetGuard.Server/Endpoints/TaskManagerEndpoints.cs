using System.Security.Claims;
using Microsoft.AspNetCore.SignalR;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Server.Services;
using NetGuard.Shared;

namespace NetGuard.Server.Endpoints;

/// <summary>
/// Managerul de activități și Serviciile unei stații: instantanee live (cerute stației cât timp pagina e deschisă)
/// și acțiuni (oprire / suspendare procese, prioritate, control servicii, sesiuni), trimise ca comenzi semnate.
/// </summary>
public static class TaskManagerEndpoints
{
    public static void MapTaskManagerEndpoints(this WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthorization().AddEndpointFilter(AdminEndpoints.RequireCsrfHeader);

        // Ultimul instantaneu + cererea unuia nou (dashboard-ul apelează la câteva secunde cât timp vederea e deschisă)
        api.MapGet("/agents/{id:guid}/live/{kind}", async (Guid id, string kind, NetGuardDb db, LiveState live) =>
        {
            if (!LiveState.LiveKinds.Contains(kind)) return Results.NotFound();
            var agent = await db.Agents.AsNoTracking().FirstOrDefaultAsync(a => a.Id == id);
            if (agent is null) return Results.NotFound();
            var supported = AgentEndpoints.SupportsTaskManager(agent.AgentVersion);
            if (supported) live.RequestLive(id, kind);
            var data = live.GetLive(id, kind);
            return Results.Ok(new
            {
                supported, agentVersion = agent.AgentVersion,
                online = DateTime.UtcNow - agent.LastSeen < TimeSpan.FromSeconds(30),
                receivedAt = data?.At, data = data?.Data
            });
        });

        api.MapPost("/agents/{id:guid}/task-action", async (Guid id, TaskAction req, NetGuardDb db, ClaimsPrincipal user,
            AuditService audit, IHubContext<LiveHub> hub) =>
        {
            var agent = await db.Agents.FindAsync(id);
            if (agent is null) return Results.NotFound();
            if (!AgentEndpoints.SupportsTaskManager(agent.AgentVersion))
                return Results.BadRequest($"Agentul de pe {agent.Hostname} are versiunea {agent.AgentVersion}: Managerul de activități necesită 0.8.0.");
            var action = req with
            {
                Name = req.Name?.Trim(), Value = req.Value?.Trim(),
                Pid = req.Kind == "process" ? req.Pid : null, Started = req.Kind == "process" ? req.Started : null,
                SessionId = req.Kind == "session" ? req.SessionId : null
            };
            if (TaskControl.Validate(action) is { } error) return Results.BadRequest(error);
            if (action.Kind == "session" && action.Op == "message") action = action with { Name = "mesaj" };
            var label = Describe(action);
            var cmd = new AgentCommandRecord
            {
                Id = Guid.NewGuid(), AgentId = id, Type = "task", ProgramName = label,
                Payload = System.Text.Json.JsonSerializer.Serialize(action, new System.Text.Json.JsonSerializerOptions(System.Text.Json.JsonSerializerDefaults.Web)),
                CreatedBy = user.Identity!.Name!, CreatedAt = DateTime.UtcNow
            };
            db.Commands.Add(cmd);
            await db.SaveChangesAsync();
            await audit.LogAsync("task." + action.Kind + "." + action.Op, $"{agent.Hostname}: {label}" +
                (action.Op == "message" ? $": „{(action.Value!.Length > 200 ? action.Value[..200] + "…" : action.Value)}”" : ""));
            await hub.Clients.All.SendAsync("commandsChanged", id);
            return Results.Ok(new { cmd.Id, cmd.Status, label });
        }).RequireAuthorization(AdminEndpoints.OperatorPolicy);

        // Acțiunile recente din Managerul de activități (cu rezultatul primit de la stație)
        api.MapGet("/agents/{id:guid}/task-actions", async (Guid id, NetGuardDb db) =>
            await db.Commands.AsNoTracking().Where(c => c.AgentId == id && c.Type == "task").OrderByDescending(c => c.CreatedAt).Take(30)
                .Select(c => new { c.Id, label = c.ProgramName, c.Status, c.Output, c.CreatedBy, c.CreatedAt, c.CompletedAt }).ToListAsync());
    }

    public static string Describe(TaskAction a) => a.Kind switch
    {
        "process" => a.Op switch
        {
            "kill" => "Oprire proces", "kill-tree" => "Oprire arbore de procese", "suspend" => "Suspendare proces",
            "resume" => "Reluare proces", _ => $"Prioritate {PriorityLabel(a.Value)} pentru"
        } + $" {a.Name} (PID {a.Pid})",
        "service" => a.Op switch
        {
            "start" => "Pornire serviciu", "stop" => "Oprire serviciu", "restart" => "Repornire serviciu",
            "pause" => "Pauză serviciu", "continue" => "Continuare serviciu", _ => $"Tip de pornire „{StartModeLabel(a.Value)}” pentru serviciul"
        } + $" {a.Name}",
        _ => a.Op switch { "logoff" => "Delogare", "disconnect" => "Deconectare", _ => "Mesaj către" } + $" sesiunea {a.SessionId}"
    };

    private static string PriorityLabel(string? v) => v switch
    {
        "idle" => "scăzută", "belownormal" => "sub normal", "abovenormal" => "peste normal", "high" => "ridicată", _ => "normală"
    };

    private static string StartModeLabel(string? v) => v switch
    {
        "auto" => "Automat", "delayed" => "Automat (întârziat)", "manual" => "Manual", _ => "Dezactivat"
    };
}

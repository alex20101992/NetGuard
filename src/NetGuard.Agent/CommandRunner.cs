using System.Text.Json;
using Microsoft.Extensions.Options;
using NetGuard.Agent.Enforcement;
using NetGuard.Shared;

namespace NetGuard.Agent;

/// <summary>
/// Execută comenzile primite de la server (dezinstalare, eliminare completă). Fiecare comandă e verificată:
/// semnătura serverului (aceeași cheie ca politicile), stația destinatară, vechimea (max. 24 de ore) și unicitatea
/// (o comandă e executată o singură dată, chiar dacă serverul o retrimite). Comenzile rulează pe rând, în fundal;
/// rezultatul e trimis înapoi la server.
/// </summary>
public sealed class CommandRunner(ServerClient server, ProgramRemover remover, TaskActions tasks, IOptions<AgentOptions> options, ILogger<CommandRunner> log)
{
    private readonly SemaphoreSlim _gate = new(1, 1);
    // Acțiunile rapide (procese, servicii, sesiuni) nu așteaptă după o dezinstalare lungă
    private readonly SemaphoreSlim _taskGate = new(1, 1);
    private readonly HashSet<Guid> _running = [];
    private string StatePath => Path.Combine(options.Value.ResolvedDataDirectory, "commands-done.json");

    public void Accept(IEnumerable<SignedPolicy> signed, Guid agentId, string publicKey, CancellationToken ct)
    {
        foreach (var s in signed)
        {
            var cmd = PolicySigner.VerifyCommand(s, publicKey, out var error);
            if (cmd is null) { log.LogWarning("Comandă respinsă: {Error}", error); continue; }
            if (cmd.AgentId != agentId) { log.LogWarning("Comanda {Id} e destinată altei stații – respinsă", cmd.Id); continue; }
            if (DateTimeOffset.UtcNow - cmd.IssuedAt > TimeSpan.FromHours(24))
            {
                _ = Report(cmd.Id, new("failed", "Comanda a expirat (mai veche de 24 de ore)."), ct);
                continue;
            }
            lock (_running)
            {
                if (_running.Contains(cmd.Id)) continue;
                if (Done().Contains(cmd.Id)) { log.LogDebug("Comanda {Id} a fost deja executată", cmd.Id); continue; }
                _running.Add(cmd.Id);
            }
            _ = Task.Run(() => ExecuteAsync(cmd, ct), ct);
        }
    }

    private async Task ExecuteAsync(AgentCommand cmd, CancellationToken ct)
    {
        var gate = cmd.Type == "task" ? _taskGate : _gate;
        await gate.WaitAsync(ct);
        CommandResult result;
        try
        {
            log.LogWarning("Execut comanda {Type} pentru „{Name}” ({Id})", cmd.Type, cmd.Program?.Name ?? cmd.Action?.Name, cmd.Id);
            if (cmd.Type != "task") await Report(cmd.Id, new("running", ""), ct);
            result = (cmd.Type, cmd.Program, cmd.Action) switch
            {
                ("uninstall", { } p, _) => remover.Uninstall(p),
                ("remove", { } p, _) => remover.Remove(p),
                ("task", _, { } a) => tasks.Execute(a),
                _ => new("failed", $"Comandă necunoscută: {cmd.Type}")
            };
        }
        catch (Exception ex)
        {
            result = new("failed", "Eroare: " + ex.Message);
        }
        finally { gate.Release(); }
        MarkDone(cmd.Id);
        lock (_running) _running.Remove(cmd.Id);
        // Rezultatul trebuie să ajungă la server: reîncercăm câteva minute
        for (var i = 0; i < 10 && !ct.IsCancellationRequested; i++)
        {
            if (await Report(cmd.Id, result, ct)) break;
            await Task.Delay(TimeSpan.FromSeconds(30), ct);
        }
    }

    private async Task<bool> Report(Guid id, CommandResult result, CancellationToken ct)
    {
        try { await server.SendCommandResultAsync(id, result, ct); return true; }
        catch (Exception ex) { log.LogDebug(ex, "Rezultatul comenzii {Id} nu a putut fi trimis", id); return false; }
    }

    private HashSet<Guid> Done()
    {
        try { return File.Exists(StatePath) ? JsonSerializer.Deserialize<HashSet<Guid>>(File.ReadAllText(StatePath)) ?? [] : []; }
        catch { return []; }
    }

    private void MarkDone(Guid id)
    {
        try
        {
            var done = Done();
            done.Add(id);
            Directory.CreateDirectory(Path.GetDirectoryName(StatePath)!);
            File.WriteAllText(StatePath, JsonSerializer.Serialize(done.TakeLast(500)));
        }
        catch (Exception ex) { log.LogWarning(ex, "Starea comenzilor nu a putut fi salvată"); }
    }
}

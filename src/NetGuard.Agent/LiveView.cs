using NetGuard.Agent.Monitoring;

namespace NetGuard.Agent;

/// <summary>
/// Vederile live cerute de dashboard (serverul le anunță în răspunsul la telemetrie cât timp pagina e deschisă):
/// „tasks” – Managerul de activități, „services” – Servicii. Fiecare instantaneu e colectat în fundal, fără suprapuneri.
/// </summary>
public sealed class LiveView(ServerClient server, SystemSnapshot snapshot, ILogger<LiveView> log)
{
    private int _tasksBusy, _servicesBusy;

    public void Request(IEnumerable<string> kinds, CancellationToken ct)
    {
        foreach (var kind in kinds.Distinct())
        {
            switch (kind)
            {
                case "tasks": Run(ref _tasksBusy, kind, () => server.SendLiveAsync(kind, snapshot.Tasks(), ct)); break;
                case "services": Run(ref _servicesBusy, kind, () => server.SendLiveAsync(kind, snapshot.Services(), ct)); break;
            }
        }
    }

    private void Run(ref int busy, string kind, Func<Task> work)
    {
        if (Interlocked.Exchange(ref busy, 1) == 1) return;
        var flag = kind == "tasks" ? 0 : 1;
        _ = Task.Run(async () =>
        {
            try { await work(); }
            catch (Exception ex) { log.LogDebug(ex, "Instantaneul {Kind} nu a putut fi trimis", kind); }
            finally
            {
                if (flag == 0) Volatile.Write(ref _tasksBusy, 0);
                else Volatile.Write(ref _servicesBusy, 0);
            }
        });
    }
}

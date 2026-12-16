using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Shared;

namespace NetGuard.Server.Detection;

/// <summary>
/// Evaluează periodic (la 5 minute) alarmele de consum de trafic: suma octeților trimiși/primiți de o aplicație pe o
/// stație, în intervalul regulii, comparată cu pragul. Octeții sunt raportați de agent la închiderea fiecărei conexiuni,
/// deci o conexiune lungă (ex. o descărcare mare) e numărată când se termină.
/// O alarmă se declanșează cel mult o dată pe interval, pentru fiecare stație și aplicație.
/// </summary>
public sealed class TrafficAlertService(IServiceScopeFactory scopes, ILogger<TrafficAlertService> log) : BackgroundService
{
    public static readonly int[] Windows = [60, 1440, 10080];

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await Task.Delay(TimeSpan.FromSeconds(30), ct);
        while (!ct.IsCancellationRequested)
        {
            try { await EvaluateAsync(ct); }
            catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogWarning(ex, "Evaluarea alarmelor de trafic a eșuat"); }
            await Task.Delay(TimeSpan.FromMinutes(5), ct);
        }
    }

    public async Task<int> EvaluateAsync(CancellationToken ct = default)
    {
        using var scope = scopes.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<NetGuardDb>();
        var rules = await db.TrafficAlerts.Where(r => r.Enabled).ToListAsync(ct);
        if (rules.Count == 0) return 0;
        var hosts = await db.Agents.AsNoTracking().ToDictionaryAsync(a => a.Id, a => a.Hostname, ct);
        var now = DateTime.UtcNow;
        var candidates = new List<AlertCandidate>();
        foreach (var rule in rules)
        {
            var since = now.AddMinutes(-rule.WindowMinutes);
            var q = db.Connections.AsNoTracking()
                .Where(c => c.EventType == ConnectionEventType.Closed && c.Timestamp >= since && c.ProcessPath != null);
            if (rule.AgentId is { } aid) q = q.Where(c => c.AgentId == aid);
            var usage = await q.GroupBy(c => new { c.AgentId, c.ProcessPath, c.ProcessName })
                .Select(g => new { g.Key.AgentId, g.Key.ProcessPath, g.Key.ProcessName, Sent = g.Sum(c => c.BytesSent), Received = g.Sum(c => c.BytesReceived) })
                .ToListAsync(ct);
            var matching = usage.Where(u => rule.AppPath is null || Covers(rule.AppPath, u.ProcessPath!)).ToList();
            // O aplicație anume (executabil/dosar): suma tuturor executabilelor ei; orice aplicație: fiecare separat
            var groups = rule.AppPath is null
                ? matching.GroupBy(u => (u.AgentId, Key: u.ProcessPath!.ToLowerInvariant()))
                : matching.GroupBy(u => (u.AgentId, Key: rule.AppPath.ToLowerInvariant()));
            var limit = rule.ThresholdMb * 1024L * 1024L;
            var bucket = now.Ticks / TimeSpan.FromMinutes(rule.WindowMinutes).Ticks;
            foreach (var g in groups)
            {
                long sent = g.Sum(x => x.Sent), received = g.Sum(x => x.Received);
                var value = rule.Direction switch { "sent" => sent, "received" => received, _ => sent + received };
                if (value <= limit) continue;
                var app = rule.AppName ?? (rule.AppPath is null ? g.First().ProcessName : Path.GetFileName(rule.AppPath.TrimEnd('\\')));
                var host = hosts.GetValueOrDefault(g.Key.AgentId, "?");
                var dir = rule.Direction switch { "sent" => "a trimis", "received" => "a primit", _ => "a transferat" };
                candidates.Add(new AlertCandidate(g.Key.AgentId, host, AlertSeverity.Medium, "traffic-threshold",
                    $"{app} {dir} {Mb(value)} pe {host}",
                    $"{app} {dir} {Mb(value)} în {WindowLabel(rule.WindowMinutes)} (limita alarmei: {rule.ThresholdMb:N0} MB). " +
                    $"Trimis: {Mb(sent)} · primit: {Mb(received)}.\nExecutabile: {string.Join(", ", g.Select(x => x.ProcessPath).Distinct().Take(20))}",
                    g.First().ProcessName, null, null, $"traffic|{rule.Id}|{g.Key.AgentId}|{g.Key.Key}|{bucket}"));
                rule.LastTriggeredAt = now;
            }
        }
        if (candidates.Count > 0)
        {
            await db.SaveChangesAsync(ct);
            // Alerte deja create în același interval sunt doar actualizate (deduplicare pe cheie)
            await scope.ServiceProvider.GetRequiredService<AlertService>().RaiseAsync(candidates);
        }
        return candidates.Count;
    }

    private static bool Covers(string rulePath, string path) =>
        string.Equals(rulePath, path, StringComparison.OrdinalIgnoreCase)
        || (rulePath.EndsWith('\\') && path.StartsWith(rulePath, StringComparison.OrdinalIgnoreCase));

    private static string Mb(long bytes) => bytes >= 1024L * 1024 * 1024
        ? $"{bytes / 1024d / 1024 / 1024:0.##} GB" : $"{bytes / 1024d / 1024:0.#} MB";

    public static string WindowLabel(int minutes) => minutes switch { 60 => "ultima oră", 1440 => "ultimele 24 de ore", 10080 => "ultimele 7 zile", _ => $"{minutes} minute" };
}

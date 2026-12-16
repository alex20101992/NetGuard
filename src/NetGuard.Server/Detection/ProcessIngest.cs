using System.Security.Cryptography;
using System.Text;
using Microsoft.EntityFrameworkCore;
using NetGuard.Server.Data;
using NetGuard.Shared;

namespace NetGuard.Server.Detection;

/// <summary>
/// Telemetria de procese a unei stații: pornirile de procese (cu detecții), programele cu pornire automată
/// (elementele noi sau modificate devin alerte) și executabilele nesemnate trimise la VirusTotal.
/// </summary>
public static class ProcessIngest
{
    public const int MaxStartsPerBatch = 5000;

    public static async Task<List<AlertCandidate>> IngestAsync(NetGuardDb db, AgentEntity agent, TelemetryBatch batch, VirusTotalService vt)
    {
        var alerts = new List<AlertCandidate>();
        foreach (var a in batch.Applications.Take(1000))
            vt.ObserveFile(a.Sha256, a.Signature, agent.Id, a.Path);

        var records = new List<ProcessStartRecord>();
        foreach (var p in batch.ProcessStarts.Take(MaxStartsPerBatch))
        {
            var name = Trunc(p.Name, 260);
            var findings = ProcessDetection.Analyze(p);
            records.Add(new ProcessStartRecord
            {
                AgentId = agent.Id, Timestamp = p.Timestamp.UtcDateTime, Pid = p.Pid, ParentPid = p.ParentPid, Name = name,
                Path = TruncN(p.Path, 1024), CommandLine = TruncN(p.CommandLine, 4000), User = TruncN(p.User, 255),
                ParentName = TruncN(p.ParentName, 260), ParentPath = TruncN(p.ParentPath, 1024), Elevated = p.Elevated,
                Blocked = p.Blocked, Category = ProcessDetection.Category(name), Flag = findings.FirstOrDefault()?.Type,
                SystemAccount = p.SystemAccount, NotAllowed = p.NotAllowed,
                BlockedFile = TruncN(p.BlockedFile, 1024), BlockedFolder = TruncN(p.BlockedFolder, 300)
            });
            foreach (var f in findings)
            {
                var key = f.Type is "launch-blocked" or "allowlist-blocked" or "exec-folder-blocked"
                    ? $"blocked|{agent.Id}|{name.ToLowerInvariant()}|{DateTime.UtcNow:yyyyMMdd}"
                    : $"proc|{agent.Id}|{f.Type}|{name.ToLowerInvariant()}|{Short(p.CommandLine)}";
                alerts.Add(new AlertCandidate(agent.Id, agent.Hostname, f.Severity, f.Type, f.Title,
                    f.Reason + Describe(p), name, DedupKey: key, Mitre: f.Mitre));
            }
        }
        db.ProcessStarts.AddRange(records);
        alerts.AddRange(await WatchAlertsAsync(db, agent, batch.ProcessStarts.Take(MaxStartsPerBatch).ToList()));
        alerts.AddRange(await ReconBurstAsync(db, agent, records));
        if (batch.Autoruns is { } autoruns) alerts.AddRange(await AutorunsAsync(db, agent, autoruns));
        return alerts;
    }

    /// <summary>
    /// Programele urmărite (notificare la pornire, din „Procese și terminale”): fiecare pornire de către un utilizator devine
    /// alerta „launch-watch” (una pe zi, contorul crește la fiecare pornire – regula de notificare trimite la fiecare repetare).
    /// Pornirile conturilor de sistem (servicii, actualizări) sunt ignorate.
    /// </summary>
    private static async Task<List<AlertCandidate>> WatchAlertsAsync(NetGuardDb db, AgentEntity agent, List<ProcessStartEvent> starts)
    {
        var result = new List<AlertCandidate>();
        if (starts.Count == 0) return result;
        var rules = await db.NotificationRules.AsNoTracking().Where(r => r.Enabled && r.LaunchTool != null)
            .Select(r => new { r.LaunchTool, r.AgentId, r.GroupId }).ToListAsync();
        if (rules.Count == 0) return result;
        var groups = await db.GroupMembers.AsNoTracking().Where(m => m.AgentId == agent.Id).Select(m => m.GroupId).ToListAsync();
        var exes = rules.Where(r => (r.AgentId == null && r.GroupId == null) || r.AgentId == agent.Id || (r.GroupId is { } g && groups.Contains(g)))
            .SelectMany(r => LaunchControl.Executables(r.LaunchTool!)).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var p in starts.Where(p => !p.Blocked && !p.SystemAccount && exes.Contains(p.Name)))
        {
            var tool = LaunchControl.ToolForExe(p.Name);
            result.Add(new AlertCandidate(agent.Id, agent.Hostname, AlertSeverity.Low, "launch-watch",
                $"Pornit: {tool?.Name ?? p.Name}",
                $"{p.User ?? "Un utilizator"} a pornit {p.Name} pe {agent.Hostname}" + (p.ParentName is null ? "" : $" (din {p.ParentName})") +
                $" la {p.Timestamp.ToLocalTime():HH:mm:ss}." + Describe(p),
                Trunc(p.Name, 260), DedupKey: $"watch|{agent.Id}|{p.Name.ToLowerInvariant()}|{DateTime.UtcNow:yyyyMMdd}"));
        }
        return result;
    }

    private static string Describe(ProcessStartEvent p) =>
        $"\nProces: {p.Path ?? p.Name}" +
        (p.CommandLine is null ? "" : $"\nLinie de comandă: {(p.CommandLine.Length > 2000 ? p.CommandLine[..2000] + " …" : p.CommandLine)}") +
        (p.ParentName is null ? "" : $"\nPărinte: {p.ParentName}" + (p.ParentPath is null ? "" : $" ({p.ParentPath})")) +
        (p.User is null ? "" : $"\nUtilizator: {p.User}" + (p.Elevated == true ? " (administrator)" : ""));

    /// <summary>Recunoaștere: cel puțin 3 comenzi de descoperire diferite din același proces părinte în 10 minute.</summary>
    private static async Task<List<AlertCandidate>> ReconBurstAsync(NetGuardDb db, AgentEntity agent, List<ProcessStartRecord> batch)
    {
        var result = new List<AlertCandidate>();
        var recon = batch.Where(r => ProcessDetection.IsReconTool(r.Name) && r.ParentPid > 0).ToList();
        if (recon.Count == 0) return result;
        var since = DateTime.UtcNow.AddMinutes(-10);
        var parents = recon.Select(r => r.ParentPid).Distinct().ToList();
        var earlier = await db.ProcessStarts.AsNoTracking()
            .Where(r => r.AgentId == agent.Id && r.Timestamp >= since && parents.Contains(r.ParentPid))
            .Select(r => new { r.ParentPid, r.Name, r.ParentName, r.CommandLine }).ToListAsync();
        foreach (var g in recon.Select(r => new { r.ParentPid, r.Name, r.ParentName, r.CommandLine }).Concat(earlier)
                     .Where(r => ProcessDetection.IsReconTool(r.Name)).GroupBy(r => r.ParentPid))
        {
            var tools = g.Select(r => r.Name.ToLowerInvariant()).Distinct().ToList();
            if (tools.Count < 3) continue;
            foreach (var r in recon.Where(r => r.ParentPid == g.Key)) r.Flag ??= "discovery-burst";
            var parent = g.First().ParentName ?? $"PID {g.Key}";
            result.Add(new AlertCandidate(agent.Id, agent.Hostname, AlertSeverity.Medium, "discovery-burst",
                $"Recunoaștere: {tools.Count} comenzi de descoperire din {parent}",
                $"{parent} a rulat rapid mai multe comenzi de colectare a informațiilor despre sistem, conturi și rețea – tipic după compromiterea unei stații." +
                $"\nComenzi: {string.Join(", ", g.Select(r => r.CommandLine ?? r.Name).Distinct().Take(20))}",
                parent, DedupKey: $"recon|{agent.Id}|{g.Key}|{DateTime.UtcNow:yyyyMMddHH}",
                Mitre: "T1082 System Information Discovery, T1087 Account Discovery, T1016 System Network Configuration Discovery"));
        }
        return result;
    }

    /// <summary>Lista completă a programelor cu pornire automată: prima raportare e referința, apoi noutățile sunt alerte.</summary>
    private static async Task<List<AlertCandidate>> AutorunsAsync(NetGuardDb db, AgentEntity agent, List<AutorunEntry> incoming)
    {
        var result = new List<AlertCandidate>();
        var now = DateTime.UtcNow;
        var existing = await db.Autoruns.Where(a => a.AgentId == agent.Id).ToListAsync();
        var baseline = existing.Count == 0;
        var map = existing.ToDictionary(a => (a.Location, a.Name));
        var seen = new HashSet<(string, string)>();
        foreach (var e in incoming.Take(5000))
        {
            var loc = Trunc(e.Location, 200);
            var name = Trunc(e.Name, 400);
            var cmd = Trunc(e.Command, 2000);
            if (!seen.Add((loc, name))) continue;
            if (map.TryGetValue((loc, name), out var rec))
            {
                rec.LastSeen = now;
                if (rec.Command == cmd) continue;
                var old = rec.Command;
                rec.Command = cmd;
                if (!IsNoise(loc, name, cmd))
                    result.Add(Alert(agent, loc, name, cmd, $"\nComanda anterioară: {old}", changed: true));
                continue;
            }
            db.Autoruns.Add(new AutorunRecord { AgentId = agent.Id, Location = loc, Name = name, Command = cmd, FirstSeen = now, LastSeen = now });
            if (!baseline && !IsNoise(loc, name, cmd)) result.Add(Alert(agent, loc, name, cmd, "", changed: false));
        }
        db.Autoruns.RemoveRange(existing.Where(a => !seen.Contains((a.Location, a.Name))));
        return result;
    }

    private static AlertCandidate Alert(AgentEntity agent, string loc, string name, string cmd, string extra, bool changed)
    {
        var lc = cmd.ToLowerInvariant();
        var userWritable = lc.Contains(@"\appdata\") || lc.Contains(@"\temp\") || lc.Contains(@"\users\public\") || lc.Contains(@"\downloads\")
                           || (lc.Contains(@"\programdata\") && !lc.Contains(@"\programdata\microsoft\"));
        var script = lc.Contains("powershell") || lc.Contains("wscript") || lc.Contains("cscript") || lc.Contains("mshta") || lc.Contains("cmd.exe /c") || lc.Contains("cmd /c");
        var severity = userWritable || script ? AlertSeverity.High : lc.Contains(@"\program files") ? AlertSeverity.Low : AlertSeverity.Medium;
        var (kind, mitre) = loc switch
        {
            "Serviciu" => ("Serviciu", "T1543.003 Create or Modify System Process: Windows Service"),
            "Sarcină programată" => ("Sarcină programată", "T1053.005 Scheduled Task/Job: Scheduled Task"),
            "Winlogon" => ("Winlogon", "T1547.004 Winlogon Helper DLL"),
            _ when loc.StartsWith("Startup") => ("Dosar Startup", "T1547.001 Registry Run Keys / Startup Folder"),
            _ => ("Cheie Run", "T1547.001 Registry Run Keys / Startup Folder")
        };
        return new AlertCandidate(agent.Id, agent.Hostname, severity, changed ? "persistence-changed" : "persistence-new",
            $"{(changed ? "Pornire automată modificată" : "Program nou cu pornire automată")}: {Path.GetFileName(name.TrimEnd('\\'))}",
            $"{kind}: {name}\nLocație: {loc}\nComandă: {cmd}{extra}" +
            (userWritable ? "\nAtenție: programul rulează dintr-un dosar al utilizatorului / temporar (tipic pentru malware)." : "") +
            "\nVerifică dacă a fost instalat intenționat; altfel elimină intrarea și scanează stația.",
            DedupKey: $"autorun|{agent.Id}|{loc}|{name}|{Short(cmd)}", Mitre: mitre);
    }

    /// <summary>Componentele Windows (sarcini Microsoft, servicii din System32, Defender) se schimbă la actualizări.</summary>
    private static bool IsNoise(string loc, string name, string cmd)
    {
        var lc = cmd.ToLowerInvariant();
        if (loc == "Sarcină programată" && name.StartsWith(@"\Microsoft\", StringComparison.OrdinalIgnoreCase)) return true;
        if (loc is "Serviciu" or "Sarcină programată"
            && (lc.Contains(@"\windows\system32\") || lc.Contains(@"\windows\syswow64\") || lc.Contains(@"%systemroot%\system32\")
                || lc.Contains(@"%windir%\system32\") || lc.Contains(@"\windows\microsoft.net\") || lc.Contains(@"\windows defender\")
                || lc.StartsWith("system32\\") || lc.StartsWith(@"\systemroot\")))
            return !lc.Contains("powershell") && !lc.Contains("cmd.exe") && !lc.Contains("mshta") && !lc.Contains("wscript") && !lc.Contains("\\appdata\\");
        return false;
    }

    private static string Short(string? s) =>
        s is null ? "" : Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(s)))[..16];

    private static string Trunc(string s, int max) => s.Length <= max ? s : s[..max];
    private static string? TruncN(string? s, int max) => s is null ? null : Trunc(s, max);
}

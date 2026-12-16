using System.Collections.Concurrent;
using System.Net;
using NetGuard.Server.Data;
using NetGuard.Shared;

namespace NetGuard.Server.Detection;

public sealed record AlertCandidate(
    Guid? AgentId,
    string Hostname,
    AlertSeverity Severity,
    string Type,
    string Title,
    string Details,
    string? ProcessName = null,
    string? RemoteAddress = null,
    int? RemotePort = null,
    string? DedupKey = null,
    string? Mitre = null);

/// <summary>
/// Motor de detecție pe telemetria în flux (în memorie, ferestre glisante per stație).
/// Detecții (praguri configurabile în NetGuard:Detection):
///  • threat-intel          – conexiune cu IP din feed-uri malițioase (C2 botnet, Spamhaus DROP, Tor)
///  • port-scan-inbound     – același IP extern atinge multe porturi locale diferite
///  • brute-force           – multe conexiuni de intrare repetate pe un serviciu sensibil (RDP, SSH, SMB…)
///  • port-scan-outbound    – stația scanează porturile unei ținte (≥ N porturi distincte)
///  • network-sweep         – stația contactează foarte multe IP-uri pe același port (vierme/recunoaștere)
///  • beaconing             – conexiuni periodice, cu interval foarte regulat (tipic C2)
///  • lolbin-network        – binar de sistem abuzat frecvent (mshta, rundll32, certutil…) iese pe internet
///  • suspicious-path       – aplicație din Temp/Downloads/Public comunică în rețea
///  • risky-port-outbound   – conexiuni pe porturi asociate cu malware/anonimizare (4444, 6667, 9001…)
///  • inbound-exposed       – conexiune din Internet pe un serviciu sensibil
///  • new-listener          – port nou deschis în ascultare (risc ridicat pe porturi sensibile)
///  • data-exfiltration     – volum mare de date trimis de un proces într-o oră
///  • dga                   – multe interogări DNS către domenii inexistente (malware cu DGA)
/// </summary>
public sealed class DetectionEngine(ThreatIntelService threatIntel, IConfiguration config)
{
    private const int DnsNameError = 9003;
    private const int MaxListedDomains = 200;
    private static readonly HashSet<int> SensitivePorts = [21, 22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986];
    private static readonly HashSet<int> RiskyOutboundPorts = [23, 1080, 4444, 5555, 6666, 6667, 6697, 9001, 9030, 9050, 9150, 31337];
    private static readonly HashSet<string> Lolbins = new(StringComparer.OrdinalIgnoreCase)
    {
        "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wscript.exe",
        "cscript.exe", "msiexec.exe", "installutil.exe", "regasm.exe", "regsvcs.exe", "msbuild.exe",
        "cmstp.exe", "hh.exe", "forfiles.exe", "pcalua.exe", "esentutl.exe", "expand.exe", "ftp.exe"
    };
    private static readonly string[] SuspiciousPathParts =
        [@"\appdata\local\temp\", @"\windows\temp\", @"\downloads\", @"\users\public\", @"\$recycle.bin\", @"\perflogs\"];

    private sealed class AgentState
    {
        public readonly Lock Lock = new();
        // remote IP → (timestamp, local port) pentru conexiuni de intrare
        public readonly Dictionary<string, List<(DateTime T, int Port)>> Inbound = new();
        // (proces, port remote) → (timestamp, IP remote)
        public readonly Dictionary<string, List<(DateTime T, string Ip)>> OutByPort = new();
        // (proces, IP remote) → (timestamp, port remote)
        public readonly Dictionary<string, List<(DateTime T, int Port)>> OutByIp = new();
        // (proces, destinație, port) → momentele conectării
        public readonly Dictionary<string, List<DateTime>> Beacons = new();
        // proces → (timestamp, octeți trimiși)
        public readonly Dictionary<string, List<(DateTime T, long Bytes)>> Upload = new();
        // proces → momentele interogărilor DNS eșuate
        public readonly Dictionary<string, List<(DateTime T, string Name)>> DnsFailures = new();
        public DateTime LastPrune = DateTime.UtcNow;
    }

    private readonly ConcurrentDictionary<Guid, AgentState> _state = new();

    private int Cfg(string key, int def) => config.GetValue($"NetGuard:Detection:{key}", def);

    public List<AlertCandidate> Analyze(Guid agentId, string host, TelemetryBatch batch)
    {
        var alerts = new List<AlertCandidate>();
        var s = _state.GetOrAdd(agentId, _ => new AgentState());
        var now = DateTime.UtcNow;

        lock (s.Lock)
        {
            foreach (var c in batch.Connections)
            {
                if (c.Direction == TrafficDirection.Listen) { CheckListener(agentId, host, c, alerts); continue; }
                if (!IPAddress.TryParse(c.RemoteAddress, out var rip)) continue;
                var isPublic = ThreatIntelService.IsPublic(rip);
                var ts = c.Timestamp.UtcDateTime;
                var proc = c.ProcessName;
                var dest = c.RemoteDomain ?? c.RemoteAddress;

                if (c.EventType == ConnectionEventType.Closed)
                {
                    if (c.BytesSent > 0) Add(s.Upload, proc, (ts, c.BytesSent));
                    continue;
                }

                // ── Threat intel ──
                if (threatIntel.Match(rip) is { } m)
                {
                    var sev = m.Category.Contains("C2") ? AlertSeverity.Critical : m.Category.Contains("Tor") ? AlertSeverity.Medium : AlertSeverity.High;
                    var dir = c.Direction == TrafficDirection.Inbound ? "de la" : "către";
                    alerts.Add(new(agentId, host, sev, "threat-intel",
                        $"Conexiune {dir} IP malițios cunoscut: {c.RemoteAddress}",
                        $"{m.Category} (sursa: {m.Feed}). Proces: {proc} {c.ProcessPath}, port {c.RemotePort}/{c.Protocol}.",
                        proc, c.RemoteAddress, c.RemotePort, $"ti|{agentId}|{c.RemoteAddress}|{proc}"));
                }

                // Răspunsurile UDP la întrebările stației (NetBIOS, LLMNR, DNS…) nu sunt conexiuni de intrare reale:
                // fără excluderea lor, fiecare port efemer ar conta ca „port scanat” (fals pozitiv port-scan-inbound)
                if (c.Direction == TrafficDirection.Inbound && !TrafficHeuristics.IsUdpServiceReply(c.Protocol, c.LocalPort, c.RemotePort))
                {
                    Add(s.Inbound, c.RemoteAddress, (ts, c.LocalPort));
                    var window = Window(s.Inbound[c.RemoteAddress], now, TimeSpan.FromSeconds(60));
                    var ports = window.Select(x => x.Port).Distinct().Count();
                    if (ports >= Cfg("InboundScanPorts", 10))
                        alerts.Add(new(agentId, host, AlertSeverity.High, "port-scan-inbound",
                            $"Scanare de porturi din {c.RemoteAddress}",
                            $"{ports} porturi locale diferite atinse în 60s de {c.RemoteAddress}.",
                            null, c.RemoteAddress, null, $"scan-in|{agentId}|{c.RemoteAddress}"));

                    if (SensitivePorts.Contains(c.LocalPort))
                    {
                        var hits = Window(s.Inbound[c.RemoteAddress], now, TimeSpan.FromMinutes(2)).Count(x => x.Port == c.LocalPort);
                        if (hits >= Cfg("BruteForceConnections", 10))
                            alerts.Add(new(agentId, host, AlertSeverity.High, "brute-force",
                                $"Posibil brute-force pe portul {c.LocalPort} din {c.RemoteAddress}",
                                $"{hits} conexiuni de intrare în 2 minute către un serviciu sensibil ({c.LocalPort}).",
                                proc, c.RemoteAddress, c.LocalPort, $"bf|{agentId}|{c.RemoteAddress}|{c.LocalPort}"));
                        if (isPublic)
                            alerts.Add(new(agentId, host, AlertSeverity.High, "inbound-exposed",
                                $"Conexiune din Internet pe serviciul sensibil {c.LocalPort}",
                                $"{c.RemoteAddress} s-a conectat la portul local {c.LocalPort} ({proc}). Serviciul e expus public.",
                                proc, c.RemoteAddress, c.LocalPort, $"exposed|{agentId}|{c.LocalPort}|{c.RemoteAddress}"));
                    }
                    continue;
                }

                // ── Ieșire ──
                Add(s.OutByPort, $"{proc}|{c.RemotePort}", (ts, c.RemoteAddress));
                var sweep = Window(s.OutByPort[$"{proc}|{c.RemotePort}"], now, TimeSpan.FromSeconds(60)).Select(x => x.Ip).Distinct().Count();
                var sweepLimit = c.RemotePort is 80 or 443 ? Cfg("SweepIpsWeb", 150) : Cfg("SweepIps", 30);
                if (sweep >= sweepLimit)
                    alerts.Add(new(agentId, host, AlertSeverity.High, "network-sweep",
                        $"Stația contactează foarte multe IP-uri pe portul {c.RemotePort}",
                        $"{proc} a contactat {sweep} adrese diferite pe portul {c.RemotePort} în 60s (recunoaștere/propagare tip vierme).",
                        proc, null, c.RemotePort, $"sweep|{agentId}|{proc}|{c.RemotePort}"));

                Add(s.OutByIp, $"{proc}|{c.RemoteAddress}", (ts, c.RemotePort));
                var scanned = Window(s.OutByIp[$"{proc}|{c.RemoteAddress}"], now, TimeSpan.FromSeconds(60)).Select(x => x.Port).Distinct().Count();
                if (scanned >= Cfg("OutboundScanPorts", 20))
                    alerts.Add(new(agentId, host, AlertSeverity.High, "port-scan-outbound",
                        $"Stația scanează porturile lui {c.RemoteAddress}",
                        $"{proc} a încercat {scanned} porturi diferite pe {c.RemoteAddress} în 60s.",
                        proc, c.RemoteAddress, null, $"scan-out|{agentId}|{proc}|{c.RemoteAddress}"));

                if (Lolbins.Contains(proc) && isPublic)
                    alerts.Add(new(agentId, host, AlertSeverity.High, "lolbin-network",
                        $"{proc} comunică pe Internet",
                        $"{proc} este un binar de sistem frecvent abuzat de malware (LOLBin). Destinație: {dest}:{c.RemotePort}.",
                        proc, c.RemoteAddress, c.RemotePort, $"lolbin|{agentId}|{proc}|{dest}"));

                var path = c.ProcessPath?.ToLowerInvariant();
                if (path is not null && SuspiciousPathParts.Any(path.Contains))
                    alerts.Add(new(agentId, host, AlertSeverity.Medium, "suspicious-path",
                        $"Aplicație dintr-o locație suspectă comunică în rețea: {proc}",
                        $"{c.ProcessPath} → {dest}:{c.RemotePort}. Malware-ul rulează frecvent din Temp/Downloads/Public.",
                        proc, c.RemoteAddress, c.RemotePort, $"path|{agentId}|{c.ProcessPath}"));

                if (RiskyOutboundPorts.Contains(c.RemotePort) && isPublic)
                    alerts.Add(new(agentId, host, AlertSeverity.Medium, "risky-port-outbound",
                        $"Conexiune pe un port asociat cu malware/anonimizare ({c.RemotePort})",
                        $"{proc} → {dest}:{c.RemotePort}.",
                        proc, c.RemoteAddress, c.RemotePort, $"riskyport|{agentId}|{proc}|{c.RemotePort}"));

                if (isPublic) CheckBeacon(s, agentId, host, c, dest, now, alerts);
            }

            CheckUpload(s, agentId, host, now, alerts);

            // Doar NXDOMAIN (9003 = DNS_ERROR_RCODE_NAME_ERROR: domeniul nu există). Alte coduri NU înseamnă domeniu
            // inexistent: 87 (tip de interogare respins de Windows, ex. Chrome), 9002 (SERVFAIL), 9501/9701 (fără
            // înregistrarea cerută), timeout-uri. Numele blocate de filtrul NetGuard nu contează.
            var dgaProcesses = new HashSet<string>();
            foreach (var d in batch.DnsQueries)
            {
                if (d.Status != DnsNameError || d.BlockedBy is not null) continue;
                Add(s.DnsFailures, d.ProcessName, (d.Timestamp.UtcDateTime, d.QueryName));
                dgaProcesses.Add(d.ProcessName);
            }
            // O singură evaluare per proces și raport (altfel fiecare interogare peste prag ar umfla numărul de detecții)
            foreach (var proc in dgaProcesses)
            {
                var failed = Window(s.DnsFailures[proc], now, TimeSpan.FromMinutes(5)).Select(x => x.Item2).Distinct().ToList();
                if (failed.Count >= Cfg("DgaFailedDomains", 30))
                    alerts.Add(new(agentId, host, AlertSeverity.Medium, "dga",
                        $"{proc} interoghează multe domenii inexistente",
                        $"{failed.Count} domenii diferite inexistente (NXDOMAIN) interogate în 5 minute. Tipic pentru malware cu DGA " +
                        $"(algoritm care generează nume de domenii ca să-și găsească serverul de comandă).\n" +
                        $"Domenii: {string.Join(", ", failed.Order(StringComparer.Ordinal).Take(MaxListedDomains))}" +
                        (failed.Count > MaxListedDomains ? $" … și încă {failed.Count - MaxListedDomains}" : ""),
                        proc, null, null, $"dga|{agentId}|{proc}"));
            }

            if (now - s.LastPrune > TimeSpan.FromMinutes(5)) Prune(s, now);
        }
        return alerts;
    }

    private static void CheckListener(Guid agentId, string host, ConnectionEvent c, List<AlertCandidate> alerts)
    {
        if (c.EventType != ConnectionEventType.Opened) return;
        var exposed = c.LocalAddress is not ("127.0.0.1" or "::1");
        var path = c.ProcessPath?.ToLowerInvariant();
        var suspicious = path is not null && SuspiciousPathParts.Any(path.Contains);
        var sensitive = SensitivePorts.Contains(c.LocalPort) || RiskyOutboundPorts.Contains(c.LocalPort);
        var sev = exposed && (sensitive || suspicious) ? AlertSeverity.High : exposed ? AlertSeverity.Low : AlertSeverity.Low;
        if (!exposed && !suspicious) return; // porturile doar-locale nu sunt expuse în rețea
        alerts.Add(new(agentId, host, sev, "new-listener",
            $"Port nou deschis în ascultare: {c.LocalPort}/{c.Protocol} ({c.ProcessName})",
            $"{c.ProcessName} ({c.ProcessPath ?? "cale necunoscută"}) ascultă pe {c.LocalAddress}:{c.LocalPort}." +
            (sensitive ? " Port sensibil – verifică dacă serviciul e autorizat." : ""),
            c.ProcessName, null, c.LocalPort, $"listen|{agentId}|{c.Protocol}|{c.LocalPort}|{c.ProcessName}"));
    }

    /// <summary>Beaconing: ≥ N conectări la aceeași destinație cu intervale foarte regulate (coef. de variație mic).</summary>
    private void CheckBeacon(AgentState s, Guid agentId, string host, ConnectionEvent c, string dest, DateTime now, List<AlertCandidate> alerts)
    {
        var key = $"{c.ProcessName}|{dest}|{c.RemotePort}";
        Add(s.Beacons, key, c.Timestamp.UtcDateTime);
        var times = s.Beacons[key];
        if (times.Count > 30) times.RemoveRange(0, times.Count - 30);
        var minSamples = Cfg("BeaconMinSamples", 8);
        if (times.Count < minSamples) return;

        var recent = times.TakeLast(minSamples).ToList();
        var intervals = recent.Zip(recent.Skip(1), (a, b) => (b - a).TotalSeconds).ToList();
        var mean = intervals.Average();
        if (mean < 10 || mean > 3600) return;
        var std = Math.Sqrt(intervals.Average(x => (x - mean) * (x - mean)));
        if (std / mean > 0.15) return;

        var path = c.ProcessPath?.ToLowerInvariant() ?? "";
        var trusted = path.StartsWith(@"c:\windows\") || path.StartsWith(@"c:\program files");
        alerts.Add(new(agentId, host, trusted ? AlertSeverity.Low : AlertSeverity.Medium, "beaconing",
            $"Comunicare periodică (beaconing): {c.ProcessName} → {dest}",
            $"{intervals.Count + 1} conectări la ~{mean:0}s (abatere {std:0.0}s) către {dest}:{c.RemotePort}. " +
            "Tipic pentru malware C2 – sau pentru actualizări/telemetrie legitime; verifică procesul.",
            c.ProcessName, c.RemoteAddress, c.RemotePort, $"beacon|{agentId}|{key}"));
    }

    private void CheckUpload(AgentState s, Guid agentId, string host, DateTime now, List<AlertCandidate> alerts)
    {
        var limitMb = Cfg("ExfilMegabytesPerHour", 500);
        foreach (var (proc, list) in s.Upload)
        {
            var total = Window(list, now, TimeSpan.FromHours(1)).Sum(x => x.Bytes);
            if (total < limitMb * 1024L * 1024L) continue;
            alerts.Add(new(agentId, host, AlertSeverity.Medium, "data-exfiltration",
                $"Volum mare de date trimis de {proc}",
                $"{total / 1024 / 1024} MB trimiși în ultima oră (prag {limitMb} MB). Verifică dacă e un transfer legitim (backup, sincronizare).",
                proc, null, null, $"exfil|{agentId}|{proc}|{now:yyyyMMddHH}"));
        }
    }

    private static void Add<T>(Dictionary<string, List<T>> d, string key, T item)
    {
        if (!d.TryGetValue(key, out var list)) d[key] = list = [];
        list.Add(item);
    }

    private static List<(DateTime T, int Port)> Window(List<(DateTime T, int Port)> list, DateTime now, TimeSpan span) =>
        list.Where(x => now - x.T <= span).ToList();

    private static List<(DateTime T, string Ip)> Window(List<(DateTime T, string Ip)> list, DateTime now, TimeSpan span) =>
        list.Where(x => now - x.T <= span).ToList();

    private static List<(DateTime T, long Bytes)> Window(List<(DateTime T, long Bytes)> list, DateTime now, TimeSpan span) =>
        list.Where(x => now - x.T <= span).ToList();

    private static void Prune(AgentState s, DateTime now)
    {
        PruneDict(s.Inbound, x => now - x.T > TimeSpan.FromMinutes(5));
        PruneDict(s.OutByPort, x => now - x.T > TimeSpan.FromMinutes(5));
        PruneDict(s.OutByIp, x => now - x.T > TimeSpan.FromMinutes(5));
        PruneDict(s.Upload, x => now - x.T > TimeSpan.FromHours(1));
        PruneDict(s.DnsFailures, x => now - x.T > TimeSpan.FromMinutes(10));
        foreach (var k in s.Beacons.Where(kv => now - kv.Value[^1] > TimeSpan.FromHours(3)).Select(kv => kv.Key).ToList())
            s.Beacons.Remove(k);
        s.LastPrune = now;
    }

    private static void PruneDict<T>(Dictionary<string, List<T>> d, Predicate<T> old)
    {
        foreach (var k in d.Keys.ToList())
        {
            d[k].RemoveAll(old);
            if (d[k].Count == 0) d.Remove(k);
        }
    }
}

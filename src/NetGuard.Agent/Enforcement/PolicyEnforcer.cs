using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using NetGuard.Agent.Enforcement.Dns;
using NetGuard.Agent.Enforcement.Wfp;
using NetGuard.Agent.Monitoring;
using NetGuard.Shared;

namespace NetGuard.Agent.Enforcement;

/// <summary>
/// Transformă politica primită de la server în reguli concrete și le menține aplicate:
///  • rețea: WFP direct (implicit) sau Windows Firewall;
///  • domenii și categorii: filtrul DNS local (implicit) sau fișierul hosts (fallback);
///  • politici de browser contra DNS-over-HTTPS.
/// Fiecare valoare e re-validată local (nu ne bazăm doar pe server).
/// </summary>
public sealed class PolicyEnforcer
{
    private readonly IFirewallEngine _firewall;
    private readonly IFirewallEngine _otherEngine;
    private readonly DnsFilter _dnsFilter;
    private readonly DnsSinkhole _sinkhole;
    private readonly BlockPageServer _blockPage;
    private readonly LinkChecker _linkChecker;
    private readonly UrlGuard _urlGuard;
    private readonly ExtensionBridge _bridge;
    private readonly CategoryStore _categories;
    private bool _otherEngineCleaned;
    private readonly HostsFile _hosts;
    private readonly LaunchBlocker _launchBlocker;
    private readonly AppRunGuard _appRunGuard;
    private readonly ExecFolderGuard _execGuard;
    private readonly BrowserPolicies _browsers;
    private readonly AgentOptions _opt;
    private readonly ILogger<PolicyEnforcer> _log;
    private readonly Lock _lock = new();

    private AgentPolicy? _current;
    private HashSet<string> _blockedDomains = new(StringComparer.Ordinal);
    private HashSet<string> _allowedDomains = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, byte> _observedSubdomains = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, ConcurrentDictionary<string, byte>> _domainIps = new();
    private volatile bool _dirty;

    public PolicyEnforcer(WfpEngine wfp, WindowsFirewall windowsFirewall, HostsFile hosts, BrowserPolicies browsers,
        DnsFilter dnsFilter, DnsSinkhole sinkhole, CategoryStore categories, BlockPageServer blockPage, LinkChecker linkChecker,
        DnsMonitor dns, LaunchBlocker launchBlocker, AppRunGuard appRunGuard, ExecFolderGuard execGuard, UrlGuard urlGuard, ExtensionBridge bridge, IOptions<AgentOptions> options, ILogger<PolicyEnforcer> log)
    {
        _execGuard = execGuard;
        _launchBlocker = launchBlocker;
        _appRunGuard = appRunGuard;
        var useFirewall = options.Value.Enforcement.Equals("WindowsFirewall", StringComparison.OrdinalIgnoreCase);
        _firewall = useFirewall ? windowsFirewall : wfp;
        _otherEngine = useFirewall ? wfp : windowsFirewall;
        _dnsFilter = dnsFilter;
        _sinkhole = sinkhole;
        _blockPage = blockPage;
        _linkChecker = linkChecker;
        _urlGuard = urlGuard;
        _bridge = bridge;
        _categories = categories;
        _hosts = hosts;
        _browsers = browsers;
        _opt = options.Value;
        _log = log;
        dns.QueryObserved += OnDnsQuery;
    }

    public long AppliedRevision { get; private set; }
    public string? LastError { get; private set; }
    public AgentPolicy? Current => _current;

    /// <summary>
    /// Trebuie reaplicată politica: a apărut un subdomeniu blocat nou sau o regulă programată
    /// a intrat/ieșit din fereastra ei orară.
    /// </summary>
    public bool NeedsReapply => _dirty || (_current is not null && ScheduleSignature(_current) != _scheduleSignature);

    private string _scheduleSignature = "";

    private static string ScheduleSignature(AgentPolicy p)
    {
        var now = DateTime.Now; // programul folosește ora locală a stației
        return string.Join(",", p.Rules.Where(r => r.Schedule is not null && r.Schedule.IsActive(now)).Select(r => r.Id));
    }

    public void Apply(AgentPolicy policy, IReadOnlyCollection<IPAddress> serverAddresses)
    {
        lock (_lock)
        {
            _dirty = false;
            if (!DnsMonitor.IsAdministrator())
            {
                const string err = "Agentul nu rulează cu drepturi de administrator – politicile nu pot fi aplicate.";
                if (LastError != err) _log.LogWarning("{Error}", err);
                LastError = err;
                // Marcăm revizia ca procesată (cu eroare raportată), ca să nu o redescărcăm în buclă
                _current = policy;
                _scheduleSignature = ScheduleSignature(policy);
                AppliedRevision = policy.Revision;
                return;
            }

            if (_current?.Revision != policy.Revision)
            {
                _observedSubdomains.Clear();
                _domainIps.Clear();
            }
            _current = policy;
            _scheduleSignature = ScheduleSignature(policy);
            var localNow = DateTime.Now;

            var errors = new List<string>();
            var specs = new List<FwRuleSpec>();
            var domains = new HashSet<string>(StringComparer.Ordinal);
            var categoryIds = new HashSet<string>(StringComparer.Ordinal);

            // Trecerea de la un motor la altul (ex. Windows Firewall → WFP): eliminăm regulile vechi o singură dată
            if (!_otherEngineCleaned)
            {
                try { _otherEngine.RemoveAll(); }
                catch (Exception ex) { _log.LogDebug(ex, "Curățarea motorului {Engine} a eșuat", _otherEngine.Name); }
                _otherEngineCleaned = true;
            }
            var protectedIps = CollectProtectedAddresses(policy, serverAddresses);
            // Excepțiile (AllowDomain) au prioritate față de orice blocare de domeniu sau categorie
            var allowed = policy.AllowedDomains
                .Select(d => RuleValidator.TryNormalize(RuleType.AllowDomain, d, out var v, out _) ? v : null)
                .OfType<string>().ToHashSet(StringComparer.Ordinal);
            _allowedDomains = allowed;

            foreach (var rule in policy.Rules)
            {
                // Regulile programate se aplică doar în fereastra lor orară (ora locală a stației)
                if (rule.Schedule is not null && !rule.Schedule.IsActive(localNow)) continue;

                if (!RuleValidator.TryNormalize(rule.Type, rule.Value, out var value, out var err))
                {
                    errors.Add($"Regula #{rule.Id} respinsă local: {err}");
                    continue;
                }
                try
                {
                    switch (rule.Type)
                    {
                        case RuleType.BlockIp:
                            var safe = RemoveProtected(value, protectedIps, rule.Id, errors);
                            if (safe.Length > 0)
                                specs.AddRange(ForDirections(rule, d => new FwRuleSpec
                                {
                                    Name = "", Direction = d, RemoteAddresses = safe,
                                    Description = rule.Description ?? $"Blocare IP {safe}"
                                }));
                            break;

                        case RuleType.BlockPort:
                            foreach (var proto in rule.Protocol == NetProtocol.Any ? [6, 17] : new[] { rule.Protocol == NetProtocol.Tcp ? 6 : 17 })
                                specs.AddRange(ForDirections(rule, d => new FwRuleSpec
                                {
                                    Name = "", Direction = d, Protocol = proto,
                                    RemotePorts = d == FwDirection.Out ? value : null,
                                    LocalPorts = d == FwDirection.In ? value : null,
                                    Description = rule.Description ?? $"Blocare port {value}"
                                }));
                            break;

                        case RuleType.BlockApp:
                            // Un executabil sau un dosar (toate .exe din el, re-scanat la fiecare re-aplicare: actualizările
                            // programelor adaugă executabile noi, ex. dosare versionate)
                            foreach (var exe in AppExecutables(Environment.ExpandEnvironmentVariables(value), rule.Id, errors))
                                specs.AddRange(ForDirections(rule, d => new FwRuleSpec
                                {
                                    Name = "", Direction = d, ApplicationName = exe,
                                    Description = rule.Description ?? $"Blocare aplicație {exe}"
                                }));
                            break;

                        case RuleType.BlockCategory:
                            categoryIds.Add(value);
                            break;

                        case RuleType.BlockDomain:
                            if (DnsFilter.IsAllowed(value, allowed)) break;
                            domains.Add(value);
                            if (_opt.BlockResolvedDomainIps && _domainIps.TryGetValue(value, out var ips))
                            {
                                var list = string.Join(",", ips.Keys.Where(ip => !protectedIps.Contains(IPAddress.Parse(ip))).Order());
                                if (list.Length > 0)
                                    specs.Add(new FwRuleSpec
                                    {
                                        Name = $"#{rule.Id}-ips", Direction = FwDirection.Out, RemoteAddresses = list,
                                        Description = $"IP-uri rezolvate pentru {value}"
                                    });
                            }
                            break;

                        case RuleType.Isolate:
                            specs.AddRange(_firewall.SupportsPermit
                                ? BuildIsolationWithPermits(rule.Id, protectedIps)
                                : BuildIsolation(rule.Id, protectedIps));
                            break;
                    }
                }
                catch (Exception ex)
                {
                    errors.Add($"Regula #{rule.Id}: {ex.Message}");
                }
            }

            // Doar domeniile ale căror reguli sunt active acum (programul orar poate dezactiva unele)
            _blockedDomains = policy.Rules
                .Where(r => r.Type == RuleType.BlockDomain && (r.Schedule is null || r.Schedule.IsActive(localNow)))
                .Select(r => RuleValidator.TryNormalize(r.Type, r.Value, out var v, out _) ? v : null)
                .OfType<string>().ToHashSet(StringComparer.Ordinal);
            _blockedDomains.RemoveWhere(d => DnsFilter.IsAllowed(d, allowed));
            // Domenii și categorii: filtrul DNS local (subdomenii + categorii) sau, ca fallback, fișierul hosts
            // Site-uri periculoase (VirusTotal) și verificarea înainte de deschidere au nevoie de filtrul DNS local
            var linkCheck = policy.LinkCheck is { BlockBeforeOpen: true } || policy.UrlCheck is { Enabled: true };
            var useSinkhole = _opt.DnsFilter.Equals("Sinkhole", StringComparison.OrdinalIgnoreCase)
                && (domains.Count > 0 || categoryIds.Count > 0 || policy.ThreatDomains.Count > 0 || linkCheck);
            if (useSinkhole)
            {
                var sets = new List<(string, HashSet<string>)>();
                foreach (var id in categoryIds)
                {
                    if (_categories.Get(id) is { } set) sets.Add((id, set));
                    else errors.Add($"Categoria {id}: lista nu e disponibilă local");
                }
                if (_categories.LastError is { } catErr) errors.Add(catErr);
                _dnsFilter.Update(domains, sets, allowed);
                _dnsFilter.UpdateThreats(policy.ThreatDomains);
                _linkChecker.Configure(policy.LinkCheck);
                _urlGuard.Configure(policy.UrlCheck);
                _urlGuard.Branding = policy.BlockPage;
                // Pagina de blocare pornește înainte de DNS, ca primele răspunsuri să trimită deja la ea
                if (_blockPage.Apply(policy) is { } pageErr) errors.Add(pageErr);
                if (_blockPage.HttpsEnabled) _browsers.TrustEnterpriseRoots();
                if (_sinkhole.Enable(strict: _opt.StrictDns && _firewall is WfpEngine) is { } dnsErr)
                {
                    errors.Add(dnsErr + " – folosesc fișierul hosts");
                    useSinkhole = false;
                }
            }
            if (!useSinkhole)
            {
                _sinkhole.Disable();
                _blockPage.Stop();
                _dnsFilter.Update([], []);
                _dnsFilter.UpdateThreats([]);
                _linkChecker.Configure(null);
                _urlGuard.Configure(null);
                if (categoryIds.Count > 0)
                    errors.Add("Regulile pe categorii necesită filtrul DNS local (NetGuard:DnsFilter = Sinkhole)");
            }
            var hostsDomains = new HashSet<string>(StringComparer.Ordinal);
            if (!useSinkhole)
            {
                foreach (var d in domains) { hostsDomains.Add(d); hostsDomains.Add("www." + d); }
                foreach (var sub in _observedSubdomains.Keys)
                    if (_blockedDomains.Any(root => sub.EndsWith("." + root, StringComparison.Ordinal)) && !DnsFilter.IsAllowed(sub, allowed))
                        hostsDomains.Add(sub);
            }

            // Extensia NetGuard pentru Chrome / Edge: configurația (adresa agentului, tokenul) și instalarea forțată
            try { _browsers.ApplyExtension(policy.UrlCheck, _bridge.Port, _bridge.Token); }
            catch (Exception ex) { _log.LogWarning(ex, "Politicile extensiei NetGuard nu au putut fi aplicate"); }

            if (_blockedDomains.Count > 0 || categoryIds.Count > 0 || policy.UrlCheck is { Enabled: true })
            {
                // Blocăm DNS-over-TLS, ca să nu poată fi ocolit fișierul hosts
                specs.Add(new FwRuleSpec { Name = "dot-853-tcp", Direction = FwDirection.Out, Protocol = 6, RemotePorts = "853", Description = "Blocare DNS-over-TLS" });
                specs.Add(new FwRuleSpec { Name = "dot-853-udp", Direction = FwDirection.Out, Protocol = 17, RemotePorts = "853", Description = "Blocare DNS-over-QUIC" });
                _browsers.EnforceSystemDns();
            }

            // Programe a căror pornire e interzisă (IFEO), doar regulile active acum (program orar)
            try
            {
                var exes = policy.Rules
                    .Where(r => r.Type == RuleType.BlockLaunch && (r.Schedule is null || r.Schedule.IsActive(localNow)))
                    .Select(r => RuleValidator.TryNormalize(r.Type, r.Value, out var v, out _) ? v : null)
                    .OfType<string>().SelectMany(LaunchControl.Executables);
                errors.AddRange(_launchBlocker.Apply(exes));
                _appRunGuard.UpdateAllowlist(policy.AppAllowlist);
                // Aplicații interzise după cale (dosar sau executabil)
                _appRunGuard.Update(policy.Rules
                    .Where(r => r.Type == RuleType.BlockAppRun && (r.Schedule is null || r.Schedule.IsActive(localNow)))
                    .Select(r => RuleValidator.TryNormalize(r.Type, r.Value, out var v, out _) ? v : null).OfType<string>());
                // Dosare în care execuția e interzisă (SRP + oprirea de către agent)
                if (_execGuard.Update(policy.Rules
                        .Where(r => r.Type == RuleType.BlockExecFolder && (r.Schedule is null || r.Schedule.IsActive(localNow)))
                        .Select(r => RuleValidator.TryNormalize(r.Type, r.Value, out var v, out _) ? v : null).OfType<string>()) is { } execError)
                    errors.Add(execError);
            }
            catch (Exception ex)
            {
                errors.Add("Blocarea pornirii programelor: " + ex.Message);
                _log.LogError(ex, "Eroare la aplicarea blocărilor de pornire");
            }

            var named = AssignNames(specs);
            try
            {
                if (named.Count > 0 && _firewall is WindowsFirewall wf) wf.EnsureFirewallEnabled();
                var changes = _firewall.Sync(named);
                if (changes > 0) _log.LogInformation("{Engine} sincronizat: {Changes} modificări, {Total} reguli active", _firewall.Name, changes, named.Count);
            }
            catch (Exception ex)
            {
                errors.Add($"{_firewall.Name}: " + ex.Message);
                _log.LogError(ex, "Eroare la sincronizarea regulilor ({Engine})", _firewall.Name);
            }

            try { _hosts.Apply(hostsDomains); }
            catch (Exception ex)
            {
                errors.Add("Hosts: " + ex.Message);
                _log.LogError(ex, "Eroare la scrierea fișierului hosts");
            }

            LastError = errors.Count == 0 ? null : string.Join(" | ", errors);
            if (errors.Count > 0) _log.LogWarning("Politica aplicată cu erori: {Errors}", LastError);
            AppliedRevision = policy.Revision;
        }
    }

    private const int MaxExesPerFolder = 300;

    /// <summary>Executabilele de blocat pentru o regulă de aplicație (niciodată agentul însuși).</summary>
    private static IEnumerable<string> AppExecutables(string path, long ruleId, List<string> errors)
    {
        var self = Environment.ProcessPath;
        if (!path.EndsWith('\\'))
        {
            if (!string.Equals(path, self, StringComparison.OrdinalIgnoreCase)) yield return path;
            yield break;
        }
        if (!Directory.Exists(path)) yield break; // programul nu e instalat pe această stație
        var count = 0;
        IEnumerable<string> files;
        try
        {
            files = Directory.EnumerateFiles(path, "*.exe", new EnumerationOptions
            {
                RecurseSubdirectories = true, IgnoreInaccessible = true, MaxRecursionDepth = 6,
                AttributesToSkip = FileAttributes.ReparsePoint
            }).ToList();
        }
        catch (Exception ex)
        {
            errors.Add($"Regula #{ruleId}: dosarul {path} nu poate fi citit ({ex.Message})");
            yield break;
        }
        foreach (var f in files)
        {
            if (string.Equals(f, self, StringComparison.OrdinalIgnoreCase)) continue;
            if (++count > MaxExesPerFolder)
            {
                errors.Add($"Regula #{ruleId}: dosarul {path} are peste {MaxExesPerFolder} executabile; doar primele sunt blocate");
                yield break;
            }
            yield return f;
        }
    }

    /// <summary>Un subdomeniu al unui domeniu blocat a fost interogat → îl adăugăm în hosts (doar fără filtrul DNS).</summary>
    private void OnDnsQuery(string name, IReadOnlyList<IPAddress> ips)
    {
        var blocked = _blockedDomains;
        if (blocked.Count == 0) return;
        if (DnsFilter.IsAllowed(name, _allowedDomains)) return;
        if (_sinkhole.Active && !_opt.BlockResolvedDomainIps) return;
        foreach (var root in blocked)
        {
            if (name != root && !name.EndsWith("." + root, StringComparison.Ordinal)) continue;
            if (name != root && name != "www." + root && _observedSubdomains.TryAdd(name, 0))
            {
                _log.LogInformation("Subdomeniu blocat detectat: {Name}", name);
                _dirty = true;
            }
            if (_opt.BlockResolvedDomainIps)
            {
                var set = _domainIps.GetOrAdd(root, _ => new ConcurrentDictionary<string, byte>());
                foreach (var ip in ips)
                    if (!IPAddress.Any.Equals(ip) && !IPAddress.IPv6Any.Equals(ip) && !IPAddress.IsLoopback(ip) && set.TryAdd(ip.ToString(), 0))
                        _dirty = true;
            }
            break;
        }
    }

    private static IEnumerable<FwRuleSpec> ForDirections(PolicyRuleDto rule, Func<FwDirection, FwRuleSpec> make)
    {
        if (rule.Direction is TrafficDirection.Outbound or TrafficDirection.Both)
            yield return make(FwDirection.Out) with { Name = $"#{rule.Id}-out" };
        if (rule.Direction is TrafficDirection.Inbound or TrafficDirection.Both or TrafficDirection.Listen)
            yield return make(FwDirection.In) with { Name = $"#{rule.Id}-in" };
    }

    /// <summary>
    /// Numele include un hash al conținutului: dacă o regulă se schimbă, numele se schimbă,
    /// iar sincronizarea o înlocuiește automat.
    /// </summary>
    private static List<FwRuleSpec> AssignNames(List<FwRuleSpec> specs)
    {
        var result = new List<FwRuleSpec>(specs.Count);
        foreach (var s in specs)
        {
            var suffix = s.Protocol switch { 6 => "-tcp", 17 => "-udp", _ => "" };
            var baseName = suffix.Length > 0 && !s.Name.EndsWith(suffix, StringComparison.Ordinal) ? s.Name + suffix : s.Name;
            var content = $"{s.Direction}|{s.Protocol}|{s.RemoteAddresses}|{s.RemotePorts}|{s.LocalPorts}|{s.ApplicationName}|{s.Permit}|{s.Weight}";
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content)))[..8];
            result.Add(s with { Name = $"NetGuard {baseName} [{hash}]" });
        }
        // Eliminăm duplicatele (ex. aceeași regulă generată de două ori)
        return result.DistinctBy(r => r.Name).ToList();
    }

    // ───────────────────────── Adrese protejate & izolare ─────────────────────────

    private static HashSet<IPAddress> CollectProtectedAddresses(AgentPolicy policy, IReadOnlyCollection<IPAddress> serverAddresses)
    {
        var set = new HashSet<IPAddress>();
        foreach (var a in serverAddresses) set.Add(Norm(a));
        foreach (var s in policy.ProtectedAddresses)
            if (IPAddress.TryParse(s, out var ip)) set.Add(Norm(ip));
        return set;
    }

    /// <summary>Adresele necesare ca stația izolată să rămână administrabilă (DNS, DHCP, gateway).</summary>
    private static HashSet<IPAddress> InfrastructureAddresses()
    {
        var set = new HashSet<IPAddress> { IPAddress.Broadcast };
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces()
                         .Where(n => n.OperationalStatus == OperationalStatus.Up))
            {
                var props = nic.GetIPProperties();
                foreach (var d in props.DnsAddresses) set.Add(Norm(d));
                foreach (var d in props.DhcpServerAddresses) set.Add(Norm(d));
                foreach (var g in props.GatewayAddresses) set.Add(Norm(g.Address));
            }
        }
        catch { /* best effort */ }
        return set;
    }

    private static IEnumerable<FwRuleSpec> BuildIsolation(long ruleId, HashSet<IPAddress> protectedIps)
    {
        var allowed = new HashSet<IPAddress>(protectedIps);
        allowed.UnionWith(InfrastructureAddresses());

        var v4 = Complement(allowed.Where(a => a.AddressFamily == AddressFamily.InterNetwork), 32);
        var v6 = Complement(allowed.Where(a => a.AddressFamily == AddressFamily.InterNetworkV6 && !a.IsIPv6LinkLocal), 128);

        // Regulile BLOCK au prioritate în Windows Firewall, deci "tot în afară de server" e robust
        if (v4.Length > 0)
            yield return new FwRuleSpec { Name = $"#{ruleId}-isolate-out4", Direction = FwDirection.Out, RemoteAddresses = v4, Description = "IZOLARE: tot traficul IPv4 blocat, mai puțin serverul NetGuard" };
        if (v6.Length > 0)
            yield return new FwRuleSpec { Name = $"#{ruleId}-isolate-out6", Direction = FwDirection.Out, RemoteAddresses = v6, Description = "IZOLARE: tot traficul IPv6 blocat, mai puțin serverul NetGuard" };
        if (v4.Length > 0)
            yield return new FwRuleSpec { Name = $"#{ruleId}-isolate-in4", Direction = FwDirection.In, RemoteAddresses = v4, Description = "IZOLARE: conexiuni de intrare blocate" };
        if (v6.Length > 0)
            yield return new FwRuleSpec { Name = $"#{ruleId}-isolate-in6", Direction = FwDirection.In, RemoteAddresses = v6, Description = "IZOLARE: conexiuni de intrare blocate" };
    }

    /// <summary>
    /// Izolare cu WFP: un BLOCK general cu greutate mică și PERMIT cu greutate maximă pentru serverul NetGuard,
    /// infrastructura de rețea (DNS, DHCP, gateway) și loopback – fără liste uriașe de intervale.
    /// </summary>
    private static IEnumerable<FwRuleSpec> BuildIsolationWithPermits(long ruleId, HashSet<IPAddress> protectedIps)
    {
        var allowed = new HashSet<IPAddress>(protectedIps);
        allowed.UnionWith(InfrastructureAddresses());
        var list = string.Join(",", allowed.Select(a => a.ToString()).Order().Concat(["127.0.0.0/8", "::1", "fe80::/10"]));
        foreach (var d in new[] { FwDirection.Out, FwDirection.In })
        {
            var tag = d == FwDirection.Out ? "out" : "in";
            yield return new FwRuleSpec { Name = $"#{ruleId}-isolate-allow-{tag}", Direction = d, RemoteAddresses = list, Permit = true, Weight = 15, Description = "IZOLARE: excepții (server NetGuard, DNS, DHCP, gateway, loopback)" };
            yield return new FwRuleSpec { Name = $"#{ruleId}-isolate-block-{tag}", Direction = d, Weight = 2, Description = "IZOLARE: tot restul traficului blocat" };
        }
    }

    /// <summary>Intervalele de adrese care NU conțin adresele date (complement), în format Windows Firewall.</summary>
    internal static string Complement(IEnumerable<IPAddress> addresses, int bits)
    {
        var max = (BigInteger.One << bits) - 1;
        var points = addresses.Select(ToBig).Distinct().Order().ToList();
        var ranges = new List<string>();
        BigInteger start = 0;
        foreach (var p in points)
        {
            if (p > start) ranges.Add($"{FromBig(start, bits)}-{FromBig(p - 1, bits)}");
            start = p + 1;
        }
        if (start <= max) ranges.Add($"{FromBig(start, bits)}-{FromBig(max, bits)}");
        return string.Join(",", ranges);
    }

    private static BigInteger ToBig(IPAddress a) => new(a.GetAddressBytes(), isUnsigned: true, isBigEndian: true);

    private static IPAddress FromBig(BigInteger v, int bits)
    {
        var len = bits / 8;
        var raw = v.ToByteArray(isUnsigned: true, isBigEndian: true);
        var bytes = new byte[len];
        Array.Copy(raw, 0, bytes, len - raw.Length, raw.Length);
        return new IPAddress(bytes);
    }

    private static string RemoveProtected(string value, HashSet<IPAddress> protectedIps, long ruleId, List<string> errors)
    {
        var kept = new List<string>();
        foreach (var part in value.Split(','))
        {
            var hit = protectedIps.FirstOrDefault(ip => Covers(part, ip));
            if (hit is not null)
                errors.Add($"Regula #{ruleId}: '{part}' include serverul NetGuard ({hit}) – ignorat pentru a nu pierde controlul stației");
            else kept.Add(part);
        }
        return string.Join(",", kept);
    }

    private static bool Covers(string spec, IPAddress ip)
    {
        if (spec.Contains('/')) return IPNetwork.TryParse(spec, out var net) && net.Contains(ip);
        if (spec.Contains('-'))
        {
            var p = spec.Split('-', 2);
            if (!IPAddress.TryParse(p[0], out var a) || !IPAddress.TryParse(p[1], out var b)) return false;
            if (a.AddressFamily != ip.AddressFamily) return false;
            var x = ToBig(ip);
            return x >= ToBig(a) && x <= ToBig(b);
        }
        return IPAddress.TryParse(spec, out var single) && Norm(single).Equals(ip);
    }

    private static IPAddress Norm(IPAddress a) => a.IsIPv4MappedToIPv6 ? a.MapToIPv4() : a;
}

using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.Extensions.Options;
using NetGuard.Agent.Enforcement.Wfp;
using NetGuard.Agent.Monitoring;

namespace NetGuard.Agent.Enforcement.Dns;

/// <summary>
/// Resolver DNS local (sinkhole) pe 127.0.0.1:53 / [::1]:53:
///  • întreaga rezolvare a sistemului e dirijată spre el printr-o regulă NRPT pentru „.” (nu modifică
///    setările plăcilor de rețea – serverele DNS configurate rămân cele folosite pentru forward);
///  • numele blocate primesc 0.0.0.0 / :: (orice subdomeniu, categorii întregi), restul sunt trimise
///    nemodificat serverelor DNS ale stației;
///  • opțional (StrictDns, doar cu WFP) blochează DNS-ul direct pe portul 53 către exterior, pentru toate
///    aplicațiile în afară de agent – filtrul DNS nu poate fi ocolit cu un resolver propriu. Excepțiile sunt
///    într-o sesiune WFP dinamică: dacă agentul se oprește, dispar automat și stația nu rămâne fără DNS.
/// La oprirea agentului regula NRPT e eliminată (fail-open: stația păstrează DNS-ul funcțional).
/// </summary>
public sealed class DnsSinkhole(DnsFilter filter, WfpEngine wfp, BlockPageServer blockPage, UpstreamDns upstream, LinkChecker linkChecker, UrlGuard urlGuard,
    IOptions<AgentOptions> options,
    ILogger<DnsSinkhole> log) : IDisposable
{
    public const string NrptComment = "NetGuard";
    private const int BlockTtl = 60;
    private readonly AgentOptions _opt = options.Value;
    private readonly Lock _lock = new();
    private CancellationTokenSource? _cts;
    private readonly List<IDisposable> _sockets = [];
    private IDisposable? _strictFilters;
    private long _blocked, _forwarded;

    public bool Active { get; private set; }
    public long Blocked => Interlocked.Read(ref _blocked);
    public long Forwarded => Interlocked.Read(ref _forwarded);

    /// <summary>Pornește resolverul și redirecționarea. Întoarce eroarea sau null.</summary>
    public string? Enable(bool strict)
    {
        lock (_lock)
        {
            if (!Active)
            {
                if (upstream.Upstreams().Count == 0) return "Filtru DNS: nu am găsit niciun server DNS al stației pentru forward";
                _cts = new CancellationTokenSource();
                try
                {
                    StartUdp(new IPEndPoint(IPAddress.Loopback, 53), _cts.Token);
                    StartTcp(new IPEndPoint(IPAddress.Loopback, 53), _cts.Token);
                    try
                    {
                        StartUdp(new IPEndPoint(IPAddress.IPv6Loopback, 53), _cts.Token);
                        StartTcp(new IPEndPoint(IPAddress.IPv6Loopback, 53), _cts.Token);
                    }
                    catch (SocketException ex) { log.LogDebug("Filtru DNS: [::1]:53 indisponibil ({Message})", ex.Message); }
                }
                catch (SocketException ex)
                {
                    StopListeners();
                    return $"Filtru DNS: portul 127.0.0.1:53 nu poate fi folosit ({ex.Message})";
                }

                var nrpt = RunPowerShell(
                    $"Get-DnsClientNrptRule | Where-Object Comment -eq '{NrptComment}' | Remove-DnsClientNrptRule -Force; " +
                    $"Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -Comment '{NrptComment}'; Clear-DnsClientCache");
                if (nrpt is not null)
                {
                    StopListeners();
                    return "Filtru DNS: regula NRPT nu a putut fi creată: " + nrpt;
                }
                Active = true;
                log.LogInformation("Filtru DNS local activ (127.0.0.1:53), forward către {Upstreams}", string.Join(", ", upstream.Upstreams()));
            }
            else if (!NrptPresent())
            {
                // Anti-tamper: regula NRPT (în registry, nu e protejată ca filtrele WFP) a fost ștearsă din afară
                log.LogWarning("Regula NRPT a filtrului DNS a fost eliminată din afara agentului – o recreez (anti-tamper)");
                var err = RunPowerShell($"Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -Comment '{NrptComment}'; Clear-DnsClientCache");
                if (err is not null) log.LogError("Regula NRPT nu a putut fi recreată: {Error}", err);
            }

            if (strict && _strictFilters is null)
            {
                try
                {
                    _strictFilters = wfp.AddDynamic(
                    [
                        new FwRuleSpec { Name = "dns-agent", Direction = FwDirection.Out, RemotePorts = "53", Permit = true, Weight = 14,
                            ApplicationName = Environment.ProcessPath, Description = "DNS permis pentru filtrul NetGuard" },
                        new FwRuleSpec { Name = "dns-loopback", Direction = FwDirection.Out, RemotePorts = "53", Permit = true, Weight = 14,
                            RemoteAddresses = "127.0.0.0/8,::1", Description = "DNS către filtrul local" },
                        new FwRuleSpec { Name = "dns-direct-block", Direction = FwDirection.Out, RemotePorts = "53", Weight = 12,
                            Description = "DNS direct blocat (se folosește filtrul NetGuard)" }
                    ]);
                    log.LogInformation("Filtru DNS: DNS-ul direct către exterior e blocat (StrictDns)");
                }
                catch (Exception ex)
                {
                    log.LogWarning("Filtru DNS: blocarea DNS-ului direct a eșuat: {Message}", ex.Message);
                }
            }
            else if (!strict && _strictFilters is not null)
            {
                _strictFilters.Dispose();
                _strictFilters = null;
            }
            return null;
        }
    }

    public void Disable()
    {
        lock (_lock)
        {
            _strictFilters?.Dispose();
            _strictFilters = null;
            if (!Active) return;
            RemoveNrpt(log);
            StopListeners();
            Active = false;
            log.LogInformation("Filtru DNS local oprit; rezolvarea revine la serverele DNS ale stației");
        }
    }

    public void Dispose() => Disable();

    /// <summary>Există regula NRPT NetGuard? (citire directă din registry, fără a porni PowerShell)</summary>
    private static bool NrptPresent()
    {
        try
        {
            using var root = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig");
            if (root is null) return false;
            foreach (var name in root.GetSubKeyNames())
            {
                using var rule = root.OpenSubKey(name);
                if (rule?.GetValue("Comment") as string == NrptComment) return true;
                if (rule?.GetValue("Name") is string[] ns && ns.Contains(".") && rule.GetValue("GenericDNSServers") as string == "127.0.0.1") return true;
            }
        }
        catch { return true; } // dacă nu putem citi, nu forțăm recrearea
        return false;
    }

    /// <summary>Elimină regula NRPT NetGuard (dezinstalare / curățare după o oprire bruscă).</summary>
    public static void RemoveNrpt(ILogger? log = null)
    {
        var err = RunPowerShell($"Get-DnsClientNrptRule | Where-Object Comment -eq '{NrptComment}' | Remove-DnsClientNrptRule -Force; Clear-DnsClientCache");
        if (err is not null) log?.LogWarning("Regula NRPT nu a putut fi eliminată: {Error}", err);
    }

    private static string? RunPowerShell(string command)
    {
        try
        {
            // Cale completă: serviciile (SYSTEM) nu au garantat WindowsPowerShell în PATH
            var exe = Path.Combine(Environment.SystemDirectory, "WindowsPowerShell", "v1.0", "powershell.exe");
            using var p = Process.Start(new ProcessStartInfo(exe, ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command])
            {
                CreateNoWindow = true, UseShellExecute = false, RedirectStandardError = true, RedirectStandardOutput = true
            })!;
            var stderr = p.StandardError.ReadToEndAsync();
            p.StandardOutput.ReadToEnd();
            if (!p.WaitForExit(30_000)) { p.Kill(); return "timeout"; }
            var err = stderr.Result.Trim();
            return p.ExitCode == 0 && err.Length == 0 ? null : (err.Length > 0 ? err.Split('\n')[0] : $"cod {p.ExitCode}");
        }
        catch (Exception ex)
        {
            return ex.Message;
        }
    }

    private void StopListeners()
    {
        _cts?.Cancel();
        foreach (var s in _sockets) s.Dispose();
        _sockets.Clear();
        _cts = null;
    }

    // ───────────────────────── Servere UDP / TCP ─────────────────────────

    private void StartUdp(IPEndPoint ep, CancellationToken ct)
    {
        var udp = new UdpClient(ep.AddressFamily);
        udp.Client.ExclusiveAddressUse = true;
        // Fără ICMP "port unreachable" care închide socket-ul la un client dispărut
        if (OperatingSystem.IsWindows()) udp.Client.IOControl(-1744830452 /* SIO_UDP_CONNRESET */, [0, 0, 0, 0], null);
        udp.Client.Bind(ep);
        _sockets.Add(udp);
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                UdpReceiveResult r;
                try { r = await udp.ReceiveAsync(ct); }
                catch (OperationCanceledException) { break; }
                catch (ObjectDisposedException) { break; }
                catch (SocketException) { continue; }
                _ = Task.Run(async () =>
                {
                    try
                    {
                        var response = await HandleAsync(r.Buffer, ct);
                        if (response is not null) await udp.SendAsync(response, r.RemoteEndPoint, ct);
                    }
                    catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogDebug(ex, "Filtru DNS: cerere UDP eșuată"); }
                }, ct);
            }
        }, ct);
    }

    private void StartTcp(IPEndPoint ep, CancellationToken ct)
    {
        var listener = new TcpListener(ep) { ExclusiveAddressUse = true };
        listener.Start();
        _sockets.Add(new Stopper(listener.Stop));
        _ = Task.Run(async () =>
        {
            while (!ct.IsCancellationRequested)
            {
                TcpClient client;
                try { client = await listener.AcceptTcpClientAsync(ct); }
                catch (Exception) { break; }
                _ = Task.Run(async () =>
                {
                    using (client)
                    {
                        try
                        {
                            var stream = client.GetStream();
                            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                            timeout.CancelAfter(TimeSpan.FromSeconds(10));
                            var len = new byte[2];
                            await stream.ReadExactlyAsync(len, timeout.Token);
                            var query = new byte[BinaryPrimitives.ReadUInt16BigEndian(len)];
                            await stream.ReadExactlyAsync(query, timeout.Token);
                            var response = await HandleAsync(query, timeout.Token);
                            if (response is null) return;
                            BinaryPrimitives.WriteUInt16BigEndian(len, (ushort)response.Length);
                            await stream.WriteAsync(len, timeout.Token);
                            await stream.WriteAsync(response, timeout.Token);
                        }
                        catch (Exception ex) when (!ct.IsCancellationRequested) { log.LogDebug(ex, "Filtru DNS: cerere TCP eșuată"); }
                    }
                }, ct);
            }
        }, ct);
    }

    private sealed class Stopper(Action stop) : IDisposable { public void Dispose() => stop(); }

    // ───────────────────────── Procesarea unei interogări ─────────────────────────

    internal async Task<byte[]?> HandleAsync(byte[] query, CancellationToken ct)
    {
        if (!TryParseQuestion(query, out var name, out var qtype, out var questionEnd)) return null;
        var reason = filter.Match(name);
        // Link deschis dintr-un program (browser pornit cu linkul): așteptăm verdictul linkului complet câteva secunde
        if (reason is null && qtype is 1 or 28 or 65 && urlGuard.Enabled)
            reason = await urlGuard.HoldAsync(name, ct);
        // Site necunoscut: verificare VirusTotal (prin server) înainte de a-l lăsa să se deschidă
        if (reason is null && qtype is 1 or 28 or 65 && linkChecker.Enabled)
            reason = await linkChecker.CheckAsync(name, ct) is not null ? filter.Match(name) : null;
        if (reason is not null)
        {
            Interlocked.Increment(ref _blocked);
            // Modul http.sys: certificatul și legătura SNI trebuie să existe înainte ca browserul să se conecteze
            if (blockPage.Active && qtype is 1 or 28 or 65) blockPage.PrepareHost(name, reason);
            // Cu pagina de blocare activă: A → adresa paginii, AAAA → fără răspuns (browserul folosește IPv4)
            return blockPage.Active
                ? BuildBlocked(query, qtype, questionEnd, blockPage.Address)
                : BuildBlocked(query, qtype, questionEnd);
        }
        Interlocked.Increment(ref _forwarded);
        return await upstream.ForwardAsync(query, ct) ?? BuildError(query, questionEnd, rcode: 2); // SERVFAIL
    }

    internal static bool TryParseQuestion(byte[] q, out string name, out ushort qtype, out int end)
    {
        name = ""; qtype = 0; end = 0;
        if (q.Length < 17) return false;
        if ((q[2] & 0x80) != 0) return false;                         // e un răspuns, nu o interogare
        if (BinaryPrimitives.ReadUInt16BigEndian(q.AsSpan(4)) != 1) return false; // exact o întrebare
        var labels = new List<string>();
        var i = 12;
        while (true)
        {
            if (i >= q.Length) return false;
            int len = q[i++];
            if (len == 0) break;
            if (len > 63 || i + len > q.Length) return false;          // fără compresie în întrebare
            labels.Add(System.Text.Encoding.ASCII.GetString(q, i, len));
            i += len;
        }
        if (i + 4 > q.Length) return false;
        qtype = BinaryPrimitives.ReadUInt16BigEndian(q.AsSpan(i));
        end = i + 4;
        name = string.Join('.', labels).ToLowerInvariant();
        return true;
    }

    /// <summary>
    /// Răspuns de blocare: A → 0.0.0.0, AAAA → ::, alte tipuri → NOERROR fără înregistrări.
    /// Cu <paramref name="redirect"/> (pagina de blocare): înregistrarea din familia adresei primește adresa, cealaltă nimic.
    /// </summary>
    internal static byte[] BuildBlocked(byte[] q, ushort qtype, int questionEnd, IPAddress? redirect = null)
    {
        byte[] rdata = redirect is null
            ? qtype switch { 1 => new byte[4], 28 => new byte[16], _ => [] }
            : (qtype == 1 && redirect.AddressFamily == AddressFamily.InterNetwork) || (qtype == 28 && redirect.AddressFamily == AddressFamily.InterNetworkV6)
                ? redirect.GetAddressBytes() : [];
        var answer = rdata.Length == 0 ? [] : new byte[12 + rdata.Length];
        if (answer.Length > 0)
        {
            answer[0] = 0xC0; answer[1] = 0x0C;                         // pointer la numele din întrebare
            BinaryPrimitives.WriteUInt16BigEndian(answer.AsSpan(2), qtype);
            BinaryPrimitives.WriteUInt16BigEndian(answer.AsSpan(4), 1);  // IN
            BinaryPrimitives.WriteUInt32BigEndian(answer.AsSpan(6), BlockTtl);
            BinaryPrimitives.WriteUInt16BigEndian(answer.AsSpan(10), (ushort)rdata.Length);
            rdata.CopyTo(answer, 12);
        }
        var r = new byte[questionEnd + answer.Length];
        Array.Copy(q, r, questionEnd);
        r[2] = (byte)(0x80 | (q[2] & 0x79));                            // QR=1, păstrăm opcode și RD
        r[3] = 0x80;                                                     // RA=1, RCODE=0
        BinaryPrimitives.WriteUInt16BigEndian(r.AsSpan(6), (ushort)(answer.Length > 0 ? 1 : 0));
        BinaryPrimitives.WriteUInt16BigEndian(r.AsSpan(8), 0);
        BinaryPrimitives.WriteUInt16BigEndian(r.AsSpan(10), 0);         // fără OPT (EDNS)
        answer.CopyTo(r, questionEnd);
        return r;
    }

    private static byte[] BuildError(byte[] q, int questionEnd, byte rcode)
    {
        var r = new byte[questionEnd];
        Array.Copy(q, r, questionEnd);
        r[2] = (byte)(0x80 | (q[2] & 0x79));
        r[3] = (byte)(0x80 | rcode);
        r[6] = r[7] = r[8] = r[9] = r[10] = r[11] = 0;
        return r;
    }

    /// <summary>La pornire: o regulă NRPT rămasă după o oprire bruscă ar lăsa stația fără DNS – o eliminăm.</summary>
    public static void CleanupStale(ILogger log)
    {
        if (!Elevation.IsAdministrator()) return;
        try { RemoveNrpt(log); }
        catch (Exception ex) { log.LogWarning(ex, "Curățarea regulii NRPT la pornire a eșuat"); }
    }
}

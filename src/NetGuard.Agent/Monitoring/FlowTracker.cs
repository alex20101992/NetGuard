using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Extensions.Options;
using NetGuard.Agent.Native;
using NetGuard.Shared;

namespace NetGuard.Agent.Monitoring;

/// <summary>
/// Sursa unică de adevăr pentru fluxurile de rețea (TCP și UDP). Combină:
///  • ETW Kernel-Network – vede și conexiunile de sub o secundă, direcția exactă, UDP și octeții transferați;
///  • polling-ul tabelelor IP Helper – reconciliere (conexiuni existente la pornire, evenimente ETW pierdute)
///    și singura sursă când agentul nu are drepturi de administrator.
/// Emite evenimente Opened/Closed o singură dată per flux; la închidere include octeții trimiși/primiți.
/// </summary>
public sealed class FlowTracker(IOptions<AgentOptions> options, ProcessCache processes, DnsMonitor dns,
    EventQueue queue, ILogger<FlowTracker> log)
{
    private sealed class Flow
    {
        public required string Key;
        public NetProtocol Protocol;
        public TrafficDirection Direction;
        public required IPAddress Local;
        public int LocalPort;
        public required IPAddress Remote;
        public int RemotePort;
        public int Pid;
        public string ProcessName = "";
        public string? ProcessPath;
        public string? Domain;
        public string State = "ESTABLISHED";
        public DateTime Opened;
        public DateTime LastActivity;
        public long Sent;
        public long Received;
        public string Source = "poll";
        public bool SeenInPoll;
    }

    private readonly AgentOptions _opt = options.Value;
    private readonly Lock _lock = new();
    private readonly Dictionary<string, Flow> _flows = new();
    private readonly Dictionary<string, DateTime> _recentlyClosed = new();
    private HashSet<int> _listenPorts = [];
    private HashSet<IPAddress> _localAddresses = [];
    private DateTime _localAddressesAt = DateTime.MinValue;
    private int _rawLogged;

    private static readonly TimeSpan UdpIdle = TimeSpan.FromSeconds(60);
    private static readonly TimeSpan PollGrace = TimeSpan.FromSeconds(3);

    // ───────────────────────── ETW ─────────────────────────

    private enum Kind { None, TcpSend, TcpRecv, TcpConnect, TcpAccept, TcpDisconnect, UdpSend, UdpRecv }

    private static Kind Classify(int id) => id switch
    {
        10 or 26 => Kind.TcpSend,
        11 or 27 => Kind.TcpRecv,
        12 or 28 => Kind.TcpConnect,
        15 or 31 => Kind.TcpAccept,
        13 or 29 => Kind.TcpDisconnect,
        42 or 58 => Kind.UdpSend,
        43 or 59 => Kind.UdpRecv,
        _ => Kind.None
    };

    public void HandleEtw(TraceEvent d)
    {
        var kind = Classify((int)d.ID);
        if (kind == Kind.None) return;

        if (_opt.EtwDebug && Interlocked.Increment(ref _rawLogged) <= 25)
            log.LogInformation("ETW raw id={Id} pid={Pid} saddr={S}:{Sp} daddr={D}:{Dp} size={Size}",
                (int)d.ID, d.PayloadByName("PID"), d.PayloadByName("saddr"), d.PayloadByName("sport"),
                d.PayloadByName("daddr"), d.PayloadByName("dport"), d.PayloadByName("size"));

        var saddr = ToIp(d.PayloadByName("saddr"));
        var daddr = ToIp(d.PayloadByName("daddr"));
        if (saddr is null || daddr is null) return;
        var sport = ToPort(d.PayloadByName("sport"));
        var dport = ToPort(d.PayloadByName("dport"));
        var pid = ToInt(d.PayloadByName("PID"), d.ProcessID);
        var size = ToInt(d.PayloadByName("size"), 0);

        // Identificăm capătul local după adresele interfețelor (nu ne bazăm pe semantica saddr/daddr)
        IPAddress local, remote; int lport, rport;
        if (IsLocal(saddr) || !IsLocal(daddr)) { local = saddr; lport = sport; remote = daddr; rport = dport; }
        else { local = daddr; lport = dport; remote = saddr; rport = sport; }

        if (!_opt.IncludeLoopback && IPAddress.IsLoopback(remote)) return;
        var now = DateTime.UtcNow;
        var isUdp = kind is Kind.UdpSend or Kind.UdpRecv;

        if (isUdp)
        {
            if (!_opt.IncludeMulticast && IsMulticastOrBroadcast(remote)) return;
            if (rport == 53 || lport == 53) return; // DNS e acoperit de DnsMonitor
            var key = $"U|{pid}|{local}|{lport}|{remote}|{rport}";
            lock (_lock)
            {
                if (!_flows.TryGetValue(key, out var f))
                {
                    // Răspuns la o întrebare a stației trimisă prin broadcast/multicast (pe care nu o urmărim):
                    // îl marcăm ca ieșire, nu ca trafic inițiat din exterior
                    var outbound = kind == Kind.UdpSend || TrafficHeuristics.IsUdpServiceReply(NetProtocol.Udp, lport, rport);
                    f = Create(key, NetProtocol.Udp, outbound ? TrafficDirection.Outbound : TrafficDirection.Inbound,
                        local, lport, remote, rport, pid, "etw", now);
                    f.State = "UDP";
                    Emit(f, ConnectionEventType.Opened, now);
                }
                if (kind == Kind.UdpSend) f.Sent += size; else f.Received += size;
                f.LastActivity = now;
            }
            return;
        }

        var tkey = TcpKey(local, lport, remote, rport);
        lock (_lock)
        {
            _flows.TryGetValue(tkey, out var flow);
            switch (kind)
            {
                case Kind.TcpConnect or Kind.TcpAccept:
                    if (flow is null && !_recentlyClosed.ContainsKey(tkey))
                    {
                        flow = Create(tkey, NetProtocol.Tcp, kind == Kind.TcpConnect ? TrafficDirection.Outbound : TrafficDirection.Inbound,
                            local, lport, remote, rport, pid, "etw", now);
                        Emit(flow, ConnectionEventType.Opened, now);
                    }
                    break;

                case Kind.TcpSend or Kind.TcpRecv:
                    if (flow is null)
                    {
                        if (_recentlyClosed.ContainsKey(tkey)) return;
                        var dir = _listenPorts.Contains(lport) ? TrafficDirection.Inbound : TrafficDirection.Outbound;
                        flow = Create(tkey, NetProtocol.Tcp, dir, local, lport, remote, rport, pid, "etw", now);
                        Emit(flow, ConnectionEventType.Opened, now);
                    }
                    if (kind == Kind.TcpSend) flow.Sent += size; else flow.Received += size;
                    flow.LastActivity = now;
                    break;

                case Kind.TcpDisconnect:
                    if (flow is not null)
                    {
                        Close(flow, now);
                        _recentlyClosed[tkey] = now;
                    }
                    break;
            }
        }
    }

    // ───────────────────────── Reconciliere cu polling ─────────────────────────

    /// <summary>Apelat la fiecare citire a tabelei TCP (1/s).</summary>
    public void Reconcile(List<TcpRow> rows, HashSet<int> listenPorts)
    {
        var now = DateTime.UtcNow;
        var active = new HashSet<string>();
        lock (_lock)
        {
            _listenPorts = listenPorts;
            foreach (var (k, t) in _recentlyClosed.ToList())
                if (now - t > TimeSpan.FromSeconds(15)) _recentlyClosed.Remove(k);

            foreach (var r in rows)
            {
                // LISTEN separat; TIME_WAIT/CLOSED/DELETE nu mai au proces asociat
                if (r.State is 1 or 2 or 11 or 12) continue;
                var remote = Norm(r.RemoteAddress);
                if (!_opt.IncludeLoopback && IPAddress.IsLoopback(remote)) continue;
                if (remote.Equals(IPAddress.Any) || remote.Equals(IPAddress.IPv6Any)) continue;

                var local = Norm(r.LocalAddress);
                var key = TcpKey(local, r.LocalPort, remote, r.RemotePort);
                active.Add(key);
                if (_flows.TryGetValue(key, out var f))
                {
                    f.SeenInPoll = true;
                    f.State = StateName(r.State);
                    if (f.Pid == 0 && r.Pid != 0) FillProcess(f, r.Pid);
                    continue;
                }
                if (_recentlyClosed.ContainsKey(key)) continue;

                var dir = listenPorts.Contains(r.LocalPort) ? TrafficDirection.Inbound : TrafficDirection.Outbound;
                var flow = Create(key, NetProtocol.Tcp, dir, local, r.LocalPort, remote, r.RemotePort, r.Pid, "poll", now);
                flow.State = StateName(r.State);
                flow.SeenInPoll = true;
                Emit(flow, ConnectionEventType.Opened, now);
            }

            foreach (var f in _flows.Values.ToList())
            {
                if (f.Protocol == NetProtocol.Tcp)
                {
                    // Fluxurile ETW foarte noi pot să nu fi apărut încă în tabelă, iar evenimentele ETW sosesc
                    // cu ~1 s întârziere: închidem doar după o pauză fără activitate, ca octeții întârziați să
                    // ajungă în același flux și să nu recreeze unul nou.
                    if (!active.Contains(f.Key) && now - f.LastActivity > PollGrace)
                    {
                        Close(f, now);
                        _recentlyClosed[f.Key] = now;
                    }
                }
                else if (now - f.LastActivity > UdpIdle)
                {
                    Close(f, now);
                }
            }
        }
    }

    public List<ConnectionEvent> GetOpenFlows()
    {
        var now = DateTime.UtcNow;
        lock (_lock)
            return _flows.Values.Select(f => ToEvent(f, ConnectionEventType.Opened, now)).ToList();
    }

    // ───────────────────────── Ajutătoare ─────────────────────────

    private Flow Create(string key, NetProtocol proto, TrafficDirection dir, IPAddress local, int lport,
        IPAddress remote, int rport, int pid, string source, DateTime now)
    {
        var f = new Flow
        {
            Key = key, Protocol = proto, Direction = dir,
            Local = Norm(local), LocalPort = lport, Remote = Norm(remote), RemotePort = rport,
            Opened = now, LastActivity = now, Source = source,
            Domain = dns.LookupDomain(remote)
        };
        FillProcess(f, pid);
        _flows[key] = f;
        return f;
    }

    private void FillProcess(Flow f, int pid)
    {
        f.Pid = pid;
        (f.ProcessName, f.ProcessPath) = processes.Get(pid);
    }

    private void Close(Flow f, DateTime now)
    {
        _flows.Remove(f.Key);
        f.Domain ??= dns.LookupDomain(f.Remote);
        Emit(f, ConnectionEventType.Closed, now);
    }

    private void Emit(Flow f, ConnectionEventType type, DateTime now) =>
        queue.EnqueueConnection(ToEvent(f, type, now));

    private ConnectionEvent ToEvent(Flow f, ConnectionEventType type, DateTime now) => new()
    {
        Timestamp = new DateTimeOffset(now, TimeSpan.Zero),
        EventType = type,
        Protocol = f.Protocol,
        Direction = f.Direction,
        LocalAddress = f.Local.ToString(),
        LocalPort = f.LocalPort,
        RemoteAddress = f.Remote.ToString(),
        RemotePort = f.RemotePort,
        State = type == ConnectionEventType.Closed ? "CLOSED" : f.State,
        Pid = f.Pid,
        ProcessName = f.ProcessName,
        ProcessPath = f.ProcessPath,
        RemoteDomain = f.Domain ?? dns.LookupDomain(f.Remote),
        BytesSent = f.Sent,
        BytesReceived = f.Received,
        Source = f.Source
    };

    private bool IsLocal(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return true;
        if (DateTime.UtcNow - _localAddressesAt > TimeSpan.FromSeconds(30))
        {
            try
            {
                _localAddresses = NetworkInterface.GetAllNetworkInterfaces()
                    .SelectMany(n => n.GetIPProperties().UnicastAddresses)
                    .Select(u => Norm(u.Address)).ToHashSet();
            }
            catch { /* păstrăm setul anterior */ }
            _localAddressesAt = DateTime.UtcNow;
        }
        return _localAddresses.Contains(Norm(ip)) ||
               (ip.AddressFamily == AddressFamily.InterNetworkV6 && _localAddresses.Any(a => a.Equals(ip)));
    }

    private static bool IsMulticastOrBroadcast(IPAddress ip)
    {
        if (ip.AddressFamily == AddressFamily.InterNetworkV6) return ip.IsIPv6Multicast;
        var b = ip.GetAddressBytes();
        return b[0] >= 224 || (b[3] == 255);
    }

    internal static string TcpKey(IPAddress local, int lport, IPAddress remote, int rport) =>
        $"T|{Norm(local)}|{lport}|{Norm(remote)}|{rport}";

    private static IPAddress Norm(IPAddress a)
    {
        if (a.IsIPv4MappedToIPv6) return a.MapToIPv4();
        if (a.AddressFamily == AddressFamily.InterNetworkV6 && a.ScopeId != 0) return new IPAddress(a.GetAddressBytes());
        return a;
    }

    private static readonly string[] TcpStates =
        ["?", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1", "FIN_WAIT2",
         "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB"];

    private static string StateName(int s) => s >= 0 && s < TcpStates.Length ? TcpStates[s] : s.ToString();

    /// <summary>Adresele din ETW pot veni ca IPAddress, string, UInt32 (IPv4, network order) sau byte[].</summary>
    internal static IPAddress? ToIp(object? v) => v switch
    {
        IPAddress ip => ip,
        string s when IPAddress.TryParse(s, out var ip) => ip,
        uint u => new IPAddress(u),
        int i => new IPAddress(unchecked((uint)i)),
        byte[] { Length: 4 or 16 } b => new IPAddress(b),
        _ => null
    };

    /// <summary>
    /// Porturile din Kernel-Network sunt UInt16 în network byte order, iar TraceEvent le livrează neconvertite
    /// (verificat pe stație: 443 sosește ca 47873 = 0xBB01), deci inversăm octeții.
    /// </summary>
    internal static int ToPort(object? v)
    {
        var p = ToInt(v, 0) & 0xFFFF;
        return ((p & 0xFF) << 8) | (p >> 8);
    }

    private static int ToInt(object? v, int fallback) => v switch
    {
        null => fallback,
        int i => i,
        uint u => unchecked((int)u),
        ushort s => s,
        long l => unchecked((int)l),
        ulong ul => unchecked((int)ul),
        _ => int.TryParse(v.ToString(), out var r) ? r : fallback
    };
}

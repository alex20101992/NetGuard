using System.Net;
using System.Net.NetworkInformation;
using Microsoft.Extensions.Options;
using NetGuard.Agent.Native;
using NetGuard.Shared;

namespace NetGuard.Agent.Monitoring;

/// <summary>
/// Citește periodic tabelele IP Helper (TCP/UDP):
///  • porturile în ascultare (eveniment la fiecare port nou deschis);
///  • reconcilierea fluxurilor TCP în FlowTracker (care primește și evenimentele ETW);
///  • instantaneul complet trimis serverului.
/// </summary>
public sealed class ConnectionMonitor(
    IOptions<AgentOptions> options,
    ProcessCache processes,
    FlowTracker flows,
    EventQueue queue,
    ILogger<ConnectionMonitor> log) : BackgroundService
{
    private readonly AgentOptions _opt = options.Value;
    private Dictionary<string, ConnectionEvent> _listening = new();
    private readonly Lock _snapshotLock = new();
    private bool _firstPass = true;

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        log.LogInformation("Monitorizarea conexiunilor a pornit (interval {Ms} ms)", _opt.PollIntervalMs);
        var pruneCounter = 0;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                Poll();
                if (++pruneCounter % 60 == 0) processes.Prune();
            }
            catch (Exception ex)
            {
                log.LogError(ex, "Eroare la citirea tabelelor de conexiuni");
            }
            await Task.Delay(_opt.PollIntervalMs, ct);
        }
    }

    private void Poll()
    {
        var now = DateTimeOffset.UtcNow;
        var tcp = NativeMethods.GetTcpConnections();
        var udp = NativeMethods.GetUdpEndpoints();

        var listening = new Dictionary<string, ConnectionEvent>();
        var listenPorts = new HashSet<int>();
        foreach (var r in tcp.Where(r => r.State == 2))
        {
            listenPorts.Add(r.LocalPort);
            listening[$"T|{r.LocalAddress}|{r.LocalPort}"] = MakeListen(now, NetProtocol.Tcp, r.LocalAddress, r.LocalPort, "LISTEN", r.Pid);
        }
        foreach (var r in udp)
            listening[$"U|{r.LocalAddress}|{r.LocalPort}|{r.Pid}"] = MakeListen(now, NetProtocol.Udp, r.LocalAddress, r.LocalPort, "BOUND", r.Pid);

        flows.Reconcile(tcp, listenPorts);

        if (!_firstPass)
        {
            // Porturi noi deschise în ascultare – relevant pentru securitate (backdoor, servicii neautorizate)
            foreach (var (key, e) in listening)
                if (!_listening.ContainsKey(key) && (e.Protocol == NetProtocol.Tcp || e.LocalPort < 49152))
                    queue.EnqueueConnection(e);
        }
        _firstPass = false;

        lock (_snapshotLock) _listening = listening;
    }

    private ConnectionEvent MakeListen(DateTimeOffset ts, NetProtocol proto, IPAddress local, int port, string state, int pid)
    {
        var (name, path) = processes.Get(pid);
        return new ConnectionEvent
        {
            Timestamp = ts,
            EventType = ConnectionEventType.Opened,
            Protocol = proto,
            Direction = TrafficDirection.Listen,
            LocalAddress = (local.IsIPv4MappedToIPv6 ? local.MapToIPv4() : local).ToString(),
            LocalPort = port,
            RemoteAddress = IPAddress.Any.ToString(),
            State = state,
            Pid = pid,
            ProcessName = name,
            ProcessPath = path
        };
    }

    public NetworkSnapshot GetSnapshot()
    {
        List<ConnectionEvent> listening;
        lock (_snapshotLock) listening = _listening.Values.ToList();
        return new NetworkSnapshot
        {
            Timestamp = DateTimeOffset.UtcNow,
            OpenConnections = flows.GetOpenFlows(),
            ListeningPorts = listening,
            Interfaces = GetInterfaces()
        };
    }

    private static List<NetworkInterfaceInfo> GetInterfaces()
    {
        try
        {
            return NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .Select(n => new NetworkInterfaceInfo(
                    n.Name, n.Description, n.NetworkInterfaceType.ToString(), n.OperationalStatus.ToString(),
                    string.Join(":", n.GetPhysicalAddress().GetAddressBytes().Select(b => b.ToString("X2"))),
                    n.GetIPProperties().UnicastAddresses.Select(u => u.Address.ToString()).ToArray()))
                .ToList();
        }
        catch { return []; }
    }
}

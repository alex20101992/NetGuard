namespace NetGuard.Shared;

/// <summary>
/// Reguli comune agent + server pentru interpretarea traficului UDP fără stare.
/// Protocoalele de rezolvare de nume / descoperire (NetBIOS, LLMNR, mDNS, DNS, SSDP…) trimit întrebarea
/// prin broadcast/multicast, iar răspunsul vine unicast, de pe portul serviciului, pe un port efemer al
/// stației. Văzut izolat, răspunsul arată ca „trafic de intrare pe un port local aleatoriu” – adică exact
/// ca o scanare UDP, deși e inițiat de stație.
/// </summary>
public static class TrafficHeuristics
{
    /// <summary>Porturi de serviciu UDP care răspund la întrebări trimise de stație.</summary>
    public static readonly HashSet<int> UdpServicePorts =
        [53, 67, 68, 123, 137, 138, 1900, 3702, 5353, 5355];

    /// <summary>Începutul intervalului de porturi efemere Windows (implicit 49152–65535).</summary>
    public const int EphemeralPortStart = 49152;

    /// <summary>
    /// Pachet UDP care e un răspuns la o cerere a stației (sau trafic peer-to-peer al aceluiași protocol,
    /// ex. NetBIOS 137↔137, mDNS 5353↔5353), nu o conexiune inițiată din exterior.
    /// O scanare UDP reală vine de pe porturi sursă aleatorii și țintește porturi de servicii.
    /// </summary>
    public static bool IsUdpServiceReply(NetProtocol protocol, int localPort, int remotePort) =>
        protocol == NetProtocol.Udp && UdpServicePorts.Contains(remotePort) &&
        (localPort >= EphemeralPortStart || localPort == remotePort);
}

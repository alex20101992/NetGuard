using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using Microsoft.Extensions.Options;

namespace NetGuard.Agent.Enforcement.Dns;

/// <summary>
/// Serverele DNS reale ale stației (fără filtrul NetGuard): folosite de filtrul DNS pentru numele permise și de
/// pagina de blocare, care trebuie să afle adresa reală a unui site blocat ca să-i transmită resursele (proxy).
/// Rezolvarea sistemului nu se poate folosi aici: ea trece prin filtru și ar întoarce adresa paginii de blocare.
/// </summary>
public sealed class UpstreamDns(IOptions<AgentOptions> options, ILogger<UpstreamDns> log)
{
    private readonly AgentOptions _opt = options.Value;
    private readonly ConcurrentDictionary<string, (IPAddress[] Addresses, DateTime Expires)> _cache = new(StringComparer.Ordinal);

    /// <summary>Adresele IPv4 reale ale unui nume (cache 60 s).</summary>
    public async Task<IPAddress[]> ResolveAsync(string host, CancellationToken ct)
    {
        if (IPAddress.TryParse(host, out var literal)) return [literal];
        if (_cache.TryGetValue(host, out var c) && c.Expires > DateTime.UtcNow) return c.Addresses;
        var query = BuildQuery(host, 1);
        var response = await ForwardAsync(query, ct);
        var addresses = response is null ? [] : ParseA(response);
        if (addresses.Length > 0)
        {
            if (_cache.Count > 5000) _cache.Clear();
            _cache[host] = (addresses, DateTime.UtcNow.AddSeconds(60));
        }
        return addresses;
    }

    internal static byte[] BuildQuery(string host, ushort qtype)
    {
        var q = new List<byte>(64);
        var id = (ushort)Random.Shared.Next(ushort.MaxValue);
        q.AddRange([(byte)(id >> 8), (byte)id, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        foreach (var label in host.TrimEnd('.').Split('.'))
        {
            q.Add((byte)label.Length);
            q.AddRange(System.Text.Encoding.ASCII.GetBytes(label));
        }
        q.AddRange([0, (byte)(qtype >> 8), (byte)qtype, 0, 1]);
        return q.ToArray();
    }

    /// <summary>Înregistrările A din secțiunea de răspuns (urmează și lanțurile CNAME incluse de resolver).</summary>
    internal static IPAddress[] ParseA(byte[] r)
    {
        try
        {
            if (r.Length < 12 || (r[3] & 0x0F) != 0) return [];
            int qd = BinaryPrimitives.ReadUInt16BigEndian(r.AsSpan(4)), an = BinaryPrimitives.ReadUInt16BigEndian(r.AsSpan(6));
            var i = 12;
            for (var k = 0; k < qd; k++) { i = SkipName(r, i) + 4; }
            var list = new List<IPAddress>();
            for (var k = 0; k < an && i < r.Length; k++)
            {
                i = SkipName(r, i);
                var type = BinaryPrimitives.ReadUInt16BigEndian(r.AsSpan(i));
                var len = BinaryPrimitives.ReadUInt16BigEndian(r.AsSpan(i + 8));
                i += 10;
                if (type == 1 && len == 4) list.Add(new IPAddress(r.AsSpan(i, 4)));
                i += len;
            }
            return list.Where(a => !IPAddress.IsLoopback(a) && !a.Equals(IPAddress.Any)).ToArray();
        }
        catch (ArgumentOutOfRangeException) { return []; }
    }

    private static int SkipName(byte[] r, int i)
    {
        while (true)
        {
            var len = r[i];
            if (len == 0) return i + 1;
            if ((len & 0xC0) == 0xC0) return i + 2;
            i += len + 1;
        }
    }

    public async Task<byte[]?> ForwardAsync(byte[] query, CancellationToken ct)
    {
        foreach (var upstream in Upstreams())
        {
            try
            {
                using var udp = new UdpClient(upstream.AddressFamily);
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
                timeout.CancelAfter(TimeSpan.FromSeconds(2));
                var ep = new IPEndPoint(upstream, 53);
                await udp.SendAsync(query, ep, timeout.Token);
                while (true)
                {
                    var r = await udp.ReceiveAsync(timeout.Token);
                    if (r.Buffer.Length < 12 || r.Buffer[0] != query[0] || r.Buffer[1] != query[1]) continue; // alt ID
                    if ((r.Buffer[2] & 0x02) != 0) return await ForwardTcpAsync(query, ep, ct) ?? r.Buffer; // TC: trunchiat
                    return r.Buffer;
                }
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                log.LogDebug("DNS: {Upstream} nu răspunde ({Message})", upstream, ex.Message);
            }
        }
        return null;
    }

    private static async Task<byte[]?> ForwardTcpAsync(byte[] query, IPEndPoint ep, CancellationToken ct)
    {
        try
        {
            using var tcp = new TcpClient(ep.AddressFamily);
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(4));
            await tcp.ConnectAsync(ep, timeout.Token);
            var s = tcp.GetStream();
            var len = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(len, (ushort)query.Length);
            await s.WriteAsync(len, timeout.Token);
            await s.WriteAsync(query, timeout.Token);
            await s.ReadExactlyAsync(len, timeout.Token);
            var resp = new byte[BinaryPrimitives.ReadUInt16BigEndian(len)];
            await s.ReadExactlyAsync(resp, timeout.Token);
            return resp;
        }
        catch { return null; }
    }

    private List<IPAddress>? _upstreams;
    private DateTime _upstreamsAt;

    /// <summary>Serverele DNS reale: configurate explicit (DnsUpstreams) sau cele ale plăcilor de rețea active.</summary>
    public List<IPAddress> Upstreams()
    {
        if (_upstreams is not null && DateTime.UtcNow - _upstreamsAt < TimeSpan.FromSeconds(30)) return _upstreams;
        var list = new List<IPAddress>();
        foreach (var s in _opt.DnsUpstreams)
            if (IPAddress.TryParse(s, out var ip)) list.Add(ip);
        if (list.Count == 0)
        {
            try
            {
                foreach (var nic in NetworkInterface.GetAllNetworkInterfaces()
                             .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                             .OrderBy(n => n.GetIPProperties().GatewayAddresses.Count == 0))
                    foreach (var d in nic.GetIPProperties().DnsAddresses)
                    {
                        var a = d.IsIPv4MappedToIPv6 ? d.MapToIPv4() : d;
                        if (IPAddress.IsLoopback(a) || a.IsIPv6SiteLocal || a.IsIPv6LinkLocal) continue; // fec0::ffff:x = implicite fictive
                        if (!list.Contains(a)) list.Add(a);
                    }
            }
            catch { /* păstrăm lista veche */ }
        }
        if (list.Count > 0 || _upstreams is null) { _upstreams = list; _upstreamsAt = DateTime.UtcNow; }
        return _upstreams;
    }

}

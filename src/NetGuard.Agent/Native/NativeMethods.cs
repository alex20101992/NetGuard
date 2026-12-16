using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace NetGuard.Agent.Native;

public readonly record struct TcpRow(
    IPAddress LocalAddress, int LocalPort, IPAddress RemoteAddress, int RemotePort, int State, int Pid);

public readonly record struct UdpRow(IPAddress LocalAddress, int LocalPort, int Pid);

/// <summary>P/Invoke către IP Helper API (iphlpapi.dll) și alte API-uri Windows.</summary>
internal static class NativeMethods
{
    private const int AF_INET = 2;
    private const int AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5;
    private const int UDP_TABLE_OWNER_PID = 1;
    private const int ERROR_INSUFFICIENT_BUFFER = 122;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageName(IntPtr process, int flags, StringBuilder name, ref int size);

    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    private static extern uint DnsFlushResolverCacheNative();

    [DllImport("kernel32.dll")]
    private static extern uint WTSGetActiveConsoleSessionId();

    [DllImport("wtsapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool WTSQuerySessionInformation(IntPtr server, uint sessionId, int infoClass, out IntPtr buffer, out int bytes);

    [DllImport("wtsapi32.dll")]
    private static extern void WTSFreeMemory(IntPtr memory);

    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const int WTSUserName = 5;
    private const int WTSDomainName = 7;

    public static List<TcpRow> GetTcpConnections()
    {
        var rows = new List<TcpRow>(512);
        ReadTable(AF_INET, isTcp: true, (buf, count) =>
        {
            // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid (6 x DWORD)
            var p = buf + 4;
            for (var i = 0; i < count; i++, p += 24)
            {
                rows.Add(new TcpRow(
                    new IPAddress((uint)Marshal.ReadInt32(p + 4)), Port(p + 8),
                    new IPAddress((uint)Marshal.ReadInt32(p + 12)), Port(p + 16),
                    Marshal.ReadInt32(p), Marshal.ReadInt32(p + 20)));
            }
        });
        ReadTable(AF_INET6, isTcp: true, (buf, count) =>
        {
            // MIB_TCP6ROW_OWNER_PID: localAddr[16], localScope, localPort, remoteAddr[16], remoteScope, remotePort, state, pid
            var p = buf + 4;
            for (var i = 0; i < count; i++, p += 56)
            {
                rows.Add(new TcpRow(
                    ReadV6(p, Marshal.ReadInt32(p + 16)), Port(p + 20),
                    ReadV6(p + 24, Marshal.ReadInt32(p + 40)), Port(p + 44),
                    Marshal.ReadInt32(p + 48), Marshal.ReadInt32(p + 52)));
            }
        });
        return rows;
    }

    public static List<UdpRow> GetUdpEndpoints()
    {
        var rows = new List<UdpRow>(256);
        ReadTable(AF_INET, isTcp: false, (buf, count) =>
        {
            // MIB_UDPROW_OWNER_PID: localAddr, localPort, pid
            var p = buf + 4;
            for (var i = 0; i < count; i++, p += 12)
                rows.Add(new UdpRow(new IPAddress((uint)Marshal.ReadInt32(p)), Port(p + 4), Marshal.ReadInt32(p + 8)));
        });
        ReadTable(AF_INET6, isTcp: false, (buf, count) =>
        {
            // MIB_UDP6ROW_OWNER_PID: localAddr[16], localScope, localPort, pid
            var p = buf + 4;
            for (var i = 0; i < count; i++, p += 28)
                rows.Add(new UdpRow(ReadV6(p, Marshal.ReadInt32(p + 16)), Port(p + 20), Marshal.ReadInt32(p + 24)));
        });
        return rows;
    }

    private static void ReadTable(int af, bool isTcp, Action<IntPtr, int> parse)
    {
        var size = 0;
        var tableClass = isTcp ? TCP_TABLE_OWNER_PID_ALL : UDP_TABLE_OWNER_PID;
        for (var attempt = 0; attempt < 5; attempt++)
        {
            var buf = size == 0 ? IntPtr.Zero : Marshal.AllocHGlobal(size);
            try
            {
                var rc = isTcp
                    ? GetExtendedTcpTable(buf, ref size, false, af, tableClass, 0)
                    : GetExtendedUdpTable(buf, ref size, false, af, tableClass, 0);
                if (rc == 0 && buf != IntPtr.Zero)
                {
                    parse(buf, Marshal.ReadInt32(buf));
                    return;
                }
                if (rc != ERROR_INSUFFICIENT_BUFFER && rc != 0) return;
                size += 4096; // tabela poate crește între apeluri
            }
            finally
            {
                if (buf != IntPtr.Zero) Marshal.FreeHGlobal(buf);
            }
        }
    }

    // Portul este în network byte order, în primii 2 octeți ai DWORD-ului
    private static int Port(IntPtr p) => (Marshal.ReadByte(p) << 8) | Marshal.ReadByte(p + 1);

    private static IPAddress ReadV6(IntPtr p, int scope)
    {
        var bytes = new byte[16];
        Marshal.Copy(p, bytes, 0, 16);
        return new IPAddress(bytes, scope);
    }

    public static string? GetProcessPath(int pid)
    {
        if (pid <= 4) return null;
        var h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return null;
        try
        {
            var sb = new StringBuilder(1024);
            var size = sb.Capacity;
            return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString() : null;
        }
        finally { CloseHandle(h); }
    }

    public static void FlushDnsCache()
    {
        try { DnsFlushResolverCacheNative(); } catch { /* best effort */ }
    }

    /// <summary>Utilizatorul logat interactiv la consolă (serviciul rulează ca SYSTEM).</summary>
    public static string? GetConsoleUser()
    {
        try
        {
            var session = WTSGetActiveConsoleSessionId();
            if (session == 0xFFFFFFFF) return null;
            var user = QuerySession(session, WTSUserName);
            if (string.IsNullOrEmpty(user)) return null;
            var domain = QuerySession(session, WTSDomainName);
            return string.IsNullOrEmpty(domain) ? user : $"{domain}\\{user}";
        }
        catch { return null; }
    }

    private static string? QuerySession(uint session, int infoClass)
    {
        if (!WTSQuerySessionInformation(IntPtr.Zero, session, infoClass, out var buf, out _)) return null;
        try { return Marshal.PtrToStringUni(buf); }
        finally { WTSFreeMemory(buf); }
    }
}

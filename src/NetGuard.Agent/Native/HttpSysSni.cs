using System.Runtime.InteropServices;

namespace NetGuard.Agent.Native;

/// <summary>
/// Legături TLS SNI în http.sys (echivalentul „netsh http add sslcert hostnameport=nume:443”), prin HTTP Server API.
/// Folosite de pagina de blocare când portul 443 aparține http.sys (ex. serviciul VPN SSTP / IIS): http.sys face
/// handshake-ul TLS cu certificatul legat de numele cerut (SNI), apoi predă cererea agentului (HttpListener).
/// Toate legăturile NetGuard au același AppId, ca să poată fi găsite și eliminate la oprire / dezinstalare.
/// </summary>
internal static class HttpSysSni
{
    public static readonly Guid AppId = new("6e4e6741-7264-4250-a9e1-426c6f636b50"); // „NetGuard BlockP”

    private const int ConfigSslSniCertInfo = 5;
    private const uint HttpInitializeConfig = 2;
    private const uint ErrorAlreadyExists = 183;
    private const uint ErrorFileNotFound = 2;
    private const uint ErrorNoMoreItems = 259;
    private const uint ErrorInsufficientBuffer = 122;

    // HTTP_SERVICE_CONFIG_SSL_SNI_KEY (x64): SOCKADDR_STORAGE (128) + PWSTR Host
    private const int KeySize = 136;
    // HTTP_SERVICE_CONFIG_SSL_PARAM (x64): 80 octeți
    private const int ParamSize = 80;
    private const int SetSize = KeySize + ParamSize;

    [StructLayout(LayoutKind.Sequential)]
    private struct HttpApiVersion { public ushort Major, Minor; }

    [DllImport("httpapi.dll")] private static extern uint HttpInitialize(HttpApiVersion version, uint flags, IntPtr reserved);
    [DllImport("httpapi.dll")] private static extern uint HttpTerminate(uint flags, IntPtr reserved);
    [DllImport("httpapi.dll")] private static extern uint HttpSetServiceConfiguration(IntPtr handle, int configId, IntPtr info, int length, IntPtr overlapped);
    [DllImport("httpapi.dll")] private static extern uint HttpDeleteServiceConfiguration(IntPtr handle, int configId, IntPtr info, int length, IntPtr overlapped);
    [DllImport("httpapi.dll")] private static extern uint HttpQueryServiceConfiguration(IntPtr handle, int configId, IntPtr input, int inputLength,
        IntPtr output, int outputLength, out int returnLength, IntPtr overlapped);

    private static readonly Lock Gate = new();

    private static T WithApi<T>(Func<T> action)
    {
        lock (Gate)
        {
            var rc = HttpInitialize(new HttpApiVersion { Major = 1, Minor = 0 }, HttpInitializeConfig, IntPtr.Zero);
            if (rc != 0) throw new System.ComponentModel.Win32Exception((int)rc, "HttpInitialize");
            try { return action(); }
            finally { HttpTerminate(HttpInitializeConfig, IntPtr.Zero); }
        }
    }

    /// <summary>Leagă certificatul (amprenta SHA-1, din LocalMachine\My) de numele dat, pe portul 443.</summary>
    public static void Bind(string host, byte[] certHash, int port = 443) => WithApi(() =>
    {
        var set = BuildSet(host, port, certHash, out var allocations);
        try
        {
            var rc = HttpSetServiceConfiguration(IntPtr.Zero, ConfigSslSniCertInfo, set, SetSize, IntPtr.Zero);
            if (rc == ErrorAlreadyExists)
            {
                HttpDeleteServiceConfiguration(IntPtr.Zero, ConfigSslSniCertInfo, set, SetSize, IntPtr.Zero);
                rc = HttpSetServiceConfiguration(IntPtr.Zero, ConfigSslSniCertInfo, set, SetSize, IntPtr.Zero);
            }
            if (rc != 0) throw new System.ComponentModel.Win32Exception((int)rc, $"legătura SNI pentru {host}");
            return 0;
        }
        finally { Free(set, allocations); }
    });

    public static void Unbind(string host, int port = 443) => WithApi(() =>
    {
        var set = BuildSet(host, port, null, out var allocations);
        try
        {
            var rc = HttpDeleteServiceConfiguration(IntPtr.Zero, ConfigSslSniCertInfo, set, SetSize, IntPtr.Zero);
            if (rc != 0 && rc != ErrorFileNotFound) throw new System.ComponentModel.Win32Exception((int)rc, $"ștergerea legăturii SNI pentru {host}");
            return 0;
        }
        finally { Free(set, allocations); }
    });

    /// <summary>Numele (host, port) legate de NetGuard (după AppId).</summary>
    public static List<(string Host, int Port)> List() => WithApi(() =>
    {
        var result = new List<(string, int)>();
        // HTTP_SERVICE_CONFIG_SSL_SNI_QUERY: QueryDesc (4) + pad (4) + KEY (136) + dwToken (4) + pad (4)
        const int querySize = 8 + KeySize + 8;
        var query = Marshal.AllocHGlobal(querySize);
        try
        {
            for (var token = 0; ; token++)
            {
                Zero(query, querySize);
                Marshal.WriteInt32(query, 0, 1);                 // HttpServiceConfigQueryNext
                Marshal.WriteInt32(query, 8 + KeySize, token);
                var size = 4096;
                var output = Marshal.AllocHGlobal(size);
                try
                {
                    var rc = HttpQueryServiceConfiguration(IntPtr.Zero, ConfigSslSniCertInfo, query, querySize, output, size, out var needed, IntPtr.Zero);
                    if (rc == ErrorInsufficientBuffer)
                    {
                        Marshal.FreeHGlobal(output);
                        size = needed;
                        output = Marshal.AllocHGlobal(size);
                        rc = HttpQueryServiceConfiguration(IntPtr.Zero, ConfigSslSniCertInfo, query, querySize, output, size, out _, IntPtr.Zero);
                    }
                    if (rc == ErrorNoMoreItems) break;
                    if (rc != 0) throw new System.ComponentModel.Win32Exception((int)rc, "enumerarea legăturilor SNI");
                    var appId = new byte[16];
                    Marshal.Copy(output + KeySize + 16, appId, 0, 16);
                    if (new Guid(appId) != AppId) continue;
                    var host = Marshal.PtrToStringUni(Marshal.ReadIntPtr(output, 128)) ?? "";
                    var port = (Marshal.ReadByte(output, 2) << 8) | Marshal.ReadByte(output, 3);
                    result.Add((host, port));
                }
                finally { Marshal.FreeHGlobal(output); }
            }
        }
        finally { Marshal.FreeHGlobal(query); }
        return result;
    });

    private static IntPtr BuildSet(string host, int port, byte[]? hash, out List<IntPtr> allocations)
    {
        allocations = [];
        var set = Marshal.AllocHGlobal(SetSize);
        Zero(set, SetSize);
        // SOCKADDR_IN 0.0.0.0:port (pentru SNI contează doar portul)
        Marshal.WriteInt16(set, 0, 2);                           // AF_INET
        Marshal.WriteByte(set, 2, (byte)(port >> 8));
        Marshal.WriteByte(set, 3, (byte)port);
        var hostPtr = Marshal.StringToHGlobalUni(host);
        allocations.Add(hostPtr);
        Marshal.WriteIntPtr(set, 128, hostPtr);

        var p = set + KeySize;
        if (hash is not null)
        {
            var hashPtr = Marshal.AllocHGlobal(hash.Length);
            allocations.Add(hashPtr);
            Marshal.Copy(hash, 0, hashPtr, hash.Length);
            Marshal.WriteInt32(p, 0, hash.Length);               // SslHashLength
            Marshal.WriteIntPtr(p, 8, hashPtr);                  // pSslHash
            Marshal.Copy(AppId.ToByteArray(), 0, p + 16, 16);    // AppId
            var store = Marshal.StringToHGlobalUni("MY");
            allocations.Add(store);
            Marshal.WriteIntPtr(p, 32, store);                   // pSslCertStoreName
        }
        return set;
    }

    private static void Free(IntPtr set, List<IntPtr> allocations)
    {
        foreach (var a in allocations) Marshal.FreeHGlobal(a);
        Marshal.FreeHGlobal(set);
    }

    private static void Zero(IntPtr p, int size)
    {
        for (var i = 0; i < size; i++) Marshal.WriteByte(p, i, 0);
    }
}

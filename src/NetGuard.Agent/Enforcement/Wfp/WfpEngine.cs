using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using static NetGuard.Agent.Enforcement.Wfp.WfpNative;

namespace NetGuard.Agent.Enforcement.Wfp;

/// <summary>
/// Aplică regulile direct în Windows Filtering Platform, fără Windows Defender Firewall:
///  • provider și sublayer proprii (NetGuard), cu greutate maximă;
///  • filtre persistente: rămân active după repornire și chiar dacă Windows Firewall e oprit
///    sau serviciul agentului e oprit – dispar doar la dezinstalare (NetGuard.Agent.exe --cleanup);
///  • un BLOCK din sublayer-ul nostru câștigă în fața oricărui PERMIT din alt sublayer (inclusiv
///    reguli „Allow” din Windows Firewall), iar filtrele PERMIT proprii permit izolarea fără complement;
///  • când agentul rulează ca LocalSystem (serviciu), obiectele WFP primesc un descriptor de securitate
///    care le face read-only pentru administratori: un admin local nu le poate șterge cu unelte uzuale.
/// Sincronizare de tip „stare dorită” după numele filtrelor (care conțin hash-ul conținutului).
/// </summary>
public sealed class WfpEngine(ILogger<WfpEngine> log) : IFirewallEngine
{
    public static readonly Guid ProviderKey = new("5e0bc1a4-8f2e-4c43-9a6b-6a1f0d2e7c11");
    public static readonly Guid SubLayerKey = new("5e0bc1a4-8f2e-4c43-9a6b-6a1f0d2e7c12");
    private const string Prefix = "NetGuard ";

    public string Name => "WFP";
    private const string DynamicPrefix = "NetGuard~ ";
    private HashSet<string> _synced = new(StringComparer.Ordinal);
    public bool SupportsPermit => true;

    private static bool IsLocalSystem()
    {
        using var id = WindowsIdentity.GetCurrent();
        return id.User?.IsWellKnown(WellKnownSidType.LocalSystemSid) == true;
    }

    public int Sync(IReadOnlyCollection<FwRuleSpec> desired)
    {
        var wanted = desired.SelectMany(Expand).GroupBy(f => f.Name).Select(g => g.First())
            .ToDictionary(f => f.Name, StringComparer.Ordinal);

        using var engine = Open();
        using var sd = SecurityDescriptor.CreateIfSystem();
        EnsureProviderAndSublayer(engine.Handle, sd);

        // Filtrele dinamice (excepțiile DNS) aparțin altei sesiuni și nu sunt atinse de sincronizare
        var existing = EnumerateOurs(engine.Handle)
            .Where(e => !e.Name.StartsWith(DynamicPrefix, StringComparison.Ordinal)).ToList();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var changes = 0;

        Check(FwpmTransactionBegin0(engine.Handle, 0), "TransactionBegin");
        try
        {
            foreach (var (id, name) in existing)
            {
                if (wanted.ContainsKey(name) && seen.Add(name)) continue;
                var rc = FwpmFilterDeleteById0(engine.Handle, id);
                if (rc != 0 && rc != FWP_E_FILTER_NOT_FOUND) Check(rc, $"FilterDelete {name}");
                changes++;
            }
            foreach (var f in wanted.Values)
            {
                if (seen.Contains(f.Name)) continue;
                if (existing.Count > 0 && Strip(f.Name).StartsWith('#') && existing.All(e => e.Name != f.Name) && _synced.Contains(f.Name))
                    log.LogWarning("Filtrul WFP {Name} a fost șters din afara agentului – îl recreez (anti-tamper)", f.Name);
                Add(engine.Handle, f, sd);
                changes++;
            }
            Check(FwpmTransactionCommit0(engine.Handle), "TransactionCommit");
        }
        catch
        {
            FwpmTransactionAbort0(engine.Handle);
            throw;
        }
        _synced = wanted.Keys.ToHashSet(StringComparer.Ordinal);
        return changes;
    }

    /// <summary>Șterge toate filtrele NetGuard, sublayer-ul și provider-ul (dezinstalare).</summary>
    public void RemoveAll()
    {
        using var engine = Open();
        var ours = EnumerateOurs(engine.Handle);
        Check(FwpmTransactionBegin0(engine.Handle, 0), "TransactionBegin");
        try
        {
            foreach (var (id, _) in ours) FwpmFilterDeleteById0(engine.Handle, id);
            var sub = SubLayerKey;
            var rc = FwpmSubLayerDeleteByKey0(engine.Handle, ref sub);
            if (rc != 0 && rc != FWP_E_SUBLAYER_NOT_FOUND) Check(rc, "SubLayerDelete");
            var prov = ProviderKey;
            rc = FwpmProviderDeleteByKey0(engine.Handle, ref prov);
            if (rc != 0 && rc != FWP_E_PROVIDER_NOT_FOUND) Check(rc, "ProviderDelete");
            Check(FwpmTransactionCommit0(engine.Handle), "TransactionCommit");
        }
        catch
        {
            FwpmTransactionAbort0(engine.Handle);
            throw;
        }
        log.LogInformation("WFP: {Count} filtre NetGuard eliminate, provider și sublayer șterse", ours.Count);
    }

    /// <summary>Numele filtrelor NetGuard existente (diagnostic / teste).</summary>
    public List<string> ListFilters()
    {
        using var engine = Open();
        return EnumerateOurs(engine.Handle).Select(x => x.Name).Order().ToList();
    }

    // ───────────────────────── Traducere FwRuleSpec → filtre WFP ─────────────────────────

    private sealed record WfpFilter(string Name, string Description, Guid Layer, bool Permit, byte Weight,
        int Protocol, List<AddrSpec> Addresses, List<(int From, int To)> RemotePorts,
        List<(int From, int To)> LocalPorts, string? App);

    private sealed record AddrSpec(bool V6, BigInteger Start, BigInteger End, int Prefix);

    private static IEnumerable<WfpFilter> Expand(FwRuleSpec s)
    {
        var addrs = ParseAddresses(s.RemoteAddresses);
        var v4 = addrs.Where(a => !a.V6).ToList();
        var v6 = addrs.Where(a => a.V6).ToList();
        var any = s.RemoteAddresses is null;
        var rports = ParsePorts(s.RemotePorts);
        var lports = ParsePorts(s.LocalPorts);
        var weight = (byte)Math.Clamp(s.Weight, 0, 15);
        var outbound = s.Direction == FwDirection.Out;

        if (any || v4.Count > 0)
            yield return new WfpFilter($"{Prefix}{Strip(s.Name)} v4", s.Description,
                outbound ? LAYER_ALE_AUTH_CONNECT_V4 : LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                s.Permit, weight, s.Protocol, v4, rports, lports, s.ApplicationName);
        if (any || v6.Count > 0)
            yield return new WfpFilter($"{Prefix}{Strip(s.Name)} v6", s.Description,
                outbound ? LAYER_ALE_AUTH_CONNECT_V6 : LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                s.Permit, weight, s.Protocol, v6, rports, lports, s.ApplicationName);
    }

    private static string Strip(string name) => name.StartsWith(Prefix, StringComparison.Ordinal) ? name[Prefix.Length..] : name;

    private static List<AddrSpec> ParseAddresses(string? spec)
    {
        var list = new List<AddrSpec>();
        if (string.IsNullOrWhiteSpace(spec)) return list;
        foreach (var raw in spec.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (raw.Contains('/'))
            {
                if (!IPNetwork.TryParse(raw, out var net)) continue;
                var bits = net.BaseAddress.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
                var start = ToBig(net.BaseAddress);
                list.Add(new AddrSpec(bits == 128, start, start + (BigInteger.One << (bits - net.PrefixLength)) - 1, net.PrefixLength));
            }
            else if (raw.Contains('-'))
            {
                var p = raw.Split('-', 2, StringSplitOptions.TrimEntries);
                if (!IPAddress.TryParse(p[0], out var a) || !IPAddress.TryParse(p[1], out var b) || a.AddressFamily != b.AddressFamily) continue;
                list.Add(new AddrSpec(a.AddressFamily == AddressFamily.InterNetworkV6, ToBig(a), ToBig(b), -1));
            }
            else if (IPAddress.TryParse(raw, out var ip))
            {
                if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
                var v6 = ip.AddressFamily == AddressFamily.InterNetworkV6;
                var n = ToBig(ip);
                list.Add(new AddrSpec(v6, n, n, v6 ? 128 : 32));
            }
        }
        return list;
    }

    private static List<(int, int)> ParsePorts(string? spec)
    {
        var list = new List<(int, int)>();
        if (string.IsNullOrWhiteSpace(spec)) return list;
        foreach (var raw in spec.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            if (NetGuard.Shared.RuleValidator.TryParsePortSpec(raw, out var a, out var b)) list.Add((a, b));
        return list;
    }

    private static BigInteger ToBig(IPAddress a) => new(a.GetAddressBytes(), isUnsigned: true, isBigEndian: true);

    // ───────────────────────── Apeluri WFP ─────────────────────────

    private sealed class EngineHandle(IntPtr h) : IDisposable
    {
        public IntPtr Handle { get; } = h;
        public void Dispose() => FwpmEngineClose0(Handle);
    }

    private static EngineHandle Open(bool dynamic = false)
    {
        IntPtr session = IntPtr.Zero;
        try
        {
            if (dynamic)
            {
                session = Marshal.AllocHGlobal(Marshal.SizeOf<FWPM_SESSION0>());
                Marshal.StructureToPtr(new FWPM_SESSION0 { flags = FWPM_SESSION_FLAG_DYNAMIC }, session, false);
            }
            Check(FwpmEngineOpen0(null, RPC_C_AUTHN_WINNT, IntPtr.Zero, session, out var h), "EngineOpen (necesită drepturi de administrator)");
            return new EngineHandle(h);
        }
        finally
        {
            if (session != IntPtr.Zero) Marshal.FreeHGlobal(session);
        }
    }

    /// <summary>
    /// Filtre legate de viața procesului (sesiune WFP dinamică): dispar automat la Dispose sau dacă agentul
    /// se oprește/cade. Folosite pentru excepțiile DNS ale filtrului local, ca o oprire a agentului să nu
    /// lase stația fără DNS.
    /// </summary>
    public IDisposable AddDynamic(IReadOnlyCollection<FwRuleSpec> specs)
    {
        var engine = Open(dynamic: true);
        try
        {
            EnsureProviderAndSublayer(engine.Handle, SecurityDescriptor.CreateIfSystem());
            Check(FwpmTransactionBegin0(engine.Handle, 0), "TransactionBegin");
            try
            {
                foreach (var f in specs.SelectMany(Expand))
                    Add(engine.Handle, f with { Name = DynamicPrefix + f.Name[Prefix.Length..] }, null, persistent: false);
                Check(FwpmTransactionCommit0(engine.Handle), "TransactionCommit");
            }
            catch
            {
                FwpmTransactionAbort0(engine.Handle);
                throw;
            }
            return engine;
        }
        catch
        {
            engine.Dispose();
            throw;
        }
    }

    private static void EnsureProviderAndSublayer(IntPtr engine, SecurityDescriptor? sd)
    {
        using var mem = new Arena();
        var provider = new FWPM_PROVIDER0
        {
            providerKey = ProviderKey,
            displayData = new FWPM_DISPLAY_DATA0 { name = mem.Str("NetGuard"), description = mem.Str("NetGuard – blocare administrată centralizat") },
            flags = FWPM_PROVIDER_FLAG_PERSISTENT
        };
        var rc = FwpmProviderAdd0(engine, ref provider, sd?.Pointer ?? IntPtr.Zero);
        if (rc != 0 && rc != FWP_E_ALREADY_EXISTS) Check(rc, "ProviderAdd");

        var sub = new FWPM_SUBLAYER0
        {
            subLayerKey = SubLayerKey,
            displayData = new FWPM_DISPLAY_DATA0 { name = mem.Str("NetGuard"), description = mem.Str("Reguli NetGuard") },
            flags = FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey = mem.Struct(ProviderKey),
            weight = 0xFFFF
        };
        rc = FwpmSubLayerAdd0(engine, ref sub, sd?.Pointer ?? IntPtr.Zero);
        if (rc != 0 && rc != FWP_E_ALREADY_EXISTS) Check(rc, "SubLayerAdd");
    }

    private static List<(ulong Id, string Name)> EnumerateOurs(IntPtr engine)
    {
        var result = new List<(ulong, string)>();
        Check(FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out var en), "FilterCreateEnumHandle");
        try
        {
            while (true)
            {
                Check(FwpmFilterEnum0(engine, en, 500, out var entries, out var count), "FilterEnum");
                try
                {
                    for (var i = 0; i < count; i++)
                    {
                        var p = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                        var f = Marshal.PtrToStructure<FWPM_FILTER0>(p);
                        if (f.subLayerKey != SubLayerKey) continue;
                        result.Add((f.filterId, Marshal.PtrToStringUni(f.displayData.name) ?? ""));
                    }
                }
                finally
                {
                    if (entries != IntPtr.Zero) FwpmFreeMemory0(ref entries);
                }
                if (count < 500) break;
            }
        }
        finally
        {
            FwpmFilterDestroyEnumHandle0(engine, en);
        }
        return result;
    }

    private void Add(IntPtr engine, WfpFilter f, SecurityDescriptor? sd, bool persistent = true)
    {
        using var mem = new Arena();
        var conditions = new List<FWPM_FILTER_CONDITION0>();

        foreach (var a in f.Addresses)
            conditions.Add(new FWPM_FILTER_CONDITION0 { fieldKey = CONDITION_IP_REMOTE_ADDRESS, matchType = a.Prefix >= 0 ? FWP_MATCH_EQUAL : FWP_MATCH_RANGE, conditionValue = AddressValue(a, mem) });
        if (f.Protocol is 6 or 17)
            conditions.Add(new FWPM_FILTER_CONDITION0 { fieldKey = CONDITION_IP_PROTOCOL, matchType = FWP_MATCH_EQUAL, conditionValue = new FWP_VALUE0 { type = FWP_UINT8, value = (ulong)f.Protocol } });
        foreach (var p in f.RemotePorts) conditions.Add(PortCondition(CONDITION_IP_REMOTE_PORT, p, mem));
        foreach (var p in f.LocalPorts) conditions.Add(PortCondition(CONDITION_IP_LOCAL_PORT, p, mem));

        IntPtr appId = IntPtr.Zero;
        try
        {
            if (f.App is not null)
            {
                Check(FwpmGetAppIdFromFileName0(f.App, out appId), $"GetAppIdFromFileName {f.App}");
                conditions.Add(new FWPM_FILTER_CONDITION0 { fieldKey = CONDITION_ALE_APP_ID, matchType = FWP_MATCH_EQUAL, conditionValue = new FWP_VALUE0 { type = FWP_BYTE_BLOB_TYPE, value = (ulong)appId } });
            }

            var condArray = mem.Array(conditions);
            var filter = new FWPM_FILTER0
            {
                displayData = new FWPM_DISPLAY_DATA0 { name = mem.Str(f.Name), description = mem.Str(f.Description) },
                flags = persistent ? FWPM_FILTER_FLAG_PERSISTENT : 0,
                providerKey = mem.Struct(ProviderKey),
                layerKey = f.Layer,
                subLayerKey = SubLayerKey,
                weight = new FWP_VALUE0 { type = FWP_UINT8, value = f.Weight },
                numFilterConditions = (uint)conditions.Count,
                filterCondition = condArray,
                action = new FWPM_ACTION0 { type = f.Permit ? FWP_ACTION_PERMIT : FWP_ACTION_BLOCK }
            };
            Check(FwpmFilterAdd0(engine, ref filter, sd?.Pointer ?? IntPtr.Zero, out _), $"FilterAdd {f.Name}");
            log.LogInformation("Filtru WFP adăugat: {Name} ({Count} condiții)", f.Name, conditions.Count);
        }
        finally
        {
            if (appId != IntPtr.Zero) FwpmFreeMemory0(ref appId);
        }
    }

    private static FWPM_FILTER_CONDITION0 PortCondition(Guid field, (int From, int To) p, Arena mem)
    {
        if (p.From == p.To)
            return new FWPM_FILTER_CONDITION0 { fieldKey = field, matchType = FWP_MATCH_EQUAL, conditionValue = new FWP_VALUE0 { type = FWP_UINT16, value = (ulong)p.From } };
        var range = new FWP_RANGE0
        {
            valueLow = new FWP_VALUE0 { type = FWP_UINT16, value = (ulong)p.From },
            valueHigh = new FWP_VALUE0 { type = FWP_UINT16, value = (ulong)p.To }
        };
        return new FWPM_FILTER_CONDITION0 { fieldKey = field, matchType = FWP_MATCH_RANGE, conditionValue = new FWP_VALUE0 { type = FWP_RANGE_TYPE, value = (ulong)mem.Struct(range) } };
    }

    private static FWP_VALUE0 AddressValue(AddrSpec a, Arena mem)
    {
        if (!a.V6)
        {
            if (a.Prefix >= 0)
            {
                var mask = a.Prefix == 0 ? 0u : uint.MaxValue << (32 - a.Prefix);
                return new FWP_VALUE0 { type = FWP_V4_ADDR_MASK, value = (ulong)mem.Struct(new FWP_V4_ADDR_AND_MASK { addr = (uint)a.Start, mask = mask }) };
            }
            var r4 = new FWP_RANGE0
            {
                valueLow = new FWP_VALUE0 { type = FWP_UINT32, value = (ulong)(uint)a.Start },
                valueHigh = new FWP_VALUE0 { type = FWP_UINT32, value = (ulong)(uint)a.End }
            };
            return new FWP_VALUE0 { type = FWP_RANGE_TYPE, value = (ulong)mem.Struct(r4) };
        }
        if (a.Prefix >= 0)
        {
            var bytes = new byte[17];
            Bytes16(a.Start).CopyTo(bytes, 0);
            bytes[16] = (byte)a.Prefix;
            return new FWP_VALUE0 { type = FWP_V6_ADDR_MASK, value = (ulong)mem.Bytes(bytes) };
        }
        var r6 = new FWP_RANGE0
        {
            valueLow = new FWP_VALUE0 { type = FWP_BYTE_ARRAY16_TYPE, value = (ulong)mem.Bytes(Bytes16(a.Start)) },
            valueHigh = new FWP_VALUE0 { type = FWP_BYTE_ARRAY16_TYPE, value = (ulong)mem.Bytes(Bytes16(a.End)) }
        };
        return new FWP_VALUE0 { type = FWP_RANGE_TYPE, value = (ulong)mem.Struct(r6) };
    }

    private static byte[] Bytes16(BigInteger v)
    {
        var raw = v.ToByteArray(isUnsigned: true, isBigEndian: true);
        var b = new byte[16];
        Array.Copy(raw, 0, b, 16 - raw.Length, raw.Length);
        return b;
    }

    private static void Check(uint rc, string op)
    {
        if (rc != 0) throw new InvalidOperationException($"WFP {op}: eroare 0x{rc:X8}");
    }

    /// <summary>Memorie nativă pentru structurile unui apel, eliberată la final.</summary>
    private sealed class Arena : IDisposable
    {
        private readonly List<IntPtr> _ptrs = [];
        public IntPtr Str(string s) { var p = Marshal.StringToHGlobalUni(s); _ptrs.Add(p); return p; }
        public IntPtr Bytes(byte[] b) { var p = Marshal.AllocHGlobal(b.Length); Marshal.Copy(b, 0, p, b.Length); _ptrs.Add(p); return p; }
        public IntPtr Struct<T>(T v) where T : struct
        {
            var p = Marshal.AllocHGlobal(Marshal.SizeOf<T>());
            Marshal.StructureToPtr(v, p, false);
            _ptrs.Add(p);
            return p;
        }
        public IntPtr Array<T>(List<T> items) where T : struct
        {
            if (items.Count == 0) return IntPtr.Zero;
            var size = Marshal.SizeOf<T>();
            var p = Marshal.AllocHGlobal(size * items.Count);
            for (var i = 0; i < items.Count; i++) Marshal.StructureToPtr(items[i], p + i * size, false);
            _ptrs.Add(p);
            return p;
        }
        public void Dispose() { foreach (var p in _ptrs) Marshal.FreeHGlobal(p); }
    }

    /// <summary>
    /// Descriptor de securitate pentru obiectele WFP când agentul rulează ca SYSTEM:
    /// control total pentru SYSTEM, doar citire pentru Administratori.
    /// </summary>
    private sealed class SecurityDescriptor : IDisposable
    {
        public IntPtr Pointer { get; private init; }

        public static SecurityDescriptor? CreateIfSystem()
        {
            if (!IsLocalSystem()) return null;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW("O:SYG:SYD:P(A;;GA;;;SY)(A;;GR;;;BA)", 1, out var sd, out _))
                return null;
            return new SecurityDescriptor { Pointer = sd };
        }

        public void Dispose() { if (Pointer != IntPtr.Zero) LocalFree(Pointer); }

        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint revision, out IntPtr sd, out uint size);

        [DllImport("kernel32.dll")]
        private static extern IntPtr LocalFree(IntPtr h);
    }
}

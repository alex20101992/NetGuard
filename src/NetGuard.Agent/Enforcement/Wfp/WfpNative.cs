using System.Runtime.InteropServices;

namespace NetGuard.Agent.Enforcement.Wfp;

/// <summary>
/// P/Invoke minimal pentru Windows Filtering Platform (fwpuclnt.dll), API-ul user-mode al BFE.
/// Structurile urmează layout-ul x64 din fwpmtypes.h / fwptypes.h.
/// </summary>
internal static class WfpNative
{
    private const string Dll = "fwpuclnt.dll";
    public const uint RPC_C_AUTHN_WINNT = 10;

    public const uint FWPM_PROVIDER_FLAG_PERSISTENT = 0x1;
    public const uint FWPM_SUBLAYER_FLAG_PERSISTENT = 0x1;
    public const uint FWPM_FILTER_FLAG_PERSISTENT = 0x1;

    public const uint FWP_E_ALREADY_EXISTS = 0x80320009;
    public const uint FWP_E_PROVIDER_NOT_FOUND = 0x80320005;
    public const uint FWP_E_SUBLAYER_NOT_FOUND = 0x80320007;
    public const uint FWP_E_FILTER_NOT_FOUND = 0x80320003;
    public const uint FWP_E_IN_USE = 0x8032000A;

    // FWP_DATA_TYPE
    public const uint FWP_EMPTY = 0;
    public const uint FWP_UINT8 = 1;
    public const uint FWP_UINT16 = 2;
    public const uint FWP_UINT32 = 3;
    public const uint FWP_BYTE_ARRAY16_TYPE = 11;
    public const uint FWP_BYTE_BLOB_TYPE = 12;
    public const uint FWP_V4_ADDR_MASK = 0x100;
    public const uint FWP_V6_ADDR_MASK = 0x101;
    public const uint FWP_RANGE_TYPE = 0x102;

    // FWP_MATCH_TYPE
    public const uint FWP_MATCH_EQUAL = 0;
    public const uint FWP_MATCH_RANGE = 5;

    // FWP_ACTION_TYPE
    public const uint FWP_ACTION_BLOCK = 0x1001;
    public const uint FWP_ACTION_PERMIT = 0x1002;

    // Straturi ALE (decizia se ia o singură dată per conexiune/flux, cu identitatea aplicației)
    public static readonly Guid LAYER_ALE_AUTH_CONNECT_V4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    public static readonly Guid LAYER_ALE_AUTH_CONNECT_V6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    public static readonly Guid LAYER_ALE_AUTH_RECV_ACCEPT_V4 = new("e1cd9fe7-f4b5-4273-96c0-592e487b8650");
    public static readonly Guid LAYER_ALE_AUTH_RECV_ACCEPT_V6 = new("a3b42c97-9f04-4672-b87e-cee9c483257f");

    // Câmpuri de condiție
    public static readonly Guid CONDITION_IP_REMOTE_ADDRESS = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    public static readonly Guid CONDITION_IP_REMOTE_PORT = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");
    public static readonly Guid CONDITION_IP_LOCAL_PORT = new("0c1ba1af-5765-453f-af22-a8f791ac775b");
    public static readonly Guid CONDITION_IP_PROTOCOL = new("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7");
    public static readonly Guid CONDITION_ALE_APP_ID = new("d78e1e87-8644-4ea5-9437-d809ecefc971");

    public const uint FWPM_SESSION_FLAG_DYNAMIC = 0x1;

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_SESSION0
    {
        public Guid sessionKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public uint txnWaitTimeoutInMSec;
        public uint processId;
        public IntPtr sid;
        public IntPtr username;
        public int kernelMode;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_DISPLAY_DATA0
    {
        public IntPtr name;
        public IntPtr description;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_BYTE_BLOB
    {
        public uint size;
        public IntPtr data;
    }

    /// <summary>FWP_VALUE0 / FWP_CONDITION_VALUE0: tip + uniune de 8 octeți (valoare sau pointer).</summary>
    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_VALUE0
    {
        public uint type;
        public ulong value;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_RANGE0
    {
        public FWP_VALUE0 valueLow;
        public FWP_VALUE0 valueHigh;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWP_V4_ADDR_AND_MASK
    {
        public uint addr;
        public uint mask;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_FILTER_CONDITION0
    {
        public Guid fieldKey;
        public uint matchType;
        public FWP_VALUE0 conditionValue;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_ACTION0
    {
        public uint type;
        public Guid filterType; // uniune cu calloutKey
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_PROVIDER0
    {
        public Guid providerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public FWP_BYTE_BLOB providerData;
        public IntPtr serviceName;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_SUBLAYER0
    {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct FWPM_FILTER0
    {
        public Guid filterKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public FWP_VALUE0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public FWPM_ACTION0 action;
        public ulong rawContextLow;   // uniune { UINT64 rawContext; GUID providerContextKey; }
        public ulong rawContextHigh;
        public IntPtr reserved;
        public ulong filterId;
        public FWP_VALUE0 effectiveWeight;
    }

    [DllImport(Dll)] public static extern uint FwpmEngineOpen0(string? serverName, uint authnService, IntPtr authIdentity, IntPtr session, out IntPtr engineHandle);
    [DllImport(Dll)] public static extern uint FwpmEngineClose0(IntPtr engineHandle);
    [DllImport(Dll)] public static extern uint FwpmTransactionBegin0(IntPtr engineHandle, uint flags);
    [DllImport(Dll)] public static extern uint FwpmTransactionCommit0(IntPtr engineHandle);
    [DllImport(Dll)] public static extern uint FwpmTransactionAbort0(IntPtr engineHandle);
    [DllImport(Dll)] public static extern uint FwpmProviderAdd0(IntPtr engineHandle, ref FWPM_PROVIDER0 provider, IntPtr sd);
    [DllImport(Dll)] public static extern uint FwpmProviderDeleteByKey0(IntPtr engineHandle, ref Guid key);
    [DllImport(Dll)] public static extern uint FwpmSubLayerAdd0(IntPtr engineHandle, ref FWPM_SUBLAYER0 subLayer, IntPtr sd);
    [DllImport(Dll)] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr engineHandle, ref Guid key);
    [DllImport(Dll)] public static extern uint FwpmFilterAdd0(IntPtr engineHandle, ref FWPM_FILTER0 filter, IntPtr sd, out ulong id);
    [DllImport(Dll)] public static extern uint FwpmFilterDeleteById0(IntPtr engineHandle, ulong id);
    [DllImport(Dll)] public static extern uint FwpmFilterCreateEnumHandle0(IntPtr engineHandle, IntPtr enumTemplate, out IntPtr enumHandle);
    [DllImport(Dll)] public static extern uint FwpmFilterEnum0(IntPtr engineHandle, IntPtr enumHandle, uint numEntriesRequested, out IntPtr entries, out uint numEntriesReturned);
    [DllImport(Dll)] public static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engineHandle, IntPtr enumHandle);
    [DllImport(Dll)] public static extern void FwpmFreeMemory0(ref IntPtr p);
    [DllImport(Dll, CharSet = CharSet.Unicode)] public static extern uint FwpmGetAppIdFromFileName0(string fileName, out IntPtr appId);
}

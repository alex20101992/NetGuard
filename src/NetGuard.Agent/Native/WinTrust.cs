using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace NetGuard.Agent.Native;

public sealed record SignatureResult(string Status, string? Signer, string? Source);

/// <summary>
/// Verificarea semnăturii Authenticode a unui executabil, ca Windows (WinVerifyTrust):
///  • semnătură încorporată în fișier (majoritatea aplicațiilor);
///  • semnătură prin catalog (.cat) – așa sunt semnate binarele Windows (svchost.exe, lsass.exe…).
/// Fără verificare de revocare online (fără trafic de rețea la fiecare fișier).
/// Stări: Valid, Unsigned, Invalid (fișier modificat după semnare), Untrusted (lanț neîncrezut / distrus), Unknown.
/// </summary>
public static class WinTrust
{
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private const uint WTD_UI_NONE = 2, WTD_REVOKE_NONE = 0, WTD_CHOICE_FILE = 1, WTD_CHOICE_CATALOG = 2;
    private const uint WTD_STATEACTION_VERIFY = 1, WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_REVOCATION_CHECK_NONE = 0x10, WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;
    private const uint TRUST_E_NOSIGNATURE = 0x800B0100, TRUST_E_BAD_DIGEST = 0x80096010;
    private const uint TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003, TRUST_E_PROVIDER_UNKNOWN = 0x800B0001;

    public static SignatureResult Verify(string path)
    {
        try
        {
            var rc = VerifyEmbedded(path);
            if (rc == 0) return new("Valid", EmbeddedSigner(path), "embedded");
            // 0x8009xxxx = erori criptografice (conținut modificat după semnare, semnătură coruptă) → Invalid;
            // 0x800Bxxxx = probleme de încredere (lanț, certificat distrus, expirat fără timestamp) → Untrusted
            if (rc is TRUST_E_BAD_DIGEST || (rc & 0xFFFF0000) == 0x80090000) return new("Invalid", EmbeddedSigner(path), "embedded");
            if (rc is not (TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN))
                return new("Untrusted", EmbeddedSigner(path), "embedded");

            // Fără semnătură încorporată: căutăm fișierul într-un catalog de sistem
            foreach (var alg in new[] { "SHA256", "SHA1" })
            {
                var cat = VerifyCatalog(path, alg, out var catalogFile);
                if (cat is null) continue;
                var signer = catalogFile is null ? null : EmbeddedSigner(catalogFile);
                return cat == 0 ? new("Valid", signer ?? "Microsoft Windows", "catalog") : new("Untrusted", signer, "catalog");
            }
            return new("Unsigned", null, null);
        }
        catch
        {
            return new("Unknown", null, null);
        }
    }

    /// <summary>Numele semnatarului (O= sau CN= din certificat).</summary>
    private static string? EmbeddedSigner(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057
            using var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            var cn = cert.GetNameInfo(X509NameType.SimpleName, false);
            var o = cert.SubjectName.EnumerateRelativeDistinguishedNames()
                .FirstOrDefault(r => r.GetSingleElementType().Value == "2.5.4.10")?.GetSingleElementValue();
            return string.IsNullOrWhiteSpace(o) ? cn : o;
        }
        catch { return null; }
    }

    private static uint VerifyEmbedded(string path)
    {
        var file = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = Marshal.StringToHGlobalUni(path) };
        var pFile = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(file, pFile, false);
            return Run(WTD_CHOICE_FILE, pFile);
        }
        finally
        {
            Marshal.FreeHGlobal(pFile);
            Marshal.FreeHGlobal(file.pcwszFilePath);
        }
    }

    /// <summary>null = fișierul nu e în niciun catalog pentru algoritmul dat.</summary>
    private static uint? VerifyCatalog(string path, string hashAlg, out string? catalogFile)
    {
        catalogFile = null;
        if (!CryptCATAdminAcquireContext2(out var admin, IntPtr.Zero, hashAlg, IntPtr.Zero, 0)) return null;
        IntPtr catInfo = IntPtr.Zero;
        try
        {
            using var fs = File.OpenRead(path);
            uint size = 0;
            CryptCATAdminCalcHashFromFileHandle2(admin, fs.SafeFileHandle.DangerousGetHandle(), ref size, null, 0);
            if (size == 0) return null;
            var hash = new byte[size];
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, fs.SafeFileHandle.DangerousGetHandle(), ref size, hash, 0)) return null;
            catInfo = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, IntPtr.Zero);
            if (catInfo == IntPtr.Zero) return null;

            var info = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
            if (!CryptCATCatalogInfoFromContext(catInfo, ref info, 0)) return null;
            catalogFile = info.wszCatalogFile;

            var memberTag = Convert.ToHexString(hash);
            var cat = new WINTRUST_CATALOG_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                pcwszCatalogFilePath = Marshal.StringToHGlobalUni(info.wszCatalogFile),
                pcwszMemberTag = Marshal.StringToHGlobalUni(memberTag),
                pcwszMemberFilePath = Marshal.StringToHGlobalUni(path),
                hCatAdmin = admin
            };
            var pHash = Marshal.AllocHGlobal(hash.Length);
            Marshal.Copy(hash, 0, pHash, hash.Length);
            cat.pbCalculatedFileHash = pHash;
            cat.cbCalculatedFileHash = (uint)hash.Length;
            var pCat = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
            try
            {
                Marshal.StructureToPtr(cat, pCat, false);
                return Run(WTD_CHOICE_CATALOG, pCat);
            }
            finally
            {
                Marshal.FreeHGlobal(pCat);
                Marshal.FreeHGlobal(pHash);
                Marshal.FreeHGlobal(cat.pcwszCatalogFilePath);
                Marshal.FreeHGlobal(cat.pcwszMemberTag);
                Marshal.FreeHGlobal(cat.pcwszMemberFilePath);
            }
        }
        catch { return null; }
        finally
        {
            if (catInfo != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(admin, catInfo, 0);
            CryptCATAdminReleaseContext(admin, 0);
        }
    }

    private static uint Run(uint choice, IntPtr union)
    {
        var data = new WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
            dwUIChoice = WTD_UI_NONE,
            fdwRevocationChecks = WTD_REVOKE_NONE,
            dwUnionChoice = choice,
            pUnion = union,
            dwStateAction = WTD_STATEACTION_VERIFY,
            dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
        };
        var action = GenericVerifyV2;
        var rc = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(new IntPtr(-1), ref action, ref data);
        return unchecked((uint)rc);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public IntPtr pcwszCatalogFilePath;
        public IntPtr pcwszMemberTag;
        public IntPtr pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pUnion;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr hCatAdmin, IntPtr pgSubsystem, string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, IntPtr hFile, ref uint pcbHash, byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);
}

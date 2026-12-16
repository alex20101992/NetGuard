using System.Collections.Concurrent;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Options;

namespace NetGuard.Agent.Enforcement.Dns;

/// <summary>
/// Autoritate de certificare locală, doar pentru pagina de blocare pe HTTPS.
/// Fără ea, un site HTTPS blocat ar afișa doar o eroare de conexiune: browserul cere un certificat valid
/// pentru numele site-ului, iar agentul îl poate emite numai cu o rădăcină în care stația are încredere.
///
/// Măsuri de siguranță:
///  • CA-ul e generat pe fiecare stație (nu există o cheie comună care, scursă, să afecteze toate stațiile);
///  • cheia privată e criptată cu DPAPI (mașină) în directorul de date, accesibil doar SYSTEM/Administratori;
///  • CA-ul are pathLen 0 și EKU doar „server authentication” (nu poate semna cod, e-mail sau alte CA-uri);
///  • se emit certificate doar pentru numele blocate în acel moment, valabile 30 de zile, ținute în memorie;
///  • la dezinstalare (--cleanup) rădăcina e scoasă din magazinul de certificate și cheia e ștearsă.
/// </summary>
public sealed class BlockPageCa(IOptions<AgentOptions> options, ILogger<BlockPageCa> log)
{
    public const string SubjectPrefix = "CN=NetGuard Block Page CA";
    private const string FileName = "blockpage-ca.dpapi";
    private static readonly byte[] Entropy = "NetGuard.BlockPageCa.v1"u8.ToArray();
    private readonly Lock _lock = new();
    private X509Certificate2? _ca;
    private readonly ConcurrentDictionary<string, (SslStreamCertificateContext Ctx, X509Certificate2 Cert, DateTime Expires)> _leafs = new(StringComparer.Ordinal);

    public X509Certificate2? Certificate => _ca;

    /// <summary>Încarcă sau creează CA-ul și îl instalează ca rădăcină de încredere. Întoarce eroarea sau null.</summary>
    public string? Ensure()
    {
        lock (_lock)
        {
            try
            {
                _ca ??= Load() ?? Create();
                Install(_ca);
                return null;
            }
            catch (Exception ex)
            {
                log.LogWarning(ex, "Pagina de blocare: CA-ul local nu a putut fi pregătit");
                return "Pagina de blocare HTTPS indisponibilă: " + ex.Message;
            }
        }
    }

    /// <summary>Contextul TLS pentru un nume (certificat emis la cerere, păstrat în memorie).</summary>
    public SslStreamCertificateContext? ContextFor(string host)
    {
        var ca = _ca;
        if (ca is null) return null;
        if (_leafs.TryGetValue(host, out var e) && e.Expires > DateTime.UtcNow.AddDays(1)) return e.Ctx;
        if (_leafs.Count > 2000) Evict();

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={Sanitize(host)}", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(host);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false));
        var notBefore = DateTimeOffset.UtcNow.AddDays(-1);
        var notAfter = DateTimeOffset.UtcNow.AddDays(30);
        using var issued = req.Create(ca, notBefore, notAfter, RandomNumberGenerator.GetBytes(16));
        using var withKey = issued.CopyWithPrivateKey(key);
        // SChannel nu folosește chei efemere: trecem certificatul prin PKCS#12
        var leaf = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null);
        var ctx = SslStreamCertificateContext.Create(leaf, [ca], offline: true);
        if (_leafs.TryGetValue(host, out var old)) old.Cert.Dispose();
        _leafs[host] = (ctx, leaf, notAfter.UtcDateTime);
        return ctx;
    }

    public const string LeafFriendlyName = "NetGuard Block Page";

    /// <summary>
    /// Pentru modul http.sys: certificat RSA pentru nume, cu cheia persistată în LocalMachine\My
    /// (http.sys o folosește din contextul sistemului). Eliminat de agent la oprire și la dezinstalare.
    /// </summary>
    public X509Certificate2 IssueToMachineStore(string host)
    {
        var cert = IssueRsa(host);
        cert.FriendlyName = LeafFriendlyName;
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        store.Add(cert);
        return cert;
    }

    /// <summary>
    /// Certificat RSA pentru nume, semnat de CA-ul (ECDSA) local. Cheile diferă ca algoritm, deci semnăm explicit
    /// cu un X509SignatureGenerator ECDSA (CertificateRequest.Create(issuerCertificate) cere același algoritm).
    /// </summary>
    internal X509Certificate2 IssueRsa(string host, X509KeyStorageFlags flags = X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet)
    {
        var ca = _ca ?? throw new InvalidOperationException("CA-ul local nu e pregătit");
        using var caKey = ca.GetECDsaPrivateKey() ?? throw new InvalidOperationException("CA-ul local nu are cheie ECDSA");
        using var key = RSA.Create(2048);
        var req = new CertificateRequest($"CN={Sanitize(host)}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(host);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(ca, true, false));
        using var issued = req.Create(ca.SubjectName, X509SignatureGenerator.CreateForECDsa(caKey),
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), RandomNumberGenerator.GetBytes(16));
        using var withKey = issued.CopyWithPrivateKey(key);
        return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pkcs12), null, flags);
    }

    public static void RemoveFromMachineStore(string thumbprint)
    {
        try
        {
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);
            foreach (var c in store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, false)) DeleteWithKey(store, c);
        }
        catch { /* deja eliminat */ }
    }

    /// <summary>Toate certificatele paginii de blocare din LocalMachine\My (emise de un CA NetGuard).</summary>
    public static void RemoveAllFromMachineStore()
    {
        try
        {
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);
            foreach (var c in store.Certificates)
                if (c.Issuer.StartsWith(SubjectPrefix, StringComparison.Ordinal) || c.FriendlyName == LeafFriendlyName) DeleteWithKey(store, c);
        }
        catch { /* fără drepturi: nimic de făcut */ }
    }

    private static void DeleteWithKey(X509Store store, X509Certificate2 c)
    {
        store.Remove(c);
        try
        {
            // Ștergem și fișierul cheii private persistate
            if (c.GetRSAPrivateKey() is RSACng rsa) rsa.Key.Delete();
        }
        catch { /* cheia poate lipsi */ }
    }

    /// <summary>Golește cache-ul; Dispose șterge și fișierul temporar al cheii private.</summary>
    private void Evict()
    {
        foreach (var key in _leafs.Keys.ToList())
            if (_leafs.TryRemove(key, out var e)) e.Cert.Dispose();
    }

    private static string Sanitize(string host) => new(host.Where(c => char.IsLetterOrDigit(c) || c is '.' or '-').ToArray());

    private string FilePath => Path.Combine(options.Value.ResolvedDataDirectory, FileName);

    private X509Certificate2? Load()
    {
        if (!File.Exists(FilePath)) return null;
        try
        {
            var pfx = ProtectedData.Unprotect(File.ReadAllBytes(FilePath), Entropy, DataProtectionScope.LocalMachine);
            var cert = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.Exportable);
            if (cert.HasPrivateKey && cert.NotAfter > DateTime.Now.AddDays(60)) return cert;
            cert.Dispose();
        }
        catch (Exception ex) { log.LogWarning("Pagina de blocare: CA-ul salvat nu poate fi citit ({Message}); generez altul", ex.Message); }
        return null;
    }

    private X509Certificate2 Create()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"{SubjectPrefix} ({Sanitize(Environment.MachineName)}), O=NetGuard", key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        using var cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
        var pfx = cert.Export(X509ContentType.Pkcs12);
        Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
        File.WriteAllBytes(FilePath, ProtectedData.Protect(pfx, Entropy, DataProtectionScope.LocalMachine));
        log.LogInformation("Pagina de blocare: CA local generat ({Subject})", cert.Subject);
        return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.Exportable);
    }

    private void Install(X509Certificate2 ca)
    {
        using var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        var present = false;
        foreach (var c in store.Certificates)
        {
            if (!c.Subject.StartsWith(SubjectPrefix, StringComparison.Ordinal)) continue;
            if (c.Thumbprint == ca.Thumbprint) { present = true; continue; }
            store.Remove(c); // CA vechi (regenerat)
        }
        if (present) return;
        using var publicOnly = X509CertificateLoader.LoadCertificate(ca.RawData);
        store.Add(publicOnly);
        log.LogInformation("Pagina de blocare: CA-ul local a fost adăugat în rădăcinile de încredere ale stației");
    }

    /// <summary>Dezinstalare: scoate rădăcina din magazin și șterge cheia.</summary>
    public static void Remove(string dataDirectory)
    {
        // Modul http.sys: legăturile SNI și certificatele din LocalMachine\My
        try { foreach (var (h, port) in Native.HttpSysSni.List()) Native.HttpSysSni.Unbind(h, port); }
        catch { /* http.sys indisponibil */ }
        RemoveAllFromMachineStore();
        using (var store = new X509Store(StoreName.Root, StoreLocation.LocalMachine))
        {
            store.Open(OpenFlags.ReadWrite);
            foreach (var c in store.Certificates)
                if (c.Subject.StartsWith(SubjectPrefix, StringComparison.Ordinal)) store.Remove(c);
        }
        var file = Path.Combine(dataDirectory, FileName);
        if (File.Exists(file)) File.Delete(file);
    }
}

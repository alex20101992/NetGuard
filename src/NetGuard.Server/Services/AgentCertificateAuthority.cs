using System.Net;
using System.Net.NetworkInformation;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;

namespace NetGuard.Server.Services;

/// <summary>
/// CA internă NetGuard pentru mTLS:
///  • emite certificatul de client al fiecărui agent (CN = ID-ul agentului) pe baza unui CSR – cheia
///    privată a agentului nu părăsește niciodată stația;
///  • emite certificatul HTTPS al serverului (dacă nu e configurat unul propriu în Kestrel).
/// Cheia CA e păstrată în keys/agent-ca.key, criptată cu ASP.NET Data Protection (DPAPI pe Windows).
/// Agenții fixează (pin) această CA la înrolare, deci un certificat emis de altă CA e respins.
/// </summary>
public sealed class AgentCertificateAuthority
{
    private const int ClientValidityDays = 365;
    private readonly ILogger<AgentCertificateAuthority> _log;
    private readonly X509Certificate2 _ca;
    private readonly ECDsa _caKey;
    private readonly string _dir;
    private readonly IDataProtector _protector;

    public AgentCertificateAuthority(IWebHostEnvironment env, IDataProtectionProvider dp, ILogger<AgentCertificateAuthority> log)
    {
        _log = log;
        _dir = Path.Combine(env.ContentRootPath, "keys");
        Directory.CreateDirectory(_dir);
        var protector = _protector = dp.CreateProtector("NetGuard.AgentCa.v1");
        var certPath = Path.Combine(_dir, "agent-ca.crt");
        var keyPath = Path.Combine(_dir, "agent-ca.key");

        if (File.Exists(certPath) && File.Exists(keyPath))
        {
            _ca = X509CertificateLoader.LoadCertificate(File.ReadAllBytes(certPath));
            _caKey = ECDsa.Create();
            _caKey.ImportPkcs8PrivateKey(protector.Unprotect(File.ReadAllBytes(keyPath)), out _);
        }
        else
        {
            _caKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var req = new CertificateRequest($"CN=NetGuard Agent CA, O=NetGuard, OU={Environment.MachineName}", _caKey, HashAlgorithmName.SHA256);
            req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
            req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
            _ca = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
            File.WriteAllBytes(certPath, _ca.RawData);
            File.WriteAllBytes(keyPath, protector.Protect(_caKey.ExportPkcs8PrivateKey()));
            log.LogInformation("CA internă NetGuard creată (SHA-256 {Thumb})", CaSha256);
        }
    }

    public X509Certificate2 CaCertificate => _ca;
    public string CaBase64 => Convert.ToBase64String(_ca.RawData);
    /// <summary>Amprenta SHA-256 a CA – se configurează pe agenți (ServerCaSha256) pentru înrolarea prin HTTPS.</summary>
    public string CaSha256 => Convert.ToHexString(SHA256.HashData(_ca.RawData));

    /// <summary>Semnează CSR-ul unui agent. Subiectul e impus de server (CN = agentId), nu preluat din CSR.</summary>
    public X509Certificate2 IssueClientCertificate(Guid agentId, string csrBase64)
    {
        var csr = CertificateRequest.LoadSigningRequest(Convert.FromBase64String(csrBase64), HashAlgorithmName.SHA256,
            CertificateRequestLoadOptions.Default, RSASignaturePadding.Pss);
        // Acceptăm doar chei EC P-256/P-384 sau RSA ≥ 2048
        var alg = csr.PublicKey.Oid.Value;
        if (alg == "1.2.840.10045.2.1")
        {
            using var ec = csr.PublicKey.GetECDsaPublicKey()!;
            if (ec.KeySize < 256) throw new CryptographicException("Cheie EC prea slabă");
        }
        else if (alg == "1.2.840.113549.1.1.1")
        {
            using var rsa = csr.PublicKey.GetRSAPublicKey()!;
            if (rsa.KeySize < 2048) throw new CryptographicException("Cheie RSA prea slabă");
        }
        else throw new CryptographicException("Tip de cheie neacceptat");

        var req = new CertificateRequest(new X500DistinguishedName($"CN={agentId}, O=NetGuard Agent"), csr.PublicKey, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.2")], false)); // clientAuth
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri($"urn:netguard:agent:{agentId}"));
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_ca, true, false));

        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-10);
        var notAfter = DateTimeOffset.UtcNow.AddDays(ClientValidityDays);
        return req.Create(_ca.SubjectName, X509SignatureGenerator.CreateForECDsa(_caKey), notBefore, notAfter, serial);
    }

    /// <summary>
    /// Verifică un certificat de client: emis de CA noastră, valid acum, cu EKU clientAuth.
    /// Întoarce ID-ul agentului din CN sau null.
    /// </summary>
    public Guid? ValidateClientCertificate(X509Certificate2 cert)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(_ca);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck; // revocarea = ștergerea amprentei din baza de date
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.2"));
        if (!chain.Build(cert)) return null;
        if (chain.ChainElements[^1].Certificate.Thumbprint != _ca.Thumbprint) return null;
        var cn = cert.GetNameInfo(X509NameType.SimpleName, false);
        return Guid.TryParse(cn, out var id) ? id : null;
    }

    /// <summary>Certificatul HTTPS al serverului (emis de CA internă), regenerat când expiră sau se schimbă numele.</summary>
    public X509Certificate2 GetServerCertificate(IEnumerable<string> extraNames)
    {
        var names = new SortedSet<string>(StringComparer.OrdinalIgnoreCase) { "localhost", Environment.MachineName };
        try
        {
            var fqdn = Dns.GetHostEntry("").HostName;
            if (!string.IsNullOrWhiteSpace(fqdn)) names.Add(fqdn);
        }
        catch { /* fără DNS */ }
        var ips = new SortedSet<string> { "127.0.0.1", "::1" };
        // Nume sau adrese IP suplimentare (ex. IP-ul real al gazdei când serverul rulează în Docker)
        foreach (var n in extraNames.Select(n => n?.Trim()).Where(n => !string.IsNullOrWhiteSpace(n)))
            if (IPAddress.TryParse(n, out var extraIp)) ips.Add(extraIp.ToString()); else names.Add(n!);
        try
        {
            foreach (var a in NetworkInterface.GetAllNetworkInterfaces()
                         .Where(n => n.OperationalStatus == OperationalStatus.Up)
                         .SelectMany(n => n.GetIPProperties().UnicastAddresses).Select(u => u.Address)
                         .Where(a => !a.IsIPv6LinkLocal))
                ips.Add(a.ToString());
        }
        catch { /* best effort */ }

        var signature = string.Join(",", names) + "|" + string.Join(",", ips);
        var pfxPath = Path.Combine(_dir, "server-tls.pfx");
        var sigPath = Path.Combine(_dir, "server-tls.names");
        if (File.Exists(pfxPath) && File.Exists(sigPath) && File.ReadAllText(sigPath) == signature)
        {
            try
            {
                var existing = X509CertificateLoader.LoadPkcs12(_protector.Unprotect(File.ReadAllBytes(pfxPath)), null, X509KeyStorageFlags.Exportable);
                if (existing.NotAfter > DateTime.UtcNow.AddDays(30)) return existing;
            }
            catch (CryptographicException) { /* cheile Data Protection s-au schimbat: reemitem */ }
        }

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest($"CN={Environment.MachineName}, O=NetGuard Server", key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var n in names) san.AddDnsName(n);
        foreach (var ip in ips) if (IPAddress.TryParse(ip, out var a)) san.AddIpAddress(a);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false)); // serverAuth
        req.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_ca, true, false));
        var serial = RandomNumberGenerator.GetBytes(16);
        serial[0] &= 0x7F;
        using var issued = req.Create(_ca.SubjectName, X509SignatureGenerator.CreateForECDsa(_caKey),
            DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(397), serial);
        using var withKey = issued.CopyWithPrivateKey(key);
        var pfx = withKey.Export(X509ContentType.Pkcs12);
        File.WriteAllBytes(pfxPath, _protector.Protect(pfx));
        File.WriteAllText(sigPath, signature);
        _log.LogInformation("Certificat HTTPS al serverului emis de CA internă pentru: {Names}", signature);
        // Re-import: pe Windows, SChannel nu poate folosi chei efemere pentru TLS
        return X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.Exportable);
    }
}

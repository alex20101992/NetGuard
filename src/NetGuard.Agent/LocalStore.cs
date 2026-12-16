using System.Reflection;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Extensions.Options;
using NetGuard.Agent.Monitoring;
using NetGuard.Shared;

namespace NetGuard.Agent;

/// <param name="PolicySigningKey">Cheia publică a serverului (TOFU la înrolare) pentru verificarea politicilor.</param>
/// <param name="CaCertificate">CA internă NetGuard (DER, base64), fixată la înrolarea prin HTTPS.</param>
public sealed record AgentIdentity(Guid AgentId, string AgentKey, string? PolicySigningKey, string? CaCertificate = null);

public static class AgentInfo
{
    public static string Version { get; } =
        Assembly.GetExecutingAssembly().GetName().Version?.ToString(3) ?? "0.1.0";
}

/// <summary>
/// Persistă identitatea agentului și ultima politică în %ProgramData%\NetGuard.
/// Directorul e restricționat la SYSTEM și Administrators (utilizatorul obișnuit nu poate citi cheia).
/// Certificatul de client mTLS (cu cheia privată) e păstrat ca PKCS#12 criptat cu DPAPI (LocalMachine).
/// </summary>
public sealed class LocalStore
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { WriteIndented = true };
    private readonly string _dir;
    private readonly ILogger<LocalStore> _log;

    public LocalStore(IOptions<AgentOptions> options, ILogger<LocalStore> log)
    {
        _dir = options.Value.ResolvedDataDirectory;
        _log = log;
        Directory.CreateDirectory(_dir);
        Harden();
    }

    private string IdentityPath => Path.Combine(_dir, "identity.json");
    private string PolicyPath => Path.Combine(_dir, "policy.json");
    private string ClientCertPath => Path.Combine(_dir, "client-cert.dpapi");

    public void SaveClientCertificate(X509Certificate2 withKey)
    {
        var pfx = withKey.Export(X509ContentType.Pkcs12);
        var tmp = ClientCertPath + ".tmp";
        File.WriteAllBytes(tmp, ProtectedData.Protect(pfx, null, DataProtectionScope.LocalMachine));
        File.Move(tmp, ClientCertPath, overwrite: true);
        CryptographicOperations.ZeroMemory(pfx);
    }

    public X509Certificate2? LoadClientCertificate()
    {
        try
        {
            if (!File.Exists(ClientCertPath)) return null;
            var pfx = ProtectedData.Unprotect(File.ReadAllBytes(ClientCertPath), null, DataProtectionScope.LocalMachine);
            // SChannel nu acceptă chei efemere pentru autentificarea TLS: cheia e importată (ne-persistent) în magazin
            var flags = DnsMonitor.IsAdministrator() ? X509KeyStorageFlags.MachineKeySet : X509KeyStorageFlags.UserKeySet;
            return X509CertificateLoader.LoadPkcs12(pfx, null, flags);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Certificatul de client nu a putut fi încărcat");
            return null;
        }
    }

    public void DeleteClientCertificate() { try { File.Delete(ClientCertPath); } catch { } }

    public AgentIdentity? LoadIdentity() => Read<AgentIdentity>(IdentityPath);
    public void SaveIdentity(AgentIdentity id) => Write(IdentityPath, id);
    public void DeleteIdentity() { try { File.Delete(IdentityPath); } catch { } DeleteClientCertificate(); }

    /// <summary>Politica e păstrată semnată: la încărcare e re-verificată (o modificare locală e detectată).</summary>
    public SignedPolicy? LoadPolicy() => Read<SignedPolicy>(PolicyPath);
    public void SavePolicy(SignedPolicy p) => Write(PolicyPath, p);

    private T? Read<T>(string path)
    {
        try { return File.Exists(path) ? JsonSerializer.Deserialize<T>(File.ReadAllText(path), Json) : default; }
        catch (Exception ex) { _log.LogWarning(ex, "Fișier local corupt: {Path}", path); return default; }
    }

    private void Write<T>(string path, T value)
    {
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(value, Json));
        File.Move(tmp, path, overwrite: true);
    }

    private void Harden()
    {
        if (!DnsMonitor.IsAdministrator()) return;
        try
        {
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
            {
                sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null),
                    FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
            }
            new DirectoryInfo(_dir).SetAccessControl(sec);
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Nu am putut restricționa permisiunile pe {Dir}", _dir);
        }
    }
}

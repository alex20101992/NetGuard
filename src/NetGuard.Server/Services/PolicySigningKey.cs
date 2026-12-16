using System.Security.Cryptography;
using NetGuard.Shared;

namespace NetGuard.Server.Services;

/// <summary>
/// Cheia ECDSA P-256 cu care serverul semnează politicile. Generată la prima pornire și păstrată
/// în fișier PEM (PKCS#8). Cheia publică e transmisă agenților la înrolare.
/// IMPORTANT: fișierul trebuie protejat (permisiuni restrictive, backup securizat). Pierderea lui
/// impune reînrolarea agenților; scurgerea lui permite semnarea de politici false.
/// </summary>
public sealed class PolicySigningKey : IDisposable
{
    private readonly ECDsa _key;
    public string PublicKey { get; }

    public PolicySigningKey(IConfiguration config, IWebHostEnvironment env, ILogger<PolicySigningKey> log)
    {
        var path = config.GetValue("NetGuard:SigningKeyPath", "keys/policy-signing.pem")!;
        if (!Path.IsPathRooted(path)) path = Path.Combine(env.ContentRootPath, path);

        _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        if (File.Exists(path))
        {
            _key.ImportFromPem(File.ReadAllText(path));
        }
        else
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, _key.ExportPkcs8PrivateKeyPem());
            if (!OperatingSystem.IsWindows())
                File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            log.LogWarning("Cheie nouă de semnare a politicilor generată: {Path}. Fă-i backup securizat!", path);
        }
        PublicKey = PolicySigner.ExportPublicKey(_key);
    }

    public SignedPolicy Sign(AgentPolicy policy) => PolicySigner.Sign(policy, _key);
    public SignedPolicy Sign(AgentCommand command) => PolicySigner.SignCommand(command, _key);

    public void Dispose() => _key.Dispose();
}

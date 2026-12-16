using System.Security.Cryptography;
using System.Text.Json;

namespace NetGuard.Shared;

/// <summary>
/// Semnarea politicilor cu ECDSA P-256 / SHA-256. Serverul semnează cu cheia privată; agentul
/// verifică cu cheia publică primită la înrolare. Astfel, un atacator care interceptează sau
/// modifică traficul (sau fișierul local policy.json) nu poate injecta ori elimina reguli.
/// </summary>
public static class PolicySigner
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public static SignedPolicy Sign(AgentPolicy policy, ECDsa privateKey)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(policy, Json);
        var signature = privateKey.SignData(payload, HashAlgorithmName.SHA256);
        return new SignedPolicy(Convert.ToBase64String(payload), Convert.ToBase64String(signature));
    }

    public static AgentPolicy? Verify(SignedPolicy signed, string publicKeySpki, out string error)
    {
        error = "";
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKeySpki), out _);
            var payload = Convert.FromBase64String(signed.Payload);
            var signature = Convert.FromBase64String(signed.Signature);
            if (!key.VerifyData(payload, signature, HashAlgorithmName.SHA256))
            {
                error = "Semnătura politicii este INVALIDĂ – politica a fost respinsă (posibilă manipulare).";
                return null;
            }
            return JsonSerializer.Deserialize<AgentPolicy>(payload, Json);
        }
        catch (Exception ex)
        {
            error = "Politică semnată ilizibilă: " + ex.Message;
            return null;
        }
    }

    public static SignedPolicy SignCommand(AgentCommand command, ECDsa privateKey)
    {
        var payload = JsonSerializer.SerializeToUtf8Bytes(command, Json);
        return new SignedPolicy(Convert.ToBase64String(payload), Convert.ToBase64String(privateKey.SignData(payload, HashAlgorithmName.SHA256)));
    }

    /// <summary>Verifică semnătura unei comenzi (aceeași cheie ca politicile).</summary>
    public static AgentCommand? VerifyCommand(SignedPolicy signed, string publicKeySpki, out string error)
    {
        error = "";
        try
        {
            using var key = ECDsa.Create();
            key.ImportSubjectPublicKeyInfo(Convert.FromBase64String(publicKeySpki), out _);
            var payload = Convert.FromBase64String(signed.Payload);
            if (!key.VerifyData(payload, Convert.FromBase64String(signed.Signature), HashAlgorithmName.SHA256))
            {
                error = "Semnătura comenzii este INVALIDĂ – comanda a fost respinsă.";
                return null;
            }
            return JsonSerializer.Deserialize<AgentCommand>(payload, Json);
        }
        catch (Exception ex)
        {
            error = "Comandă semnată ilizibilă: " + ex.Message;
            return null;
        }
    }

    public static string ExportPublicKey(ECDsa key) => Convert.ToBase64String(key.ExportSubjectPublicKeyInfo());
}

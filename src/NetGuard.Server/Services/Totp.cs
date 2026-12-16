using System.Security.Cryptography;
using System.Text;

namespace NetGuard.Server.Services;

/// <summary>
/// TOTP (RFC 6238): HMAC-SHA1, pas de 30s, 6 cifre – compatibil cu Google Authenticator,
/// Microsoft Authenticator, Authy, Bitwarden etc. Acceptă ±1 pas (decalaj de ceas).
/// </summary>
public static class Totp
{
    private const int Step = 30;
    private const int Digits = 6;

    public static string NewSecret() => Base32Encode(RandomNumberGenerator.GetBytes(20));

    public static string ProvisioningUri(string issuer, string account, string secret) =>
        $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(account)}" +
        $"?secret={secret}&issuer={Uri.EscapeDataString(issuer)}&algorithm=SHA1&digits={Digits}&period={Step}";

    /// <summary>Verifică un cod; returnează pasul folosit (pentru protecția anti-replay) sau null.</summary>
    public static long? Verify(string secret, string? code, long lastUsedStep)
    {
        code = code?.Replace(" ", "").Trim();
        if (code is null || code.Length != Digits || !code.All(char.IsDigit)) return null;
        var key = Base32Decode(secret);
        var current = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / Step;
        for (var offset = -1; offset <= 1; offset++)
        {
            var step = current + offset;
            if (step <= lastUsedStep) continue; // un cod nu poate fi folosit de două ori
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Compute(key, step)), Encoding.ASCII.GetBytes(code)))
                return step;
        }
        return null;
    }

    private static string Compute(byte[] key, long step)
    {
        Span<byte> counter = stackalloc byte[8];
        for (var i = 7; i >= 0; i--) { counter[i] = (byte)(step & 0xFF); step >>= 8; }
        var hash = HMACSHA1.HashData(key, counter);
        var offset = hash[^1] & 0x0F;
        var binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        return (binary % (int)Math.Pow(10, Digits)).ToString().PadLeft(Digits, '0');
    }

    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    private static string Base32Encode(byte[] data)
    {
        var sb = new StringBuilder();
        int buffer = 0, bits = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                sb.Append(Alphabet[(buffer >> (bits - 5)) & 31]);
                bits -= 5;
            }
        }
        if (bits > 0) sb.Append(Alphabet[(buffer << (5 - bits)) & 31]);
        return sb.ToString();
    }

    private static byte[] Base32Decode(string s)
    {
        s = s.TrimEnd('=').ToUpperInvariant();
        var output = new List<byte>();
        int buffer = 0, bits = 0;
        foreach (var c in s)
        {
            var v = Alphabet.IndexOf(c);
            if (v < 0) continue;
            buffer = (buffer << 5) | v;
            bits += 5;
            if (bits >= 8)
            {
                output.Add((byte)((buffer >> (bits - 8)) & 0xFF));
                bits -= 8;
            }
        }
        return output.ToArray();
    }

    /// <summary>Doar pentru teste: codul curent.</summary>
    internal static string CurrentCode(string secret) =>
        Compute(Base32Decode(secret), DateTimeOffset.UtcNow.ToUnixTimeSeconds() / Step);
}

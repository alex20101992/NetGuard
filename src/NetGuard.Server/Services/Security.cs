using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace NetGuard.Server.Services;

public static class Secrets
{
    public static string NewToken(int bytes = 32) =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(bytes))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static string Sha256(string value) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));

    public static bool FixedTimeEquals(string a, string b) =>
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
}

/// <summary>PBKDF2-SHA256, 210 000 iterații (recomandare OWASP 2023+).</summary>
public static class PasswordHasher
{
    private const int Iterations = 210_000;

    public static string Hash(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, 32);
        return $"pbkdf2-sha256${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    public static bool Verify(string password, string stored)
    {
        var parts = stored.Split('$');
        if (parts.Length != 4 || parts[0] != "pbkdf2-sha256") return false;
        var iterations = int.Parse(parts[1]);
        var salt = Convert.FromBase64String(parts[2]);
        var expected = Convert.FromBase64String(parts[3]);
        var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations, HashAlgorithmName.SHA256, expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }
}

/// <summary>Blocare temporară după încercări eșuate de autentificare (anti brute-force).</summary>
public class LoginThrottle
{
    private readonly ConcurrentDictionary<string, (int Fails, DateTime Until)> _state = new();
    private const int MaxFails = 5;
    private static readonly TimeSpan LockTime = TimeSpan.FromMinutes(5);

    public bool IsLocked(string key) =>
        _state.TryGetValue(key, out var s) && s.Fails >= MaxFails && s.Until > DateTime.UtcNow;

    public void Fail(string key) => _state.AddOrUpdate(key,
        _ => (1, DateTime.UtcNow.Add(LockTime)),
        (_, s) => (s.Until < DateTime.UtcNow ? 1 : s.Fails + 1, DateTime.UtcNow.Add(LockTime)));

    public void Success(string key) => _state.TryRemove(key, out _);
}

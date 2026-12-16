using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Options;
using NetGuard.Shared;

namespace NetGuard.Agent.Enforcement.Dns;

/// <summary>
/// Listele de domenii ale categoriilor blocate. Sunt descărcate de la server, dar acceptate doar dacă
/// hash-ul SHA-256 coincide cu cel din politica semnată (o listă modificată pe drum sau pe disc e respinsă).
/// Păstrate pe disc pentru funcționare offline.
/// </summary>
public sealed class CategoryStore(IOptions<AgentOptions> options, ServerClient server, ILogger<CategoryStore> log)
{
    private readonly string _dir = Path.Combine(options.Value.ResolvedDataDirectory, "categories");
    private readonly Dictionary<string, (string Sha, HashSet<string> Set)> _loaded = new(StringComparer.Ordinal);
    private readonly Lock _lock = new();

    public string? LastError { get; private set; }

    /// <summary>Se asigură că toate listele din politică sunt încărcate (din cache sau de la server).</summary>
    public async Task SyncAsync(AgentPolicy policy, bool allowDownload, CancellationToken ct)
    {
        var errors = new List<string>();
        Directory.CreateDirectory(_dir);
        foreach (var info in policy.Categories)
        {
            lock (_lock)
                if (_loaded.TryGetValue(info.Id, out var cur) && cur.Sha == info.Sha256) continue;

            var path = Path.Combine(_dir, Safe(info.Id) + ".txt");
            byte[]? bytes = File.Exists(path) ? await File.ReadAllBytesAsync(path, ct) : null;
            if (bytes is null || Sha(bytes) != info.Sha256)
            {
                bytes = null;
                if (allowDownload)
                {
                    try
                    {
                        var downloaded = await server.GetCategoryAsync(info.Id, ct);
                        if (Sha(downloaded) == info.Sha256)
                        {
                            await File.WriteAllBytesAsync(path, downloaded, ct);
                            bytes = downloaded;
                            log.LogInformation("Categoria {Id} descărcată: {Count} domenii (hash verificat)", info.Id, info.Count);
                        }
                        else errors.Add($"Categoria {info.Id}: hash diferit de cel din politica semnată – respinsă");
                    }
                    catch (Exception ex) when (!ct.IsCancellationRequested)
                    {
                        errors.Add($"Categoria {info.Id}: descărcare eșuată ({ex.Message})");
                    }
                }
                else errors.Add($"Categoria {info.Id}: lista lipsește local");
            }
            if (bytes is null) continue;

            var set = Encoding.UTF8.GetString(bytes)
                .Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .ToHashSet(StringComparer.Ordinal);
            lock (_lock) _loaded[info.Id] = (info.Sha256, set);
        }
        LastError = errors.Count == 0 ? null : string.Join(" | ", errors);
        if (LastError is not null) log.LogWarning("{Error}", LastError);
    }

    public HashSet<string>? Get(string id)
    {
        lock (_lock) return _loaded.TryGetValue(id, out var v) ? v.Set : null;
    }

    private static string Sha(byte[] b) => Convert.ToHexString(SHA256.HashData(b));
    private static string Safe(string id) => new(id.Where(c => char.IsAsciiLetterOrDigit(c) || c == '-').ToArray());
}

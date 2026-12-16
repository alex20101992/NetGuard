using System.Text;
using NetGuard.Agent.Native;

namespace NetGuard.Agent.Enforcement;

/// <summary>
/// Blocarea domeniilor prin fișierul hosts: domeniile blocate sunt redirecționate către 0.0.0.0 / ::.
/// NetGuard scrie doar între marcajele proprii; restul fișierului rămâne neatins.
/// Limitare: hosts nu suportă wildcard – subdomeniile sunt adăugate dinamic pe măsură ce
/// apar în interogările DNS (vezi PolicyEnforcer). Faza 2: resolver DNS local (sinkhole).
/// </summary>
public sealed class HostsFile(ILogger<HostsFile> log)
{
    // Doar ASCII: fișierul hosts e citit de unelte cu encodări diferite
    private const string Begin = "# >>> NetGuard BEGIN - administrat automat, nu edita";
    private const string BeginPrefix = "# >>> NetGuard BEGIN";
    private const string End = "# <<< NetGuard END";

    private static string HostsPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.System), "drivers", "etc", "hosts");

    /// <summary>Scrie secțiunea NetGuard. Returnează true dacă fișierul s-a schimbat.</summary>
    public bool Apply(IReadOnlyCollection<string> domains)
    {
        var path = HostsPath;
        var original = File.Exists(path) ? File.ReadAllText(path) : "";
        var lines = original.Replace("\r\n", "\n").Split('\n').ToList();

        // Eliminăm secțiunea veche
        var start = lines.FindIndex(l => l.TrimStart().StartsWith(BeginPrefix, StringComparison.Ordinal));
        var end = lines.FindIndex(l => l.Trim() == End);
        if (start >= 0 && end >= start) lines.RemoveRange(start, end - start + 1);
        while (lines.Count > 0 && lines[^1].Trim().Length == 0) lines.RemoveAt(lines.Count - 1);

        var sb = new StringBuilder(string.Join("\r\n", lines));
        if (domains.Count > 0)
        {
            sb.Append("\r\n\r\n").Append(Begin).Append("\r\n");
            foreach (var d in domains.OrderBy(x => x, StringComparer.Ordinal))
            {
                sb.Append("0.0.0.0 ").Append(d).Append("\r\n");
                sb.Append(":: ").Append(d).Append("\r\n");
            }
            sb.Append(End);
        }
        sb.Append("\r\n");

        var updated = sb.ToString();
        if (updated == original) return false;

        // Scriere atomică: fișier temporar + înlocuire
        var tmp = path + ".netguard.tmp";
        File.WriteAllText(tmp, updated, new UTF8Encoding(false));
        File.Move(tmp, path, overwrite: true);
        NativeMethods.FlushDnsCache();
        log.LogInformation("Fișierul hosts actualizat: {Count} domenii blocate", domains.Count);
        return true;
    }
}

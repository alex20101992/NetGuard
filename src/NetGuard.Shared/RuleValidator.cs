using System.Net;
using System.Text.RegularExpressions;

namespace NetGuard.Shared;

/// <summary>
/// Validare și normalizare a valorilor regulilor. Folosită atât de server (la creare),
/// cât și de agent (înainte de aplicare) – apărare în adâncime: valorile ajung în
/// reguli de firewall și în fișierul hosts, deci nu acceptăm nimic nevalidat.
/// </summary>
public static partial class RuleValidator
{
    [GeneratedRegex(@"^(?=.{1,253}$)(?!-)([a-z0-9-]{1,63}(?<!-)\.)+[a-z]{2,63}$")]
    private static partial Regex DomainRegex();

    // C:\...\app.exe sau %ProgramFiles%\...\app.exe; fără caractere de control, ghilimele, |, <, >, *, ?
    [GeneratedRegex(@"^([A-Za-z]:\\|%[A-Za-z]+%\\)[^\x00-\x1f""|<>*?:]+\.exe$", RegexOptions.IgnoreCase)]
    private static partial Regex WindowsExePathRegex();

    // Dosar: C:\...\App\ (cu bară finală) – blochează toate executabilele din el
    [GeneratedRegex(@"^([A-Za-z]:\\|%[A-Za-z]+%\\)[^\x00-\x1f""|<>*?:]+\\$", RegexOptions.IgnoreCase)]
    private static partial Regex WindowsFolderPathRegex();

    private static readonly string[] CriticalExes =
        ["svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "winlogon.exe", "csrss.exe", "smss.exe", "dwm.exe", "explorer.exe"];

    /// <summary>
    /// Căi care nu pot fi blocate: dosarul Windows și rădăcinile de sistem (ar scoate stația din rețea sau ar strica
    /// actualizările), procesele critice și agentul NetGuard însuși.
    /// </summary>
    public static string? ProtectedAppPath(string path)
    {
        var p = path.Replace('/', '\\').ToLowerInvariant();
        if (p.Contains("netguard")) return "Agentul NetGuard nu poate fi blocat.";
        var file = p.EndsWith('\\') ? null : p[(p.LastIndexOf('\\') + 1)..];
        if (file is not null && CriticalExes.Contains(file)) return $"{file} e un proces critic al Windows și nu poate fi blocat.";
        if (file is null)
        {
            var rest = p.Length >= 3 && p[1] == ':' ? p[3..] : p.StartsWith('%') ? p[(p.IndexOf('\\') + 1)..] : p;
            if (rest.Length == 0 || rest is "program files\\" or "program files (x86)\\" or "programdata\\" or "users\\"
                || p.StartsWith("%programfiles%\\") && rest.Length == 0
                || rest.StartsWith("windows\\") || p.StartsWith("%windir%\\") || p.StartsWith("%systemroot%\\")
                || (rest.StartsWith("users\\") && rest.Count(c => c == '\\') <= 2)
                || rest.EndsWith("\\appdata\\") || rest.EndsWith("\\appdata\\local\\") || rest.EndsWith("\\appdata\\roaming\\")
                || rest.EndsWith("\\appdata\\local\\programs\\") || rest.EndsWith("\\common files\\"))
                return "Dosarul e un dosar de sistem; alege dosarul programului (ex. C:\\Program Files\\Aplicație\\).";
        }
        return null;
    }

    [GeneratedRegex(@"^[A-Z]{2}$")]
    private static partial Regex CountryRegex();

    [GeneratedRegex(@"^[a-z0-9-]{1,32}$")]
    private static partial Regex CategoryRegex();

    /// <summary>Validează un nume de domeniu deja normalizat (litere mici, fără punct final).</summary>
    public static bool IsValidDomain(string d) => DomainRegex().IsMatch(d);

    public static bool TryNormalize(RuleType type, string? raw, out string value, out string error)
    {
        value = (raw ?? "").Trim();
        error = "";
        switch (type)
        {
            case RuleType.BlockIp:
                foreach (var part in value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (!IsValidAddressSpec(part)) { error = $"Adresă IP/CIDR/interval invalidă: {part}"; return false; }
                }
                value = string.Join(",", value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
                if (value.Length == 0) { error = "Valoare goală"; return false; }
                return true;

            case RuleType.BlockPort:
                if (!TryParsePortSpec(value, out _, out _)) { error = "Port invalid (1-65535 sau interval 1000-2000)"; return false; }
                return true;

            case RuleType.BlockDomain:
            case RuleType.AllowDomain:
                value = value.ToLowerInvariant();
                if (value.Contains("://")) value = value[(value.IndexOf("://", StringComparison.Ordinal) + 3)..];
                value = value.Split('/', '?', '#')[0].Split(':')[0].TrimEnd('.');
                if (value.StartsWith("*.")) value = value[2..];
                if (value.StartsWith("www.")) value = value[4..];
                if (!DomainRegex().IsMatch(value)) { error = "Domeniu invalid"; return false; }
                return true;

            case RuleType.BlockApp:
            case RuleType.BlockAppRun:
                value = value.Trim().Trim('"');
                // Verificare independentă de OS (serverul poate rula și pe Linux)
                if (value.Length > 260 || !(WindowsExePathRegex().IsMatch(value) || WindowsFolderPathRegex().IsMatch(value)))
                {
                    error = "Calea trebuie să fie completă: un executabil (ex. C:\\Program Files\\App\\app.exe) " +
                            "sau un dosar terminat cu \\ (ex. C:\\Program Files\\App\\)";
                    return false;
                }
                if (ProtectedAppPath(value) is { } protectedErr) { error = protectedErr; return false; }
                return true;

            case RuleType.Isolate:
                value = "isolate";
                return true;

            case RuleType.BlockCountry:
                value = value.ToUpperInvariant();
                if (!CountryRegex().IsMatch(value)) { error = "Cod de țară invalid (ISO 3166-1 alfa-2, ex. RU)"; return false; }
                return true;

            case RuleType.BlockCategory:
                value = value.ToLowerInvariant();
                if (!CategoryRegex().IsMatch(value)) { error = "Categorie invalidă"; return false; }
                return true;

            case RuleType.BlockLaunch:
                return LaunchControl.TryNormalize(value, out value, out error);

            case RuleType.BlockExecFolder:
                return ExecFolders.TryNormalize(value, out value, out error);

            default:
                error = "Tip de regulă necunoscut";
                return false;
        }
    }

    public static bool TryValidateSchedule(RuleSchedule? s, out string error)
    {
        error = "";
        if (s is null) return true;
        if (s.Days.Length == 0 || s.Days.Any(d => d is < 1 or > 7)) { error = "Zile invalide (1 = luni … 7 = duminică)"; return false; }
        if (!TimeOnly.TryParseExact(s.Start, "HH:mm", out var a) || !TimeOnly.TryParseExact(s.End, "HH:mm", out var b))
        { error = "Ora trebuie să fie în format HH:mm"; return false; }
        if (a == b) { error = "Ora de început și de sfârșit nu pot fi egale"; return false; }
        return true;
    }

    public static bool IsValidAddressSpec(string spec)
    {
        if (spec.Contains('/')) return IPNetwork.TryParse(spec, out _);
        if (spec.Contains('-'))
        {
            var p = spec.Split('-', 2, StringSplitOptions.TrimEntries);
            return IPAddress.TryParse(p[0], out var a) && IPAddress.TryParse(p[1], out var b)
                   && a.AddressFamily == b.AddressFamily;
        }
        return IPAddress.TryParse(spec, out _);
    }

    public static bool TryParsePortSpec(string spec, out int from, out int to)
    {
        from = to = 0;
        var p = spec.Split('-', 2, StringSplitOptions.TrimEntries);
        if (!int.TryParse(p[0], out from)) return false;
        to = from;
        if (p.Length == 2 && !int.TryParse(p[1], out to)) return false;
        return from is >= 1 and <= 65535 && to is >= 1 and <= 65535 && from <= to;
    }
}

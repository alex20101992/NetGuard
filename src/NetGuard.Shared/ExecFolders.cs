using System.Text.RegularExpressions;

namespace NetGuard.Shared;

/// <summary>
/// Dosare în care execuția e interzisă (regula BlockExecFolder): programe (.exe, .scr, .com…), instalatoare (.msi),
/// scripturi de toate tipurile (.ps1, .bat, .cmd, .vbs, .js, .hta, .py…) și biblioteci rulate prin rundll32 / regsvr32.
/// Valori acceptate:
///  • un dosar absolut: D:\Primite\
///  • un dosar al fiecărui utilizator: %USERPROFILE%\Downloads\, %TEMP%\, %APPDATA%\, %LOCALAPPDATA%\…, %PUBLIC%\
///  • speciale: „removable” (stick-uri USB, CD/DVD, imagini ISO montate) și „network” (partajări de rețea \\server\…).
/// </summary>
public static partial class ExecFolders
{
    public const string Removable = "removable";
    public const string Network = "network";

    /// <summary>Variabilele acceptate și dosarul lor relativ la profilul utilizatorului (null = în afara profilului).</summary>
    private static readonly Dictionary<string, string?> Variables = new(StringComparer.OrdinalIgnoreCase)
    {
        ["%USERPROFILE%"] = "", ["%TEMP%"] = @"AppData\Local\Temp", ["%TMP%"] = @"AppData\Local\Temp",
        ["%APPDATA%"] = @"AppData\Roaming", ["%LOCALAPPDATA%"] = @"AppData\Local", ["%PUBLIC%"] = null,
    };

    /// <summary>Tipurile de fișiere executabile direct (blocate după calea imaginii procesului).</summary>
    public static readonly string[] ImageExtensions = ["exe", "com", "scr", "pif", "cpl"];

    /// <summary>Fișiere rulate de un interpretor / gazdă (verificate în linia de comandă).</summary>
    public static readonly string[] ScriptExtensions =
    [
        "msi", "msp", "mst", "ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "wsc", "hta",
        "py", "pyw", "pyc", "jar", "dll", "ocx", "cpl", "chm", "reg", "inf", "sct", "rb", "pl", "php", "sh", "appref-ms", "application",
        "exe", "com", "scr", "pif"
    ];

    /// <summary>Lista de tipuri pentru Software Restriction Policies (blocarea nativă Windows, înainte de pornire).</summary>
    public static readonly string[] SaferTypes =
    [
        "ADE", "ADP", "BAS", "BAT", "CHM", "CMD", "COM", "CPL", "CRT", "EXE", "HLP", "HTA", "INF", "INS", "ISP", "JAR", "JS", "JSE",
        "MDB", "MDE", "MSC", "MSI", "MSP", "MST", "OCX", "PCD", "PIF", "PS1", "PSM1", "PY", "PYW", "REG", "SCR", "SHS", "VB", "VBE",
        "VBS", "WSC", "WSF", "WSH", "APPLICATION", "APPREF-MS"
    ];

    /// <summary>Interpretoare și programe-gazdă care rulează fișierul primit în linia de comandă.</summary>
    public static readonly HashSet<string> Hosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "msiexec.exe", "rundll32.exe", "regsvr32.exe",
        "python.exe", "pythonw.exe", "py.exe", "pyw.exe", "java.exe", "javaw.exe", "node.exe", "perl.exe", "ruby.exe", "php.exe",
        "bash.exe", "wsl.exe", "sh.exe", "hh.exe", "installutil.exe", "msbuild.exe", "regasm.exe", "regsvcs.exe", "cmstp.exe",
        "control.exe", "regedit.exe", "reg.exe", "dfsvc.exe", "forfiles.exe", "autohotkey.exe",
        "autoit3.exe", "infdefaultinstall.exe", "presentationhost.exe", "msxsl.exe", "wmic.exe"
    };

    /// <summary>Validează și normalizează: dosarele se termină cu \, variabilele cu majuscule.</summary>
    public static bool TryNormalize(string? raw, out string value, out string error)
    {
        value = (raw ?? "").Trim().Trim('"').Replace('/', '\\');
        error = "";
        if (value.Equals(Removable, StringComparison.OrdinalIgnoreCase)) { value = Removable; return true; }
        if (value.Equals(Network, StringComparison.OrdinalIgnoreCase)) { value = Network; return true; }
        if (value.Length is 0 or > 240) { error = "Dosar invalid"; return false; }
        if (!value.EndsWith('\\')) value += "\\";
        while (value.Contains(@"\\", StringComparison.Ordinal) && !value.StartsWith(@"\\", StringComparison.Ordinal)) value = value.Replace(@"\\", @"\");
        if (value.Contains("..") || value.IndexOfAny(['*', '?', '"', '<', '>', '|']) >= 0) { error = "Dosarul nu poate conține .. sau caractere speciale"; return false; }

        if (value.StartsWith('%'))
        {
            var end = value.IndexOf('%', 1);
            if (end < 0) { error = "Variabilă neînchisă"; return false; }
            var variable = value[..(end + 1)].ToUpperInvariant();
            if (!Variables.TryGetValue(variable, out _))
            {
                error = "Variabile acceptate: %USERPROFILE%, %TEMP%, %APPDATA%, %LOCALAPPDATA%, %PUBLIC%";
                return false;
            }
            if (variable == "%TMP%") variable = "%TEMP%";
            var rest = value[(end + 1)..];
            if (!rest.StartsWith('\\')) { error = "După variabilă urmează \\ (ex. %USERPROFILE%\\Downloads\\)"; return false; }
            value = variable + rest;
            if (variable == "%USERPROFILE%" && rest == "\\") { error = "Tot profilul utilizatorului nu poate fi blocat; alege un subdosar (ex. %USERPROFILE%\\Downloads\\)."; return false; }
            if (variable == "%USERPROFILE%" && rest.Equals(@"\AppData\", StringComparison.OrdinalIgnoreCase)) { error = "Tot dosarul AppData nu poate fi blocat; alege %APPDATA%\\ sau %LOCALAPPDATA%\\Temp\\."; return false; }
            return true;
        }

        if (!AbsoluteFolder().IsMatch(value)) { error = "Calea trebuie să fie completă: D:\\Dosar\\, %USERPROFILE%\\Downloads\\ sau removable / network"; return false; }
        if (value.StartsWith(@"\\", StringComparison.Ordinal)) return true; // partajare de rețea: \\server\share\
        value = char.ToUpperInvariant(value[0]) + value[1..];
        var p = value.ToLowerInvariant();
        var r = p[3..];
        if (r.Length == 0) { error = "Un disc întreg nu poate fi blocat așa; folosește „removable” pentru stick-uri USB sau alege un dosar."; return false; }
        if (r.StartsWith(@"windows\") || r is @"program files\" or @"program files (x86)\" or @"programdata\" or @"users\" or @"users\default\"
            || r.StartsWith(@"program files\") || r.StartsWith(@"program files (x86)\") || r.StartsWith(@"programdata\microsoft\")
            || p.Contains("netguard"))
        {
            error = "Dosarele Windows, Program Files, ProgramData și NetGuard nu pot fi blocate – stația nu ar mai funcționa.";
            return false;
        }
        if (r.StartsWith(@"users\") && r.Count(c => c == '\\') == 2 && !r.Equals(@"users\public\", StringComparison.Ordinal))
        {
            error = "Tot profilul unui utilizator nu poate fi blocat; alege un subdosar (ex. Downloads).";
            return false;
        }
        return true;
    }

    /// <summary>
    /// Dosarele concrete pentru o regulă (variabilele expandate pentru fiecare profil), terminate cu \.
    /// Pentru removable / network întoarce o listă goală (verificate separat).
    /// </summary>
    public static IEnumerable<string> Expand(string rule, IEnumerable<string> profiles, string publicFolder)
    {
        if (rule is Removable or Network) yield break;
        if (!rule.StartsWith('%')) { yield return rule; yield break; }
        var end = rule.IndexOf('%', 1);
        var variable = rule[..(end + 1)];
        var rest = rule[(end + 2)..]; // fără „\” de după variabilă
        if (variable == "%PUBLIC%") { yield return Path.Combine(publicFolder, rest).TrimEnd('\\') + "\\"; yield break; }
        var sub = Variables[variable]!;
        foreach (var profile in profiles)
            yield return Path.Combine(profile, sub, rest).TrimEnd('\\') + "\\";
    }

    /// <summary>
    /// Fișierele din linia de comandă care pot fi rulate (script, instalator, bibliotecă), cu cale completă.
    /// </summary>
    public static IEnumerable<string> FilesInCommandLine(string? commandLine)
    {
        if (string.IsNullOrEmpty(commandLine)) yield break;
        foreach (Match m in CommandLineFile().Matches(commandLine))
        {
            var path = m.Groups["p"].Value.Trim().Trim('"');
            var ext = Path.GetExtension(path).TrimStart('.');
            if (ScriptExtensions.Contains(ext, StringComparer.OrdinalIgnoreCase)) yield return path;
        }
    }

    /// <summary>Dosarul (din lista concretă) care conține calea, sau null.</summary>
    public static string? FolderOf(string path, IEnumerable<string> folders) =>
        folders.FirstOrDefault(f => path.StartsWith(f, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Aproximare pentru server (fără profilurile stației): profilurile sunt C:\Users\*\ (sau orice disc).
    /// </summary>
    public static bool MatchesAnyProfile(string rule, string path)
    {
        if (rule == Removable || rule == Network) return rule == Network && path.StartsWith(@"\\", StringComparison.Ordinal);
        if (!rule.StartsWith('%')) return path.StartsWith(rule, StringComparison.OrdinalIgnoreCase);
        var end = rule.IndexOf('%', 1);
        var variable = rule[..(end + 1)];
        var rest = rule[(end + 2)..];
        var sub = variable == "%PUBLIC%" ? null : Variables[variable];
        var prefix = variable == "%PUBLIC%" ? @"^[a-z]:\\users\\public\\" : @"^[a-z]:\\users\\[^\\]+\\" + (sub!.Length > 0 ? Regex.Escape(sub) + @"\\" : "");
        return Regex.IsMatch(path, prefix + Regex.Escape(rest), RegexOptions.IgnoreCase);
    }

    public static string Label(string rule) => rule switch
    {
        Removable => "Unități amovibile (USB, CD/DVD, ISO montat)",
        Network => "Partajări de rețea (\\\\server\\…)",
        _ => rule
    };

    [GeneratedRegex(@"^([A-Za-z]:\\|\\\\[^\\]+\\[^\\]+\\)")]
    private static partial Regex AbsoluteFolder();

    // Căi complete (cu sau fără ghilimele) care se termină cu o extensie: C:\…\x.ps1, "D:\a b\x.vbs", \\srv\share\x.bat
    [GeneratedRegex(@"""(?<p>(?:[A-Za-z]:\\|\\\\)[^""]+?\.[A-Za-z0-9-]{1,11})""|(?<p>(?:[A-Za-z]:\\|\\\\)[^\s"",;]+?\.[A-Za-z0-9-]{1,11})(?=$|[\s"",;])", RegexOptions.CultureInvariant)]
    private static partial Regex CommandLineFile();
}

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using NetGuard.Shared;

namespace NetGuard.Agent.Monitoring;

/// <summary>
/// Inventarul programelor instalate, ca în „Setări → Aplicații”: cheile Uninstall din registry pentru tot calculatorul
/// (64 și 32 de biți) și pentru fiecare utilizator cu profil încărcat (programe instalate în AppData, ex. Telegram, Zoom).
/// Pentru fiecare program se determină dosarul și executabilul principal, folosite la blocarea accesului la internet.
/// Aplicațiile din Microsoft Store (UWP) nu sunt incluse.
/// </summary>
public static class InstalledPrograms
{
    private const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";

    public static List<InstalledProgram> Collect()
    {
        var result = new Dictionary<string, InstalledProgram>(StringComparer.OrdinalIgnoreCase);
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            try
            {
                using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
                Read(hklm, "machine", view == RegistryView.Registry64 ? "HKLM64" : "HKLM32", result);
            }
            catch { /* view indisponibil */ }
        }
        try
        {
            using var users = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Default);
            foreach (var sid in users.GetSubKeyNames().Where(s => s.StartsWith("S-1-5-21-") && !s.EndsWith("_Classes")))
            {
                using var hive = users.OpenSubKey(sid);
                if (hive is not null) Read(hive, "user:" + UserName(sid), $@"HKU\{sid}", result);
            }
        }
        catch { /* fără drepturi pe HKU */ }
        return result.Values.OrderBy(p => p.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    /// <summary>Amprenta inventarului: îl retrimitem la server doar când se schimbă.</summary>
    public static string Hash(List<InstalledProgram> list) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(JsonSerializer.Serialize(list))));

    public const string UninstallPath = UninstallKey;

    /// <summary>Deschide cheia de dezinstalare indicată de InstalledProgram.RegistryKey (ex. „HKLM64\{GUID}”).</summary>
    public static RegistryKey? OpenUninstallKey(string registryKey, bool writable = false)
    {
        var parts = registryKey.Split('\\');
        if (parts.Length < 2) return null;
        RegistryKey root; string id;
        switch (parts[0])
        {
            case "HKLM64": root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64); id = string.Join('\\', parts[1..]); break;
            case "HKLM32": root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry32); id = string.Join('\\', parts[1..]); break;
            case "HKU" when parts.Length >= 3:
                root = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Default).OpenSubKey(parts[1], writable) ?? throw new InvalidOperationException("Profilul utilizatorului nu e încărcat");
                id = string.Join('\\', parts[2..]); break;
            default: return null;
        }
        using (root) return root.OpenSubKey($@"{UninstallKey}\{id}", writable);
    }

    private static void Read(RegistryKey root, string scope, string prefix, Dictionary<string, InstalledProgram> result)
    {
        using var key = root.OpenSubKey(UninstallKey);
        if (key is null) return;
        foreach (var sub in key.GetSubKeyNames())
        {
            try
            {
                using var app = key.OpenSubKey(sub);
                if (app is null) continue;
                var name = (app.GetValue("DisplayName") as string)?.Trim();
                if (string.IsNullOrEmpty(name)) continue;
                // Componente de sistem, actualizări și runtime-uri afișate ca „copii” ale altor programe
                if (app.GetValue("SystemComponent") is int sc && sc == 1) continue;
                if (app.GetValue("ParentKeyName") is string || app.GetValue("ReleaseType") is string rt && rt.Contains("Update", StringComparison.OrdinalIgnoreCase))
                    continue;

                var exe = MainExe(app.GetValue("DisplayIcon") as string);
                var location = Folder(app.GetValue("InstallLocation") as string) ?? (exe is null ? null : Folder(Path.GetDirectoryName(exe)));
                // Executabil din dosarul programului, nu un instalator păstrat în cache-ul Windows
                if (exe is not null && (exe.Contains(@"\Windows\Installer\", StringComparison.OrdinalIgnoreCase)
                                        || exe.Contains(@"\Package Cache\", StringComparison.OrdinalIgnoreCase))) exe = null;
                var program = new InstalledProgram
                {
                    Name = name.Length > 200 ? name[..200] : name,
                    Publisher = Trim(app.GetValue("Publisher") as string, 200),
                    Version = Trim(app.GetValue("DisplayVersion") as string, 60),
                    InstallLocation = location,
                    MainExe = exe,
                    Scope = scope,
                    InstallDate = Trim(app.GetValue("InstallDate")?.ToString(), 20),
                    RegistryKey = $@"{prefix}\{sub}",
                    UninstallString = Trim(app.GetValue("UninstallString") as string, 1000),
                    QuietUninstallString = Trim(app.GetValue("QuietUninstallString") as string, 1000),
                    WindowsInstaller = app.GetValue("WindowsInstaller") is int wi && wi == 1
                };
                var id = $"{program.Name}|{program.InstallLocation ?? program.MainExe}|{scope}";
                result.TryAdd(id, program);
            }
            catch { /* intrare coruptă */ }
        }
    }

    /// <summary>„C:\App\app.exe,0” sau „"C:\App\app.exe"” → calea executabilului, dacă există.</summary>
    private static string? MainExe(string? icon)
    {
        if (string.IsNullOrWhiteSpace(icon)) return null;
        var path = icon.Trim().Trim('"');
        var comma = path.LastIndexOf(',');
        if (comma > 0 && !path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) path = path[..comma].Trim().Trim('"');
        path = Environment.ExpandEnvironmentVariables(path);
        return path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && File.Exists(path) ? path : null;
    }

    private static string? Folder(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        path = Environment.ExpandEnvironmentVariables(path.Trim().Trim('"')).TrimEnd('\\') + "\\";
        if (path.Length < 4 || !Directory.Exists(path)) return null;
        return RuleValidator.ProtectedAppPath(path) is null ? path : null; // ex. „C:\Program Files\” nu e un dosar de program
    }

    private static string? Trim(string? s, int max) =>
        string.IsNullOrWhiteSpace(s) ? null : s.Trim().Length > max ? s.Trim()[..max] : s.Trim();

    private static string UserName(string sid)
    {
        try { return new System.Security.Principal.SecurityIdentifier(sid).Translate(typeof(System.Security.Principal.NTAccount)).Value.Split('\\').Last(); }
        catch { return sid; }
    }
}

using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;
using NetGuard.Shared;

namespace NetGuard.Agent.Enforcement;

/// <summary>
/// Dosare în care execuția e interzisă (regulile BlockExecFolder), pe două niveluri:
///  1. Software Restriction Policies (blocare nativă Windows, înainte ca programul să pornească): reguli de cale
///     „Nepermis” pentru dosare; Windows refuză .exe, .msi și scripturile (cmd, PowerShell, WSH, Explorer).
///     Dacă stația are deja SRP configurate de altcineva (GPO), NetGuard nu le modifică.
///  2. Agentul, la fiecare pornire de proces: programul din dosar sau scriptul / instalatorul / biblioteca din dosar
///     primit de un interpretor (python, java, node, rundll32, mshta…) e oprit imediat; acoperă și USB / CD / ISO
///     și partajările de rețea, pe care SRP nu le poate exprima.
/// </summary>
public sealed class ExecFolderGuard(ILogger<ExecFolderGuard> log)
{
    private volatile string[] _rules = [];
    private volatile (string Folder, string Rule)[] _folders = [];
    private DateTime _profilesAt = DateTime.MinValue;
    private readonly Dictionary<char, (uint Type, DateTime At)> _drives = new();

    /// <summary>Pentru teste: profilurile și dosarul Public (implicit din registry).</summary>
    public Func<IEnumerable<string>>? Profiles { get; set; }
    public string PublicFolder { get; set; } = Environment.GetEnvironmentVariable("PUBLIC") ?? @"C:\Users\Public";
    /// <summary>Pentru teste: tipul unității (2 amovibil, 3 fix, 4 rețea, 5 CD/DVD).</summary>
    public Func<char, uint>? DriveType { get; set; }

    public SaferPolicy Safer { get; } = new(log);

    public IReadOnlyList<string> Rules => _rules;

    /// <summary>Aplică regulile; întoarce eroarea (sau null) de la blocarea nativă Windows.</summary>
    public string? Update(IEnumerable<string> rules, bool applySafer = true)
    {
        _rules = rules.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        Refresh(force: true);
        // Fără drepturi de administrator (rulare de test) doar agentul oprește execuțiile
        if (!applySafer || !Monitoring.Elevation.IsAdministrator()) return null;
        try
        {
            // O configurație SRP străină nu e o eroare: dosarele rămân blocate de agent
            if (Safer.Sync(_rules.Where(r => r is not ExecFolders.Removable and not ExecFolders.Network).ToList()) is { } warning)
                log.LogWarning("{Warning}", warning);
            return null;
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "Software Restriction Policies nu au putut fi aplicate");
            return "Blocarea nativă a execuției din dosare (SRP): " + ex.Message;
        }
    }

    private void Refresh(bool force = false)
    {
        if (!force && DateTime.UtcNow - _profilesAt < TimeSpan.FromMinutes(10)) return;
        _profilesAt = DateTime.UtcNow;
        var profiles = (Profiles ?? UserProfiles)().ToList();
        _folders = _rules.SelectMany(r => ExecFolders.Expand(r, profiles, PublicFolder).Select(f => (f, r)))
            .DistinctBy(x => x.Item1, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    /// <summary>Profilurile utilizatorilor reali (fără cele ale conturilor de sistem din C:\Windows).</summary>
    private static IEnumerable<string> UserProfiles()
    {
        var windir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        using var list = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
        if (list is null) yield break;
        foreach (var sid in list.GetSubKeyNames())
        {
            using var k = list.OpenSubKey(sid);
            if (k?.GetValue("ProfileImagePath") is not string p) continue;
            p = Environment.ExpandEnvironmentVariables(p);
            if (p.StartsWith(windir, StringComparison.OrdinalIgnoreCase)) continue;
            yield return p;
        }
    }

    /// <summary>
    /// Verifică o pornire de proces: (fișierul blocat, regula) sau null. Fișierul e programul însuși sau scriptul /
    /// instalatorul primit de un interpretor.
    /// </summary>
    public (string File, string Rule)? Check(string? imagePath, string imageName, string? commandLine)
    {
        if (_rules.Length == 0) return null;
        Refresh();
        if (imagePath is not null && Blocked(imagePath) is { } r1) return (imagePath, r1);
        if (!ExecFolders.Hosts.Contains(imageName)) return null;
        foreach (var file in ExecFolders.FilesInCommandLine(commandLine))
            if (Blocked(file) is { } r2) return (file, r2);
        return null;
    }

    /// <summary>Regula care acoperă calea, sau null.</summary>
    public string? Blocked(string path)
    {
        foreach (var (folder, rule) in _folders)
            if (path.StartsWith(folder, StringComparison.OrdinalIgnoreCase)) return rule;
        var removable = _rules.Contains(ExecFolders.Removable);
        var network = _rules.Contains(ExecFolders.Network);
        if (!removable && !network) return null;
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
            return network && !path.StartsWith(@"\\?\", StringComparison.Ordinal) && !path.StartsWith(@"\\.\", StringComparison.Ordinal) ? ExecFolders.Network : null;
        if (path.Length < 3 || path[1] != ':') return null;
        var type = Drive(char.ToUpperInvariant(path[0]));
        if (removable && type is 2 or 5) return ExecFolders.Removable;
        if (network && type == 4) return ExecFolders.Network;
        return null;
    }

    private uint Drive(char letter)
    {
        if (DriveType is not null) return DriveType(letter);
        lock (_drives)
        {
            if (_drives.TryGetValue(letter, out var d) && DateTime.UtcNow - d.At < TimeSpan.FromSeconds(30)) return d.Type;
            var t = GetDriveType($"{letter}:\\");
            _drives[letter] = (t, DateTime.UtcNow);
            return t;
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern uint GetDriveType(string root);
}

/// <summary>
/// Software Restriction Policies: reguli de cale „Nepermis” (nivelul 0) sub
/// HKLM\SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers. Nivelul implicit rămâne „Nerestricționat”, DLL-urile
/// nu sunt verificate (TransparentEnabled = 1), deci doar dosarele alese sunt afectate. Configurația e marcată
/// NetGuardManaged = 1; una creată de altcineva (GPO, administrator) nu e atinsă.
/// </summary>
public sealed class SaferPolicy(ILogger log)
{
    public RegistryKey Hive { get; set; } = Registry.LocalMachine;
    public string KeyPath { get; set; } = @"SOFTWARE\Policies\Microsoft\Windows\Safer\CodeIdentifiers";
    private const string Marker = "NetGuardManaged";
    /// <summary>active, inactive, foreign.</summary>
    public string Status { get; private set; } = "inactive";

    /// <summary>
    /// Sincronizează regulile. Întoarce null sau un avertisment (configurație SRP străină: NetGuard nu o atinge,
    /// dosarele rămân blocate de agent). Excepțiile (ex. acces refuzat) sunt erori reale.
    /// </summary>
    public string? Sync(IReadOnlyCollection<string> rules)
    {
        int marker;
        bool foreign, exists;
        using (var existing = Hive.OpenSubKey(KeyPath))
        {
            exists = existing is not null;
            marker = existing?.GetValue(Marker) is int m ? m : 0;
            // Străină = are reguli proprii sau un nivel implicit restrictiv. Cheia cu doar „authenticodeenabled = 0”
            // (creată implicit pe multe sisteme) nu e o configurație SRP și poate fi preluată.
            foreign = existing is not null && marker == 0 && (HasRules(existing)
                      || existing.GetValue("DefaultLevel") is int level && level != 0x40000);
        }
        if (foreign)
        {
            Status = rules.Count == 0 ? "inactive" : "foreign";
            return rules.Count == 0 ? null
                : "Stația are deja Software Restriction Policies configurate (GPO sau manual): NetGuard nu le modifică, " +
                  "iar dosarele interzise sunt blocate doar de agent (procesul e oprit imediat după pornire).";
        }
        if (rules.Count == 0)
        {
            if (marker != 0) RemoveAll();
            Status = "inactive";
            return null;
        }
        using var k = Hive.CreateSubKey(KeyPath, true);
        if (marker == 0) k.SetValue(Marker, exists ? 2 : 1, RegistryValueKind.DWord); // 2 = cheia exista înainte (o restaurăm la eliminare)
        k.SetValue("DefaultLevel", 0x40000, RegistryValueKind.DWord);
        k.SetValue("TransparentEnabled", 1, RegistryValueKind.DWord);
        k.SetValue("PolicyScope", 0, RegistryValueKind.DWord);
        if (k.GetValue("AuthenticodeEnabled") is null) k.SetValue("AuthenticodeEnabled", 0, RegistryValueKind.DWord);
        k.SetValue("ExecutableTypes", ExecFolders.SaferTypes, RegistryValueKind.MultiString);
        using var paths = k.CreateSubKey(@"0\Paths", true);
        var want = rules.ToDictionary(Id, r => r);
        foreach (var name in paths.GetSubKeyNames())
            if (!want.ContainsKey(name)) paths.DeleteSubKeyTree(name, false);
        var changed = 0;
        foreach (var (id, rule) in want)
        {
            using var r = paths.CreateSubKey(id, true);
            var data = rule.TrimEnd('\\');
            if (r.GetValue("ItemData", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string == data) continue;
            r.SetValue("ItemData", data, RegistryValueKind.ExpandString);
            r.SetValue("SaferFlags", 0, RegistryValueKind.DWord);
            r.SetValue("Description", "NetGuard: execuție interzisă în " + rule, RegistryValueKind.String);
            r.SetValue("LastModified", DateTime.Now.ToFileTime(), RegistryValueKind.QWord);
            changed++;
        }
        if (changed > 0) log.LogInformation("Software Restriction Policies: {Count} dosare interzise", want.Count);
        Status = "active";
        return null;
    }

    /// <summary>Are reguli SRP (chei de nivel cu Paths / Hashes / UrlZones care conțin intrări).</summary>
    private static bool HasRules(RegistryKey key)
    {
        foreach (var level in key.GetSubKeyNames())
        {
            using var l = key.OpenSubKey(level);
            if (l is null) continue;
            foreach (var kind in l.GetSubKeyNames())
            {
                using var k = l.OpenSubKey(kind);
                if (k is not null && k.SubKeyCount > 0) return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Șterge configurația NetGuard: cheia creată de noi integral; într-o cheie preexistentă doar valorile și regulile noastre.
    /// </summary>
    public void RemoveAll()
    {
        int marker;
        using (var existing = Hive.OpenSubKey(KeyPath)) marker = existing?.GetValue(Marker) is int m ? m : 0;
        if (marker == 0) return;
        if (marker == 2)
        {
            using var k = Hive.OpenSubKey(KeyPath, true)!;
            foreach (var v in new[] { "DefaultLevel", "TransparentEnabled", "PolicyScope", "ExecutableTypes", Marker }) k.DeleteValue(v, false);
            k.DeleteSubKeyTree("0", false);
            return;
        }
        Hive.DeleteSubKeyTree(KeyPath, false);
        // Cheia părinte „Safer” rămasă goală
        var parent = KeyPath[..KeyPath.LastIndexOf('\\')];
        using (var p = Hive.OpenSubKey(parent))
            if (p is null || p.ValueCount > 0 || p.SubKeyCount > 0) return;
        Hive.DeleteSubKey(parent, false);
    }

    /// <summary>GUID stabil pentru fiecare dosar (aceeași regulă → aceeași cheie).</summary>
    public static string Id(string rule) =>
        new Guid(MD5.HashData(Encoding.UTF8.GetBytes("netguard-exec:" + rule.ToLowerInvariant()))).ToString("B");
}

/// <summary>
/// Execuțiile oprite direct de Windows (SRP) nu creează niciun proces: le aflăm din jurnalul Application
/// (evenimentele 865–868 „SoftwareRestrictionPolicies”) și le raportăm ca încercări blocate.
/// </summary>
public sealed class SaferEventWatcher(ILogger<SaferEventWatcher> log) : IDisposable
{
    private EventLogWatcher? _watcher;

    public void Start(Action<string, string?, DateTime> onBlocked)
    {
        if (_watcher is not null) return;
        try
        {
            var query = new EventLogQuery("Application", PathType.LogName, "*[System[(EventID=865 or EventID=866 or EventID=867 or EventID=868)]]");
            _watcher = new EventLogWatcher(query);
            _watcher.EventRecordWritten += (_, e) =>
            {
                try
                {
                    using var r = e.EventRecord;
                    if (r is null || r.ProviderName?.Contains("SoftwareRestriction", StringComparison.OrdinalIgnoreCase) != true) return;
                    var file = r.Properties.Select(p => p.Value as string).FirstOrDefault(v => v is not null && (v.Length > 2 && v[1] == ':' || v.StartsWith(@"\\")));
                    if (file is null) return;
                    string? user = null;
                    try { user = r.UserId?.Translate(typeof(System.Security.Principal.NTAccount)).Value; } catch { user = r.UserId?.Value; }
                    onBlocked(file, user, r.TimeCreated?.ToUniversalTime() ?? DateTime.UtcNow);
                }
                catch (Exception ex) { log.LogDebug(ex, "Eveniment SRP ignorat"); }
            };
            _watcher.Enabled = true;
        }
        catch (Exception ex)
        {
            log.LogDebug(ex, "Jurnalul Application nu poate fi urmărit (blocările SRP nu vor fi raportate)");
            _watcher = null;
        }
    }

    public void Dispose() => _watcher?.Dispose();
}

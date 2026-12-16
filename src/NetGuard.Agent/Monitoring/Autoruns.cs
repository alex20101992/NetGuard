using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Xml;
using Microsoft.Win32;
using NetGuard.Shared;

namespace NetGuard.Agent.Monitoring;

/// <summary>
/// Programele care pornesc automat (locurile folosite de malware pentru persistență):
/// cheile Run / RunOnce (mașină și fiecare utilizator), Winlogon, dosarele Startup, serviciile și sarcinile programate.
/// Lista completă e trimisă serverului doar când se schimbă; serverul semnalează intrările noi.
/// </summary>
public static class Autoruns
{
    private static readonly string[] RunKeys =
    [
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
        @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    ];

    public static List<AutorunEntry> Collect()
    {
        var list = new List<AutorunEntry>();
        Try(() => MachineRun(list));
        Try(() => UserRun(list));
        Try(() => Winlogon(list));
        Try(() => StartupFolders(list));
        Try(() => Services(list));
        Try(() => Tasks(list));
        return list.Select(e => e with { Command = e.Command.Length > 2000 ? e.Command[..2000] : e.Command })
            .DistinctBy(e => (e.Location, e.Name)).OrderBy(e => e.Location).ThenBy(e => e.Name).ToList();
    }

    public static string Hash(List<AutorunEntry> list) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(string.Join("\n", list.Select(e => $"{e.Location}|{e.Name}|{e.Command}")))));

    private static void Try(Action a)
    {
        try { a(); } catch { /* o sursă inaccesibilă nu oprește inventarul */ }
    }

    private static void MachineRun(List<AutorunEntry> list)
    {
        foreach (var view in Environment.Is64BitOperatingSystem ? new[] { RegistryView.Registry64, RegistryView.Registry32 } : [RegistryView.Default])
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            var suffix = view == RegistryView.Registry32 ? " (32-bit)" : "";
            foreach (var path in RunKeys) ReadValues(hklm, path, $"HKLM\\{Short(path)}{suffix}", list);
        }
    }

    private static void UserRun(List<AutorunEntry> list)
    {
        using var hku = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Default);
        foreach (var sid in hku.GetSubKeyNames().Where(s => s.StartsWith("S-1-5-21-") && !s.EndsWith("_Classes")))
        {
            string user;
            try { user = new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; } catch { user = sid; }
            foreach (var path in RunKeys) ReadValues(hku, $@"{sid}\{path}", $"HKCU\\{Short(path)} [{user}]", list);
        }
    }

    private static void Winlogon(List<AutorunEntry> list)
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
        using var k = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon");
        if (k is null) return;
        foreach (var v in new[] { "Shell", "Userinit" })
            if (k.GetValue(v) is string s) list.Add(new("Winlogon", v, s));
    }

    private static void ReadValues(RegistryKey root, string path, string location, List<AutorunEntry> list)
    {
        using var k = root.OpenSubKey(path);
        if (k is null) return;
        foreach (var name in k.GetValueNames())
            if (k.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string cmd && cmd.Length > 0)
                list.Add(new(location, name.Length == 0 ? "(implicit)" : name, cmd));
    }

    private static string Short(string path) => path.Replace(@"SOFTWARE\Microsoft\Windows\CurrentVersion\", "");

    private static void StartupFolders(List<AutorunEntry> list)
    {
        var common = Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup);
        AddFolder(common, "Startup (toți utilizatorii)", list);
        var users = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\", "Users");
        foreach (var dir in Directory.GetDirectories(users))
            AddFolder(Path.Combine(dir, @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"),
                $"Startup [{Path.GetFileName(dir)}]", list);
    }

    private static void AddFolder(string dir, string location, List<AutorunEntry> list)
    {
        if (!Directory.Exists(dir)) return;
        foreach (var f in Directory.GetFiles(dir))
            if (!Path.GetFileName(f).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase))
                list.Add(new(location, Path.GetFileName(f), f));
    }

    private static void Services(List<AutorunEntry> list)
    {
        using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
        using var services = hklm.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (services is null) return;
        foreach (var name in services.GetSubKeyNames())
        {
            try
            {
                using var s = services.OpenSubKey(name);
                if (s?.GetValue("ImagePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is not string image) continue;
                var type = s.GetValue("Type") is int t ? t : 0;
                if ((type & 0x30) == 0) continue; // drivere: în afara inventarului (foarte multe, schimbate de actualizări)
                var start = s.GetValue("Start") is int st ? st : 3;
                if (start == 4) continue; // dezactivat
                using var p = s.OpenSubKey("Parameters");
                var dll = p?.GetValue("ServiceDll", null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string;
                list.Add(new("Serviciu", name, dll is null ? image : $"{image} | {dll}"));
            }
            catch { }
        }
    }

    private static void Tasks(List<AutorunEntry> list)
    {
        var root = Path.Combine(Environment.SystemDirectory, "Tasks");
        if (!Directory.Exists(root)) return;
        foreach (var file in Directory.EnumerateFiles(root, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }))
        {
            try
            {
                var doc = new XmlDocument { XmlResolver = null };
                using (var r = XmlReader.Create(file, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null }))
                    doc.Load(r);
                var ns = new XmlNamespaceManager(doc.NameTable);
                ns.AddNamespace("t", "http://schemas.microsoft.com/windows/2004/02/mit/task");
                var enabled = doc.SelectSingleNode("//t:Settings/t:Enabled", ns)?.InnerText;
                if (enabled == "false") continue;
                foreach (XmlNode exec in doc.SelectNodes("//t:Actions/t:Exec", ns)!)
                {
                    var cmd = exec.SelectSingleNode("t:Command", ns)?.InnerText ?? "";
                    var args = exec.SelectSingleNode("t:Arguments", ns)?.InnerText;
                    if (cmd.Length == 0) continue;
                    list.Add(new("Sarcină programată", file[root.Length..], args is null ? cmd : $"{cmd} {args}"));
                }
            }
            catch { }
        }
    }
}

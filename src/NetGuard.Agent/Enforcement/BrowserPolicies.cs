using Microsoft.Win32;

namespace NetGuard.Agent.Enforcement;

/// <summary>
/// Previne ocolirea blocării de domenii prin DNS-over-HTTPS (DoH) din browsere:
/// setează politicile enterprise care obligă Chrome, Edge și Firefox să folosească
/// resolverul sistemului (care respectă fișierul hosts).
/// </summary>
public sealed class BrowserPolicies(ILogger<BrowserPolicies> log)
{
    public void EnforceSystemDns()
    {
        try
        {
            using (var chrome = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Google\Chrome"))
            {
                chrome.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);
                chrome.SetValue("BuiltInDnsClientEnabled", 0, RegistryValueKind.DWord);
            }
            using (var edge = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Microsoft\Edge"))
            {
                edge.SetValue("DnsOverHttpsMode", "off", RegistryValueKind.String);
                edge.SetValue("BuiltInDnsClientEnabled", 0, RegistryValueKind.DWord);
            }
            using (var ff = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS"))
            {
                ff.SetValue("Enabled", 0, RegistryValueKind.DWord);
                ff.SetValue("Locked", 1, RegistryValueKind.DWord);
            }
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "Nu am putut seta politicile DoH pentru browsere");
        }
    }

    /// <summary>
    /// Firefox folosește propriul magazin de certificate: fără această politică nu ar avea încredere în CA-ul
    /// paginii de blocare și ar afișa o eroare de certificat în loc de mesaj.
    /// </summary>
    public void TrustEnterpriseRoots()
    {
        try
        {
            using var ff = Registry.LocalMachine.CreateSubKey(@"SOFTWARE\Policies\Mozilla\Firefox\Certificates");
            ff.SetValue("ImportEnterpriseRoots", 1, RegistryValueKind.DWord);
        }
        catch (Exception ex)
        {
            log.LogWarning(ex, "Nu am putut seta politica de certificate pentru Firefox");
        }
    }

    private static readonly (string Root, string Name)[] Chromium =
    [
        (@"SOFTWARE\Policies\Google\Chrome", "Chrome"), (@"SOFTWARE\Policies\Microsoft\Edge", "Edge")
    ];

    /// <summary>
    /// Extensia NetGuard în Chrome și Edge: configurația gestionată (chrome.storage.managed: adresa agentului, tokenul,
    /// timpul de așteptare) și, la cerere, instalarea forțată (ExtensionInstallForcelist). Notă: în afara magazinului,
    /// Chrome / Edge instalează forțat doar pe stații din domeniu (AD / Entra) sau gestionate prin MDM.
    /// </summary>
    /// <summary>Pentru teste: altă ramură de registry (ex. HKCU\Software\NGTest\) în locul politicilor reale.</summary>
    public RegistryKey Hive { get; set; } = Registry.LocalMachine;
    public string Prefix { get; set; } = "";
    public bool RequireAdmin { get; set; } = true;

    public void ApplyExtension(NetGuard.Shared.UrlCheckSettings? s, int port, string token)
    {
        if (RequireAdmin && !Monitoring.Elevation.IsAdministrator()) return; // rulare de test: politicile HKLM cer drepturi
        if (s is not { Enabled: true })
        {
            RemoveExtension(Hive, Prefix);
            return;
        }
        var ids = new List<string>();
        if (s is { Enabled: true })
        {
            ids.Add(s.ExtensionId);
            if (s.ExtensionId != NetGuard.Shared.UrlTools.DefaultExtensionId) ids.Add(NetGuard.Shared.UrlTools.DefaultExtensionId);
        }
        foreach (var (r0, _) in Chromium)
        {
            var root = Prefix + r0;
            // Configurația pentru extensiile NetGuard (inclusiv ID-ul implicit, pentru instalarea manuală)
            using (var exts = Hive.CreateSubKey(root + @"\3rdparty\extensions"))
            {
                foreach (var old in exts.GetSubKeyNames())
                {
                    using var k = exts.OpenSubKey(old + @"\policy");
                    if (k?.GetValue("netguardManaged") is int m && m == 1 && !ids.Contains(old)) exts.DeleteSubKeyTree(old, false);
                }
                foreach (var id in ids)
                {
                    using var p = exts.CreateSubKey(id + @"\policy");
                    p.SetValue("agentUrl", $"http://127.0.0.1:{port}", RegistryValueKind.String);
                    p.SetValue("token", token, RegistryValueKind.String);
                    p.SetValue("waitSeconds", s!.WaitSeconds, RegistryValueKind.DWord);
                    p.SetValue("failClosed", s.FailClosed ? 1 : 0, RegistryValueKind.DWord);
                    p.SetValue("netguardManaged", 1, RegistryValueKind.DWord);
                }
            }
            // Instalarea forțată: o singură intrare NetGuard în listă (celelalte intrări ale administratorului rămân)
            using var list = Hive.CreateSubKey(root + @"\ExtensionInstallForcelist");
            var want = s is { Enabled: true, ForceInstallExtension: true } ? $"{s.ExtensionId};{s.ExtensionUpdateUrl}" : null;
            string? ours = null;
            foreach (var name in list.GetValueNames())
            {
                if (list.GetValue(name) is not string v) continue;
                var id = v.Split(';')[0];
                if (id != NetGuard.Shared.UrlTools.DefaultExtensionId && !(s is not null && id == s.ExtensionId) && !IsOurs(Hive, root, id)) continue;
                if (want is not null && ours is null && v == want) { ours = name; continue; }
                list.DeleteValue(name, false);
            }
            if (want is not null && ours is null)
            {
                var next = 1;
                while (list.GetValue(next.ToString()) is not null) next++;
                list.SetValue(next.ToString(), want, RegistryValueKind.String);
            }
            if (list.ValueCount == 0 && list.SubKeyCount == 0)
            {
                list.Dispose();
                Hive.DeleteSubKey(root + @"\ExtensionInstallForcelist", false);
            }
        }
    }

    private static bool IsOurs(RegistryKey hive, string root, string id)
    {
        using var k = hive.OpenSubKey($@"{root}\3rdparty\extensions\{id}\policy");
        return k?.GetValue("netguardManaged") is int m && m == 1;
    }

    /// <summary>Elimină valorile setate de NetGuard (dezinstalare); cheile rămase goale sunt șterse.</summary>
    public static void Remove()
    {
        RemoveExtension(Registry.LocalMachine, "");
        RemoveRest();
    }

    /// <summary>Extensia NetGuard: configurația și intrarea din lista de instalare forțată.</summary>
    public static void RemoveExtension(RegistryKey hive, string prefix)
    {
        foreach (var (r0, _) in Chromium)
        {
            var root = prefix + r0;
            using (var list = hive.OpenSubKey(root + @"\ExtensionInstallForcelist", writable: true))
                if (list is not null)
                    foreach (var name in list.GetValueNames())
                        if (list.GetValue(name) is string v && (v.Split(';')[0] == NetGuard.Shared.UrlTools.DefaultExtensionId || IsOurs(hive, root, v.Split(';')[0])))
                            list.DeleteValue(name, false);
            using (var exts = hive.OpenSubKey(root + @"\3rdparty\extensions", writable: true))
                if (exts is not null)
                    foreach (var id in exts.GetSubKeyNames())
                        if (IsOurs(hive, root, id)) exts.DeleteSubKeyTree(id, false);
            foreach (var sub in new[] { @"\ExtensionInstallForcelist", @"\3rdparty\extensions", @"\3rdparty" })
            {
                using var k = hive.OpenSubKey(root + sub);
                if (k is not null && k.ValueCount == 0 && k.SubKeyCount == 0) { k.Dispose(); hive.DeleteSubKey(root + sub, false); }
            }
        }
    }

    private static void RemoveRest()
    {
        foreach (var k in new[] { @"SOFTWARE\Policies\Google\Chrome", @"SOFTWARE\Policies\Microsoft\Edge" })
        {
            using var key = Registry.LocalMachine.OpenSubKey(k, writable: true);
            key?.DeleteValue("DnsOverHttpsMode", false);
            key?.DeleteValue("BuiltInDnsClientEnabled", false);
        }
        Registry.LocalMachine.DeleteSubKeyTree(@"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", false);
        Registry.LocalMachine.DeleteSubKeyTree(@"SOFTWARE\Policies\Mozilla\Firefox\Certificates", false);
        foreach (var k in new[] { @"SOFTWARE\Policies\Google\Chrome", @"SOFTWARE\Policies\Google",
                                  @"SOFTWARE\Policies\Mozilla\Firefox", @"SOFTWARE\Policies\Mozilla" })
        {
            using var key = Registry.LocalMachine.OpenSubKey(k);
            if (key is not null && key.ValueCount == 0 && key.SubKeyCount == 0)
            {
                key.Dispose();
                Registry.LocalMachine.DeleteSubKey(k, false);
            }
        }
    }
}

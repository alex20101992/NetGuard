using System.Text;
using System.Text.RegularExpressions;
using NetGuard.Server.Data;
using NetGuard.Shared;

namespace NetGuard.Server.Detection;

/// <summary>O detecție pe o pornire de proces, cu tehnica MITRE ATT&amp;CK.</summary>
public sealed record ProcessFinding(string Type, AlertSeverity Severity, string Title, string Reason, string Mitre);

/// <summary>
/// Detecții comportamentale pe pornirile de procese (linia de comandă + procesul părinte), după tehnici
/// MITRE ATT&amp;CK folosite frecvent în atacuri reale: documente Office care pornesc shell-uri, PowerShell codat
/// sau care descarcă și rulează cod, unelte Windows abuzate (LOLBins), ștergerea copiilor de rezervă (ransomware),
/// furtul de parole, dezactivarea Defender, ștergerea jurnalelor, conturi noi, persistență.
/// </summary>
public static partial class ProcessDetection
{
    public static readonly HashSet<string> Terminals = new(StringComparer.OrdinalIgnoreCase)
        { "cmd.exe", "powershell.exe", "powershell_ise.exe", "pwsh.exe", "windowsterminal.exe", "wt.exe", "wsl.exe", "bash.exe" };

    public static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
        { "wscript.exe", "cscript.exe", "mshta.exe", "python.exe", "pythonw.exe", "py.exe", "pyw.exe" };

    private static readonly HashSet<string> Python = new(StringComparer.OrdinalIgnoreCase)
        { "python.exe", "pythonw.exe", "py.exe", "pyw.exe" };

    public static readonly HashSet<string> AdminTools = new(StringComparer.OrdinalIgnoreCase)
    {
        "reg.exe", "regedit.exe", "sc.exe", "schtasks.exe", "wmic.exe", "net.exe", "net1.exe", "vssadmin.exe", "bcdedit.exe",
        "wbadmin.exe", "certutil.exe", "bitsadmin.exe", "whoami.exe", "nltest.exe", "netsh.exe", "wevtutil.exe", "taskkill.exe",
        "rundll32.exe", "regsvr32.exe", "msbuild.exe", "installutil.exe", "psexec.exe", "psexec64.exe", "systeminfo.exe", "quser.exe",
    };

    private static readonly HashSet<string> Office = new(StringComparer.OrdinalIgnoreCase)
        { "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "mspub.exe", "onenote.exe", "visio.exe" };

    private static readonly HashSet<string> OfficeChildren = new(StringComparer.OrdinalIgnoreCase)
    {
        "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
        "certutil.exe", "bitsadmin.exe", "schtasks.exe", "wmic.exe", "msbuild.exe", "installutil.exe",
        "python.exe", "pythonw.exe", "py.exe", "pyw.exe",
    };

    private static readonly HashSet<string> Recon = new(StringComparer.OrdinalIgnoreCase)
        { "whoami.exe", "nltest.exe", "systeminfo.exe", "quser.exe", "net.exe", "net1.exe", "ipconfig.exe", "arp.exe", "tasklist.exe", "hostname.exe" };

    /// <summary>terminal, script, admin sau null (orice altceva).</summary>
    public static string? Category(string name) =>
        Terminals.Contains(name) ? "terminal" : ScriptHosts.Contains(name) ? "script" : AdminTools.Contains(name) ? "admin" : null;

    public static bool IsReconTool(string name) => Recon.Contains(name);

    [GeneratedRegex(@"(?:^|\s)[-/](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s+([A-Za-z0-9+/=]{16,})", RegexOptions.IgnoreCase)]
    private static partial Regex EncodedRegex();

    [GeneratedRegex(@"downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|start-bitstransfer|wget\s|curl\s", RegexOptions.IgnoreCase)]
    private static partial Regex DownloadRegex();

    [GeneratedRegex(@"\biex\b|invoke-expression|\|\s*iex|scriptblock\]::create|frombase64string", RegexOptions.IgnoreCase)]
    private static partial Regex ExecuteRegex();

    [GeneratedRegex(@"(?:^|\s)[-/]w(?:i|in|ind|indo|indow|indows|indowst|indowsty|indowstyl|indowstyle)?\s+h(?:i|id|idd|idde|idden)?\b|(?:^|\s)[-/](?:ep|ex|exec|executionpolicy)\s+(?:bypass|unrestricted)|(?:^|\s)[-/]nop(?:rofile)?\b", RegexOptions.IgnoreCase)]
    private static partial Regex StealthRegex();

    private static readonly string[] UserDirs =
        [@"\downloads\", @"\appdata\local\temp\", @"\windows\temp\", @"\content.outlook\", @"\inetcache\", @"\users\public\", @"\$recycle.bin\"];

    public static List<ProcessFinding> Analyze(ProcessStartEvent p)
    {
        var list = new List<ProcessFinding>();
        var name = p.Name.ToLowerInvariant();
        var parent = (p.ParentName ?? "").ToLowerInvariant();
        var cmd = p.CommandLine ?? "";
        var lc = cmd.ToLowerInvariant();
        var path = (p.Path ?? "").ToLowerInvariant();
        bool Has(params string[] parts) => parts.All(x => lc.Contains(x, StringComparison.Ordinal));
        var powershell = name is "powershell.exe" or "pwsh.exe" or "powershell_ise.exe";

        if (p.Blocked && p.BlockedFile is not null)
        {
            var where = p.BlockedFolder switch
            {
                ExecFolders.Removable => "o unitate amovibilă (USB / CD / ISO)",
                ExecFolders.Network => "o partajare de rețea",
                _ => "un dosar în care execuția e interzisă" + (p.BlockedFolder is null ? "" : $" ({p.BlockedFolder})")
            };
            var file = System.IO.Path.GetFileName(p.BlockedFile);
            list.Add(new("exec-folder-blocked", AlertSeverity.Medium, $"Execuție blocată: {file}",
                $"{p.User ?? "Un utilizator"} a încercat să ruleze {p.BlockedFile} din {where}" +
                (p.Name.Equals(file, StringComparison.OrdinalIgnoreCase) ? "" : $" (prin {p.Name})") +
                (p.ParentName is null ? "" : $", pornit din {p.ParentName}") +
                ". NetGuard a oprit execuția. Fișierele descărcate sau aduse pe stick sunt calea obișnuită a programelor malițioase – verifică fișierul (ex. la VirusTotal) înainte de a-l permite.",
                "T1204.002 User Execution: Malicious File"));
            return list;
        }
        if (p.Blocked && p.NotAllowed)
        {
            list.Add(new("allowlist-blocked", AlertSeverity.Low, $"Aplicație neaprobată blocată: {p.Name}",
                $"{p.User ?? "Un utilizator"} a încercat să pornească {p.Path ?? p.Name}" + (p.ParentName is null ? "" : $" (din {p.ParentName})") +
                ". Aplicația nu e în lista aplicațiilor aprobate a stației; dacă e necesară, aprob-o din „Aplicații permise”.", "T1204"));
            return list;
        }
        if (p.Blocked)
        {
            var tool = LaunchControl.ToolForExe(p.Name);
            list.Add(new("launch-blocked", AlertSeverity.Low, $"Pornire blocată: {tool?.Name ?? p.Name}",
                $"{p.User ?? "Un utilizator"} a încercat să pornească {p.Name}" + (p.ParentName is null ? "" : $" (din {p.ParentName})") +
                ". NetGuard a oprit pornirea conform politicii.", "T1059"));
            return list;
        }

        // 1. Document Office care pornește un shell / interpretor (macro malițios, atașament)
        if (Office.Contains(parent) && OfficeChildren.Contains(name))
            list.Add(new("office-child-process", AlertSeverity.High, $"Un document Office a pornit {p.Name}",
                $"{p.ParentName} a pornit {p.Name}. Documentele nu ar trebui să pornească programe – tipic pentru un macro malițios dintr-un atașament.",
                "T1204.002 User Execution: Malicious File, T1566.001 Phishing: Attachment"));

        // 2. PowerShell codat / ascuns / care descarcă și rulează cod
        if (powershell)
        {
            var enc = EncodedRegex().Match(cmd);
            var decoded = enc.Success ? DecodePowerShell(enc.Groups[1].Value) : null;
            var text = decoded is null ? cmd : cmd + "\n" + decoded; // detecțiile se uită și în comanda decodată
            if (enc.Success)
            {
                list.Add(new("powershell-encoded", AlertSeverity.High, "PowerShell cu comandă codată (Base64)",
                    "Comanda PowerShell e ascunsă prin codare Base64 – tehnică folosită pentru a ocoli antivirusul și analiza." +
                    (decoded is null ? "" : $"\nComanda decodată: {Short(decoded, 1500)}"),
                    "T1059.001 PowerShell, T1027 Obfuscated Files or Information"));
            }
            if (DownloadRegex().IsMatch(text) && (ExecuteRegex().IsMatch(text) || StealthRegex().IsMatch(cmd)))
                list.Add(new("powershell-download", AlertSeverity.High, "PowerShell descarcă și rulează cod",
                    "Linia de comandă descarcă un conținut de pe internet și îl execută (download cradle) – tipic pentru instalarea de malware.",
                    "T1059.001 PowerShell, T1105 Ingress Tool Transfer"));
            else if (!enc.Success && StealthRegex().Matches(cmd).Count >= 2)
                list.Add(new("powershell-suspicious", AlertSeverity.Medium, "PowerShell pornit ascuns, fără restricții",
                    "PowerShell rulat cu fereastră ascunsă și/sau ocolirea politicii de execuție (-w hidden, -ep bypass, -nop).",
                    "T1059.001 PowerShell"));
        }

        // 2b. Python: cod inline care descarcă / execută / deschide o conexiune inversă
        if (Python.Contains(name) && (Has(" -c ") || Has(" -c\"") || Has("exec(") || Has("eval(")))
        {
            var download = Has("urllib") || Has("requests.") || Has("urlopen") || Has("http://") || Has("https://");
            var exec = Has("exec(") || Has("eval(") || Has("b64decode") || Has("marshal.loads") || Has("subprocess") || Has("os.system");
            var reverse = Has("socket") && (Has("connect(") || Has("pty.spawn") || Has("dup2"));
            if (reverse)
                list.Add(new("python-reverse-shell", AlertSeverity.Critical, "Python: conexiune de control de la distanță (reverse shell)",
                    "Codul Python deschide o conexiune spre exterior și redirecționează un shell prin ea – atacatorul poate controla stația.",
                    "T1059.006 Python, T1071 Application Layer Protocol"));
            else if (download && exec)
                list.Add(new("python-download-exec", AlertSeverity.High, "Python descarcă și rulează cod",
                    "Comandă Python inline care descarcă un conținut de pe internet și îl execută (sau rulează cod codat Base64).",
                    "T1059.006 Python, T1105 Ingress Tool Transfer"));
        }

        // 3. Unelte Windows abuzate (LOLBins)
        if (name == "certutil.exe" && (Has("-urlcache") || Has("-decode") || Has("/urlcache") || Has("-verifyctl")))
            list.Add(new("lolbin-execution", AlertSeverity.High, "certutil folosit pentru descărcare / decodare",
                "certutil.exe (gestionarea certificatelor) e folosit aici pentru a descărca sau decoda fișiere – tehnică clasică de atac.",
                "T1105 Ingress Tool Transfer, T1140 Deobfuscate/Decode Files"));
        if (name == "bitsadmin.exe" && (Has("/transfer") || Has("/addfile") || Has("/setnotifycmdline")))
            list.Add(new("lolbin-execution", AlertSeverity.High, "bitsadmin folosit pentru descărcare",
                "bitsadmin.exe descarcă fișiere sau programează comenzi prin serviciul BITS.", "T1197 BITS Jobs"));
        if (name == "mshta.exe" && (Has("http") || Has("javascript:") || Has("vbscript:")))
            list.Add(new("lolbin-execution", AlertSeverity.High, "mshta rulează cod din internet sau script inline",
                "mshta.exe execută o aplicație HTA de la distanță sau cod JavaScript/VBScript direct din linia de comandă.", "T1218.005 Mshta"));
        if (name == "regsvr32.exe" && (Has("/i:http") || Has("scrobj")))
            list.Add(new("lolbin-execution", AlertSeverity.High, "regsvr32 încarcă un script de la distanță (Squiblydoo)",
                "regsvr32.exe e folosit pentru a rula un scriptlet descărcat, ocolind controlul aplicațiilor.", "T1218.010 Regsvr32"));
        if (name == "rundll32.exe" && (Has("javascript:") || Has("http://") || Has("https://") || Has("url.dll,fileprotocolhandler")))
            list.Add(new("lolbin-execution", AlertSeverity.High, "rundll32 rulează cod neobișnuit",
                "rundll32.exe primește cod JavaScript sau o adresă web în loc de o bibliotecă locală.", "T1218.011 Rundll32"));

        // 4. Pregătire ransomware: ștergerea copiilor de rezervă și a recuperării
        if ((name == "vssadmin.exe" && (Has("delete", "shadows") || Has("resize", "shadowstorage")))
            || (name == "wmic.exe" && Has("shadowcopy", "delete"))
            || (name == "bcdedit.exe" && (Has("recoveryenabled", "no") || Has("bootstatuspolicy", "ignoreallfailures")))
            || (name == "wbadmin.exe" && (Has("delete", "catalog") || Has("delete", "systemstatebackup")))
            || (powershell && Has("win32_shadowcopy") && (Has("delete") || Has("remove-"))))
            list.Add(new("ransomware-prep", AlertSeverity.Critical, "Ștergerea copiilor de rezervă / dezactivarea recuperării",
                "Comanda șterge copiile Shadow Copy, catalogul de backup sau dezactivează recuperarea Windows – pasul tipic de dinaintea criptării de către ransomware.",
                "T1490 Inhibit System Recovery"));

        // 5. Furtul de parole (memoria LSASS, baze SAM / NTDS)
        if (Has("sekurlsa") || Has("lsadump") || Has("mimikatz")
            || (Has("procdump") && Has("lsass")) || (Has("comsvcs") && Has("minidump"))
            || (name == "reg.exe" && Has("save") && (Has("hklm\\sam") || Has("hklm\\security")))
            || Has("ntds.dit"))
            list.Add(new("credential-dumping", AlertSeverity.Critical, "Încercare de furt al parolelor",
                "Linia de comandă extrage parolele / hash-urile din memoria LSASS sau din bazele SAM / NTDS.",
                "T1003 OS Credential Dumping"));

        // 6. Dezactivarea apărării (Defender, firewall)
        if ((powershell && (Has("set-mppreference") && (Has("disable") || Has("exclusion")) || Has("add-mppreference", "exclusion")))
            || (name == "sc.exe" && (Has("stop", "windefend") || Has("config", "windefend")))
            || (name == "netsh.exe" && (Has("firewall", "state off") || Has("opmode disable"))))
            list.Add(new("defense-evasion", AlertSeverity.High, "Dezactivarea protecției (Defender / firewall)",
                "Comanda dezactivează Microsoft Defender, adaugă excepții de scanare sau oprește firewall-ul.",
                "T1562.001 Impair Defenses: Disable or Modify Tools"));

        // 7. Ștergerea jurnalelor de evenimente
        if ((name == "wevtutil.exe" && (Has(" cl ") || lc.EndsWith(" cl") || Has("clear-log")))
            || (powershell && (Has("clear-eventlog") || Has("remove-eventlog"))))
            list.Add(new("log-clearing", AlertSeverity.High, "Ștergerea jurnalelor Windows",
                "Jurnalele de evenimente sunt șterse – un atacator își acoperă urmele.", "T1070.001 Clear Windows Event Logs"));

        // 8. Conturi noi / adăugate la administratori
        if ((name is "net.exe" or "net1.exe") && (Has("user", "/add") || Has("localgroup", "admin", "/add")))
            list.Add(new("account-manipulation", AlertSeverity.High, "Cont nou sau adăugat la administratori",
                "S-a creat un cont local sau un cont a fost adăugat într-un grup de administratori.",
                "T1136.001 Create Local Account, T1098 Account Manipulation"));

        // 9. Persistență din linia de comandă (sarcini programate, chei Run, servicii)
        if (parent != "msiexec.exe" &&
            ((name == "schtasks.exe" && Has("/create"))
             || (name == "reg.exe" && Has("add") && (Has("\\currentversion\\run") || Has("\\winlogon")))
             || (name == "sc.exe" && (Has("create") || Has("binpath=")))
             || (powershell && (Has("register-scheduledtask") || Has("new-service")))))
            list.Add(new("persistence-command", AlertSeverity.Medium, "Program configurat să pornească automat",
                "Comanda creează o sarcină programată, o cheie Run sau un serviciu – programul va porni automat la fiecare pornire / logare.",
                "T1053.005 Scheduled Task, T1547.001 Registry Run Keys, T1543.003 Windows Service"));

        // 10. Script sau executabil pornit din Descărcări / Temp de un shell, script sau document
        if (ScriptHosts.Contains(name) && UserDirs.Any(lc.Contains))
            list.Add(new("script-from-download", AlertSeverity.High, $"Script rulat din Descărcări / Temp ({p.Name})",
                "Un script (.vbs, .js, .hta, .py…) din dosarul de descărcări, Temp sau atașamentele Outlook – metodă frecventă de infectare prin e-mail.",
                Python.Contains(name) ? "T1059.006 Python, T1204.002 Malicious File" : "T1059.005 Visual Basic, T1204.002 Malicious File"));
        else if (UserDirs.Any(path.Contains) && (Office.Contains(parent) || ScriptHosts.Contains(parent) || Terminals.Contains(parent)))
            list.Add(new("dropper-execution", AlertSeverity.High, $"Executabil descărcat pornit de {p.ParentName}",
                $"{p.Path} (din Descărcări / Temp) a fost pornit de {p.ParentName} – lanț tipic de infectare (document/script → program descărcat).",
                "T1204.002 Malicious File, T1105 Ingress Tool Transfer"));

        return list;
    }

    /// <summary>Decodează o comandă PowerShell -EncodedCommand (UTF-16LE în Base64).</summary>
    public static string? DecodePowerShell(string b64)
    {
        try
        {
            var pad = b64.Length % 4 == 0 ? b64 : b64 + new string('=', 4 - b64.Length % 4);
            var text = Encoding.Unicode.GetString(Convert.FromBase64String(pad));
            return text.Count(c => c < 32 && c is not ('\r' or '\n' or '\t')) > text.Length / 10 ? null : text;
        }
        catch { return null; }
    }

    private static string Short(string s, int max) => s.Length <= max ? s : s[..max] + " …";
}

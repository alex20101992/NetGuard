using System.Text.RegularExpressions;

namespace NetGuard.Shared;

/// <summary>Un program (sau o familie de programe) a cărui pornire poate fi interzisă din dashboard.</summary>
public sealed record LaunchTool(string Id, string Name, string Description, string[] Executables, string Risk);

/// <summary>
/// Controlul pornirii programelor (terminale, interpretoare de scripturi). Regula BlockLaunch are ca valoare fie
/// id-ul unui program din catalog (ex. „powershell”), fie numele unui executabil (ex. „anydesk.exe”).
/// Pe stație, agentul interzice pornirea prin Image File Execution Options (Debugger = agentul în mod „blocat”),
/// cu excepția conturilor de sistem (servicii, actualizări, instalări), care ar fi altfel stricate.
/// </summary>
public static partial class LaunchControl
{
    public static readonly LaunchTool[] Catalog =
    [
        new("cmd", "Command Prompt (CMD)", "Linia de comandă clasică a Windows.", ["cmd.exe"],
            "Folosit în aproape orice atac pentru a rula comenzi, scripturi .bat și unelte descărcate."),
        new("powershell", "Windows PowerShell", "PowerShell 5 și editorul PowerShell ISE.", ["powershell.exe", "powershell_ise.exe"],
            "Cel mai folosit instrument de atacatori: descarcă și rulează cod direct în memorie, fără fișiere."),
        new("pwsh", "PowerShell 7", "PowerShell instalat separat (pwsh).", ["pwsh.exe"],
            "Aceleași riscuri ca Windows PowerShell; uneori folosit pentru a ocoli blocarea acestuia."),
        new("terminal", "Windows Terminal", "Aplicația Terminal (gazdă pentru CMD, PowerShell, WSL).", ["windowsterminal.exe", "wt.exe"],
            "Doar o fereastră pentru alte shell-uri – blochează și CMD / PowerShell pentru efect complet."),
        new("vbs", "Scripturi VBScript / JScript", "Windows Script Host: fișierele .vbs, .vbe, .js, .jse, .wsf.", ["wscript.exe", "cscript.exe"],
            "Atașamentele de e-mail .vbs / .js sunt o metodă clasică de infectare (dropper-e, ransomware)."),
        new("python", "Python", "Interpretorul Python: scripturile .py / .pyw (python, pythonw, lansatorul py).",
            ["python.exe", "pythonw.exe", "py.exe", "pyw.exe"],
            "Un script Python poate descărca și rula cod, fura parole sau date și cripta fișiere; rareori necesar utilizatorilor obișnuiți."),
        new("mshta", "Aplicații HTA (mshta)", "Rulează fișiere .hta și scripturi din pagini web.", ["mshta.exe"],
            "Aproape nefolosit legitim; foarte folosit de malware pentru a rula cod descărcat."),
        new("wsl", "Linux pe Windows (WSL)", "Subsistemul Linux și bash.", ["wsl.exe", "bash.exe", "wslhost.exe"],
            "Shell Linux complet, în afara multor controale Windows."),
        new("regedit", "Editorul de registry", "Regedit și utilitarul reg.exe.", ["regedit.exe", "reg.exe"],
            "Permite modificarea setărilor de securitate și pornirea automată a programelor."),
    ];

    /// <summary>Programe a căror pornire nu poate fi interzisă: ar bloca Windows, logarea sau agentul.</summary>
    public static readonly HashSet<string> Protected = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer.exe", "svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "winlogon.exe", "csrss.exe", "smss.exe",
        "dwm.exe", "conhost.exe", "userinit.exe", "logonui.exe", "sihost.exe", "taskhostw.exe", "ctfmon.exe", "fontdrvhost.exe",
        "runtimebroker.exe", "searchhost.exe", "searchui.exe", "startmenuexperiencehost.exe", "shellexperiencehost.exe",
        "msiexec.exe", "trustedinstaller.exe", "tiworker.exe", "wuauclt.exe", "dllhost.exe", "rundll32.exe", "consent.exe",
        "spoolsv.exe", "audiodg.exe", "msmpeng.exe", "securityhealthservice.exe", "werfault.exe", "system", "registry",
    };

    [GeneratedRegex(@"^[a-z0-9][a-z0-9 _.\-()]{0,95}\.exe$")]
    private static partial Regex ExeNameRegex();

    public static LaunchTool? Tool(string id) => Catalog.FirstOrDefault(t => t.Id == id);

    /// <summary>Executabilele pentru valoarea unei reguli BlockLaunch (deja normalizate).</summary>
    public static string[] Executables(string value) => Tool(value)?.Executables ?? [value];

    /// <summary>Programul din catalog căruia îi aparține un executabil (după nume).</summary>
    public static LaunchTool? ToolForExe(string exe) =>
        Catalog.FirstOrDefault(t => t.Executables.Contains(exe, StringComparer.OrdinalIgnoreCase));

    /// <summary>Normalizează valoarea regulii: id din catalog sau numele unui executabil (fără cale).</summary>
    public static bool TryNormalize(string raw, out string value, out string error)
    {
        value = raw.Trim().Trim('"').ToLowerInvariant();
        error = "";
        if (Tool(value) is not null) return true;
        if (value.Contains('\\') || value.Contains('/')) value = value[(value.LastIndexOfAny(['\\', '/']) + 1)..];
        if (!value.EndsWith(".exe")) value += ".exe";
        if (!ExeNameRegex().IsMatch(value))
        {
            error = "Alege un program din listă sau scrie numele executabilului (ex. anydesk.exe)";
            return false;
        }
        if (Protected.Contains(value) || value.Contains("netguard"))
        {
            error = $"{value} e necesar pentru funcționarea Windows (sau a agentului) și nu poate fi blocat";
            return false;
        }
        return true;
    }
}

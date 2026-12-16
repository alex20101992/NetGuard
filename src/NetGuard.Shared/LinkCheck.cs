namespace NetGuard.Shared;

/// <summary>Verificarea site-urilor cu VirusTotal, transmisă agenților în politica semnată.</summary>
public sealed record LinkCheckSettings
{
    /// <summary>true = agentul verifică site-urile necunoscute înainte de a le deschide (și le blochează pe cele periculoase).</summary>
    public bool BlockBeforeOpen { get; init; }
    /// <summary>Cât așteaptă agentul verdictul înainte de a lăsa site-ul să se deschidă (fail-open).</summary>
    public int TimeoutMs { get; init; } = 3000;
}

/// <summary>
/// Verificarea linkului complet înainte de deschidere (nu doar a domeniului): extensia NetGuard pentru Chrome / Edge și
/// linkurile deschise din programe (linia de comandă a browserului). Transmisă agenților în politica semnată.
/// </summary>
public sealed record UrlCheckSettings
{
    public bool Enabled { get; init; }
    /// <summary>Cât așteaptă extensia verdictul (inclusiv scanarea VirusTotal a unui link nou).</summary>
    public int WaitSeconds { get; init; } = 45;
    /// <summary>true = linkul care nu a putut fi verificat la timp e blocat; false = se deschide (implicit).</summary>
    public bool FailClosed { get; init; }
    /// <summary>Instalarea forțată a extensiei în Chrome și Edge (prin politicile browserelor).</summary>
    public bool ForceInstallExtension { get; init; }
    /// <summary>ID-ul extensiei (cel din magazin, dacă e publicată acolo) și adresa de actualizare.</summary>
    public string ExtensionId { get; init; } = UrlTools.DefaultExtensionId;
    public string ExtensionUpdateUrl { get; init; } = UrlTools.StoreUpdateUrl;
    /// <summary>Descărcările de pe linkuri / site-uri periculoase sunt oprite (extensia) sau puse imediat în carantină (agentul).</summary>
    public bool BlockDownloads { get; init; }
    /// <summary>Fișierele descărcate rămân urmărite: dacă sursa sau fișierul sunt detectate ulterior ca periculoase, sunt mutate în carantină.</summary>
    public bool RemoveDownloads { get; init; }
    /// <summary>Câte zile e urmărit un fișier descărcat (pentru eliminarea ulterioară).</summary>
    public int DownloadWatchDays { get; init; } = 7;
    /// <summary>„all” = orice link nou din browser; „listed” = doar linkurile deschise din site-urile din SourceSites (ex. e-mail web).</summary>
    public string SourceMode { get; init; } = UrlTools.SourceAll;
    /// <summary>Site-urile sursă (ex. gmail.com, mail.exemplu.md): linkurile deschise din ele (și subdomeniile lor) sunt verificate.</summary>
    public List<string> SourceSites { get; init; } = [];
    /// <summary>Verifică și linkurile deschise din programe (Outlook, Word, PDF, Telegram…) – linia de comandă a browserului.</summary>
    public bool CheckLaunchLinks { get; init; } = true;
}

/// <summary>Un fișier descărcat, trimis de agent la verificare (sursa din Mark-of-the-Web + amprenta fișierului).</summary>
public sealed record DownloadCheckItem(string Id, string Path, string? Url, string? Referrer, string? Sha256, long Size, string? User);

/// <summary>Verdictul pentru un fișier descărcat: periculos dacă linkul, pagina de pe care a fost descărcat sau fișierul sunt periculoase.</summary>
public sealed record DownloadVerdict(string Id, string Verdict, string? Reason, bool Pending, string? Source);

/// <summary>Ce a făcut agentul / extensia cu o descărcare periculoasă (pentru alertă și istoricul din dashboard).</summary>
public sealed record DownloadEventReport(string Action, string FileName, string? Path, string? Url, string? Referrer, string? Sha256, long Size,
    string? User, string? Reason, string? QuarantinePath, DateTime DownloadedAt)
{
    /// <summary>cancelled = oprită în browser; quarantined = mutată în carantină imediat; removed = eliminată ulterior (detectare târzie).</summary>
    public static readonly string[] Actions = ["cancelled", "quarantined", "removed"];
}

/// <summary>Verdictul pentru un link complet. Pending = scanarea VirusTotal e în curs (se întreabă din nou).</summary>
public sealed record UrlVerdict(string Url, string Verdict, int Malicious, int Total, string? Reason, bool Pending, string Source)
{
    public const string Pending_ = "pending";
}

public sealed record UrlCheckRequest(string Url, string Source, string? User = null, string? Browser = null);

/// <summary>Normalizarea linkurilor (pentru cache și potrivire) și recunoașterea browserelor.</summary>
public static class UrlTools
{
    /// <summary>ID-ul extensiei NetGuard (fix, din cheia publică din manifest).</summary>
    public const string DefaultExtensionId = "kodhebkifgckpbgjnmhbjcdoaljhalfp";
    /// <summary>Adresa de actualizare a magazinului Chrome (pentru extensia publicată în Chrome Web Store).</summary>
    public const string StoreUpdateUrl = "https://clients2.google.com/service/update2/crx";
    public const string SourceAll = "all";
    public const string SourceListed = "listed";

    /// <summary>
    /// Adresele reale ale serviciilor de e-mail web: „gmail.com” se deschide la mail.google.com, Outlook la outlook.office.com etc.
    /// Site-ul indicat de administrator acoperă și aceste adrese.
    /// </summary>
    public static readonly Dictionary<string, string[]> SourceAliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["gmail.com"] = ["mail.google.com"],
        ["outlook.com"] = ["outlook.live.com", "outlook.office.com", "outlook.office365.com"],
        ["hotmail.com"] = ["outlook.live.com"],
        ["live.com"] = ["outlook.live.com"],
        ["office.com"] = ["outlook.office.com", "outlook.office365.com"],
        ["yahoo.com"] = ["mail.yahoo.com"],
        ["yandex.ru"] = ["mail.yandex.ru"],
        ["yandex.com"] = ["mail.yandex.com"],
        ["mail.ru"] = ["e.mail.ru", "octavius.mail.ru"],
    };

    /// <summary>Lista normalizată (litere mici, fără http:// și /cale) plus adresele reale ale serviciilor de e-mail cunoscute.</summary>
    public static List<string> ExpandSources(IEnumerable<string> sites)
    {
        var set = new List<string>();
        foreach (var raw in sites)
        {
            var s = NormalizeSite(raw);
            if (s is null) continue;
            if (!set.Contains(s)) set.Add(s);
            if (SourceAliases.TryGetValue(s, out var extra)) foreach (var e in extra) if (!set.Contains(e)) set.Add(e);
        }
        return set;
    }

    /// <summary>„https://Mail.Exemplu.md/owa/” → „mail.exemplu.md”; null dacă nu e un nume de site valid.</summary>
    public static string? NormalizeSite(string? raw)
    {
        var s = (raw ?? "").Trim().ToLowerInvariant();
        if (s.Length == 0) return null;
        if (s.Contains("://")) s = Uri.TryCreate(s, UriKind.Absolute, out var u) ? u.Host : "";
        s = s.Split('/', '?', '#')[0].TrimEnd('.');
        if (s.StartsWith("*.")) s = s[2..];
        if (s.StartsWith("www.")) s = s[4..];
        return s.Length is > 0 and <= 253 && RuleValidator.IsValidDomain(s) ? s : null;
    }

    /// <summary>Site-ul (sau un subdomeniu al lui) e în listă?</summary>
    public static bool FromSource(string host, IEnumerable<string> sites) =>
        sites.Any(s => host.Equals(s, StringComparison.OrdinalIgnoreCase) || host.EndsWith("." + s, StringComparison.OrdinalIgnoreCase));

    public static readonly HashSet<string> Browsers = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "iexplore.exe", "browser.exe", "yandex.exe", "waterfox.exe", "librewolf.exe"
    };

    /// <summary>Forma canonică: schema și numele cu litere mici, fără fragment (#…) și fără portul implicit. Null dacă nu e http(s).</summary>
    public static string? Normalize(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw) || raw.Length > 4096) return null;
        if (!Uri.TryCreate(raw.Trim(), UriKind.Absolute, out var u) || u.Scheme is not ("http" or "https") || u.Host.Length == 0) return null;
        var b = new UriBuilder(u) { Fragment = "", Host = u.Host.ToLowerInvariant().TrimEnd('.') };
        if (u.IsDefaultPort) b.Port = -1;
        var s = b.Uri.AbsoluteUri;
        return s;
    }

    public static string? Host(string url) => Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.Host.ToLowerInvariant().TrimEnd('.') : null;

    /// <summary>Linkurile http(s) din linia de comandă a unui browser (pornit de un program la clic pe un link).</summary>
    public static IEnumerable<string> UrlsInCommandLine(string? commandLine)
    {
        if (string.IsNullOrEmpty(commandLine) || commandLine.Contains("--type=", StringComparison.Ordinal)) yield break;
        foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(commandLine,
                     @"https?://[^\s""<>]+", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
            if (Normalize(m.Value.TrimEnd('\'', ')')) is { } n) yield return n;
    }

    /// <summary>SHA-256 hex (litere mici) – identificatorul VirusTotal al unui URL; nu dezvăluie linkul.</summary>
    public static string Hash(string url) =>
        Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(url))).ToLowerInvariant();
}

/// <summary>Răspunsul serverului la întrebarea agentului „e periculos acest site?”.</summary>
public sealed record DomainVerdict(string Domain, string Verdict, int Malicious, int Total, bool Cached)
{
    public const string Clean = "clean", Malicious_ = "malicious", Suspicious = "suspicious", Unknown = "unknown", Disabled = "disabled";
}

/// <summary>Domeniul „de bază” (înregistrabil) al unui nume, pentru verificări de reputație.</summary>
public static class DomainUtil
{
    // Sufixe publice de două niveluri frecvente (aproximare a Public Suffix List pentru verificări de reputație)
    private static readonly HashSet<string> SecondLevel = ["com", "net", "org", "gov", "edu", "ac", "co", "or", "ne", "go", "info", "nom", "ltd", "plc", "sch", "mil"];

    // Platforme pe care oricine își poate publica pagini: reputația domeniului de bază nu spune nimic despre subdomeniu
    private static readonly string[] SharedHosting =
    [
        "blogspot.com", "github.io", "web.app", "firebaseapp.com", "pages.dev", "workers.dev", "netlify.app", "vercel.app",
        "herokuapp.com", "azurewebsites.net", "wixsite.com", "weebly.com", "r2.dev", "s3.amazonaws.com", "glitch.me",
        "repl.co", "ngrok-free.app", "ngrok.io", "trycloudflare.com", "duckdns.org", "000webhostapp.com", "sharepoint.com",
        "blob.core.windows.net", "web.core.windows.net", "googleusercontent.com", "appspot.com", "onrender.com", "surge.sh",
        "webflow.io", "framer.app", "carrd.co", "square.site", "mystrikingly.com", "godaddysites.com", "ddns.net", "no-ip.org"
    ];

    public static string BaseDomain(string name)
    {
        name = name.Trim().TrimEnd('.').ToLowerInvariant();
        foreach (var suffix in SharedHosting)
            if (name.EndsWith("." + suffix, StringComparison.Ordinal))
            {
                // păstrăm subdomeniul utilizatorului: ceva.github.io, x.y.blob.core.windows.net → primul nivel sub platformă
                var prefix = name[..^(suffix.Length + 1)];
                var last = prefix.LastIndexOf('.');
                return (last < 0 ? prefix : prefix[(last + 1)..]) + "." + suffix;
            }
        var labels = name.Split('.');
        if (labels.Length <= 2) return name;
        var take = labels[^1].Length == 2 && SecondLevel.Contains(labels[^2]) ? 3 : 2;
        return string.Join('.', labels[^take..]);
    }

    /// <summary>Nume locale / de rețea internă: nu se verifică extern.</summary>
    public static bool IsInternal(string name)
    {
        name = name.TrimEnd('.').ToLowerInvariant();
        return !name.Contains('.') || System.Net.IPAddress.TryParse(name, out _)
            || name.EndsWith(".local") || name.EndsWith(".lan") || name.EndsWith(".home") || name.EndsWith(".internal")
            || name.EndsWith(".arpa") || name.EndsWith(".localdomain") || name.EndsWith(".corp") || name.EndsWith(".intranet")
            || name.EndsWith(".test") || name.EndsWith(".invalid") || name.EndsWith(".localhost") || name.EndsWith(".home.arpa");
    }
}

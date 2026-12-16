using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace NetGuard.Shared;

/// <summary>
/// Șablonul paginii afișate utilizatorului când accesează un site blocat. Editat de administrator în
/// dashboard, transmis agenților în politica semnată (nu poate fi modificat pe stație).
/// </summary>
public sealed record BlockPageTemplate
{
    /// <summary>false = site-urile blocate pur și simplu nu se încarcă (comportamentul vechi).</summary>
    public bool Enabled { get; init; } = true;
    public string Title { get; init; } = "Acces blocat";
    public string Message { get; init; } =
        "Accesul la acest site a fost restricționat de administratorul rețelei, în conformitate cu politica de " +
        "securitate și de utilizare a resurselor IT a organizației.";
    public string? SecondaryMessage { get; init; } =
        "Dacă accesul la acest site este necesar pentru activitatea dumneavoastră profesională, puteți solicita " +
        "deblocarea. Cererea va fi analizată de administrator.";
    /// <summary>Numele organizației, afișat în antet și în subsol.</summary>
    public string? Organization { get; init; }
    public string? ContactEmail { get; init; }
    public string? ContactPhone { get; init; }
    /// <summary>Păstrată pentru compatibilitate; pagina folosește designul de avertizare (roșu).</summary>
    public string AccentColor { get; init; } = "#b3191b";
    /// <summary>Logo ca data URI (PNG, JPEG, WebP sau SVG), max. ~150 KB.</summary>
    public string? LogoDataUri { get; init; }
    /// <summary>Afișează site-ul, motivul, stația și ora (utile pentru suport).</summary>
    public bool ShowDetails { get; init; } = true;
    /// <summary>Utilizatorul poate trimite din pagină o cerere de deblocare (apare ca alertă în dashboard).</summary>
    public bool AllowUnblockRequest { get; init; } = true;
    public string? Footer { get; init; }
}

/// <summary>Datele concrete ale unei afișări (ce site, de ce, pe ce stație).</summary>
public sealed record BlockPageContext
{
    public string Domain { get; init; } = "";
    /// <summary>Motivul, pentru utilizator: ex. „Categoria: Rețele sociale”, „Regulă: Program de lucru”.</summary>
    public string? Reason { get; init; }
    public string? Hostname { get; init; }
    public DateTimeOffset Time { get; init; } = DateTimeOffset.Now;
    /// <summary>Cod scurt pentru suport (același site + stație + zi → același cod).</summary>
    public string? Reference { get; init; }
    /// <summary>Token anti-CSRF pentru formularul de cerere (null = formular ascuns).</summary>
    public string? RequestToken { get; init; }
    /// <summary>null = formular; true = cerere trimisă; false = trimiterea a eșuat.</summary>
    public bool? RequestSent { get; init; }
    public string? RequestError { get; init; }
    /// <summary>Butonul „Părăsește pagina” (pagina afișată de extensia de browser, care îi leagă acțiunea).</summary>
    public bool LeaveButton { get; init; }
}

public static partial class BlockPage
{
    /// <summary>Calea locală (pe domeniul blocat) la care formularul trimite cererea de deblocare.</summary>
    public const string RequestPath = "/.netguard/unblock-request";
    public const int MaxLogoLength = 200_000;

    [GeneratedRegex("^#[0-9a-fA-F]{6}$")]
    private static partial Regex ColorRegex();

    [GeneratedRegex(@"^data:image/(png|jpeg|webp|svg\+xml);base64,[A-Za-z0-9+/]+={0,2}$")]
    private static partial Regex LogoRegex();

    [GeneratedRegex(@"^[^@\s<>""']{1,64}@[^@\s<>""']{1,255}$")]
    private static partial Regex EmailRegex();

    public static string? Validate(BlockPageTemplate t)
    {
        if (string.IsNullOrWhiteSpace(t.Title) || t.Title.Length > 120) return "Titlul e obligatoriu (max. 120 de caractere)";
        if (string.IsNullOrWhiteSpace(t.Message) || t.Message.Length > 2000) return "Mesajul e obligatoriu (max. 2000 de caractere)";
        if (t.SecondaryMessage?.Length > 2000) return "Mesajul secundar are max. 2000 de caractere";
        if (t.Organization?.Length > 120) return "Numele organizației are max. 120 de caractere";
        if (t.Footer?.Length > 500) return "Subsolul are max. 500 de caractere";
        if (!ColorRegex().IsMatch(t.AccentColor)) return "Culoare invalidă (#rrggbb)";
        if (!string.IsNullOrEmpty(t.ContactEmail) && !EmailRegex().IsMatch(t.ContactEmail)) return "Adresă de e-mail invalidă";
        if (t.ContactPhone?.Length > 40) return "Telefonul are max. 40 de caractere";
        if (!string.IsNullOrEmpty(t.LogoDataUri) && (t.LogoDataUri.Length > MaxLogoLength || !LogoRegex().IsMatch(t.LogoDataUri)))
            return "Logo invalid: PNG, JPEG, WebP sau SVG de max. 150 KB";
        return null;
    }

    public const string LeaveButtonId = "ng-leave";

    /// <summary>
    /// Șablonul administratorului (stil, organizație, contact, logo) cu textul pentru un link periculos:
    /// aici nu e o restricție de politică, ci malware/phishing, deci fără cerere de deblocare.
    /// </summary>
    public static BlockPageTemplate ForMaliciousLink(BlockPageTemplate? t) => (t ?? new BlockPageTemplate()) with
    {
        Enabled = true,
        Title = "Link periculos",
        Message = "Pagina conține malware sau phishing și a fost blocată pentru protecția dumneavoastră și a rețelei organizației.\n" +
                  "Nu introduceți date (parole, carduri) și nu descărcați fișiere de pe această pagină.",
        SecondaryMessage = null,
        AllowUnblockRequest = false
    };

    /// <summary>Același șablon, pentru o descărcare oprită (fișier de pe un link / site periculos).</summary>
    public static BlockPageTemplate ForMaliciousDownload(BlockPageTemplate? t, string fileName) => ForMaliciousLink(t) with
    {
        Title = "Descărcare blocată",
        Message = $"Fișierul „{fileName}” provine de pe un link periculos (malware / phishing), iar descărcarea a fost oprită pentru " +
                  "protecția dumneavoastră și a rețelei organizației.\nNu încercați să descărcați fișierul din altă sursă și nu îl deschideți dacă îl primiți pe altă cale."
    };

    /// <summary>Cod de referință scurt și stabil (site + stație + zi), ușor de dictat la telefon.</summary>
    public static string Reference(string domain, string? hostname, DateTimeOffset time)
    {
        var hash = System.Security.Cryptography.SHA256.HashData(Encoding.UTF8.GetBytes($"{domain}|{hostname}|{time:yyyyMMdd}"));
        return "NG-" + Convert.ToHexString(hash, 0, 3);
    }

    /// <summary>
    /// Pagina HTML completă, autonomă (CSS inline, fără JavaScript, fără resurse externe), în stil de avertizare:
    /// fundal roșu, mesaj sobru, fără câmpuri de completat. Toate valorile sunt codificate HTML; logo-ul e validat.
    /// </summary>
    public static string Render(BlockPageTemplate t, BlockPageContext c)
    {
        static string E(string? s) => WebUtility.HtmlEncode(s ?? "");
        static string Paragraphs(string? s, string css = "") => string.Join("", (s ?? "").Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(p => $"<p{(css.Length > 0 ? $" class=\"{css}\"" : "")}>{E(p)}</p>"));

        var logo = !string.IsNullOrEmpty(t.LogoDataUri) && LogoRegex().IsMatch(t.LogoDataUri) && t.LogoDataUri.Length <= MaxLogoLength
            ? $"<span class=\"logo\"><img src=\"{t.LogoDataUri}\" alt=\"{E(t.Organization)}\"></span>" : "";
        var org = string.IsNullOrWhiteSpace(t.Organization) ? "" : $"<span class=\"org\">{E(t.Organization)}</span>";

        var sb = new StringBuilder(8192);
        sb.Append($$"""
<!DOCTYPE html>
<html lang="ro"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<meta name="color-scheme" content="only light">
<title>{{E(t.Title)}} – {{E(c.Domain)}}</title>
<style>
*{box-sizing:border-box}
html,body{margin:0;min-height:100%}
body{min-height:100vh;display:flex;flex-direction:column;font-family:"Segoe UI",system-ui,-apple-system,Roboto,Arial,sans-serif;color:#fff;
background:#8f1414 linear-gradient(160deg,#b3191b 0%,#8f1414 45%,#5c0b0b 100%)}
.stripe{height:10px;background:repeating-linear-gradient(-45deg,#111 0 18px,#f5c400 18px 36px)}
header{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:16px 32px;border-bottom:1px solid rgba(255,255,255,.14)}
.brand{display:flex;align-items:center;gap:12px}
.logo{display:inline-flex;background:#fff;border-radius:8px;padding:6px 10px}
.logo img{max-height:30px;max-width:160px;display:block}
.org{font-weight:600;font-size:15px;letter-spacing:.02em}
.tag{font-size:11.5px;font-weight:700;letter-spacing:.14em;text-transform:uppercase;border:1px solid rgba(255,255,255,.55);border-radius:4px;padding:4px 10px}
main{flex:1;display:flex;align-items:center;justify-content:center;padding:32px 20px}
.box{max-width:760px;width:100%;text-align:center}
.icon{width:104px;height:104px;margin:0 auto 26px;display:grid;place-items:center;border-radius:50%;background:#fff;color:#b3191b;
box-shadow:0 0 0 10px rgba(255,255,255,.12),0 0 0 22px rgba(255,255,255,.06),0 18px 40px rgba(0,0,0,.35)}
.kicker{font-size:13px;font-weight:700;letter-spacing:.24em;text-transform:uppercase;opacity:.85;margin-bottom:10px}
h1{font-size:40px;line-height:1.15;margin:0 0 18px;font-weight:800;letter-spacing:-.01em;text-transform:uppercase}
.domain{display:inline-block;font:600 18px ui-monospace,Consolas,"Cascadia Mono",monospace;background:rgba(0,0,0,.35);border:1px solid rgba(255,255,255,.35);
border-radius:8px;padding:8px 18px;margin:0 0 24px;word-break:break-all}
.msg p{font-size:17px;line-height:1.65;margin:0 auto 12px;max-width:640px;color:#fff}
.msg p.sec{font-size:15px;opacity:.88}
.logged{display:inline-flex;align-items:center;gap:8px;margin-top:8px;font-size:13.5px;font-weight:600;background:rgba(0,0,0,.28);border-radius:999px;padding:7px 16px}
.logged i{width:8px;height:8px;border-radius:50%;background:#f5c400;display:inline-block}
.details{margin:28px auto 0;max-width:600px;text-align:left;background:rgba(0,0,0,.28);border:1px solid rgba(255,255,255,.18);border-radius:12px;overflow:hidden}
.details div{display:grid;grid-template-columns:150px 1fr;gap:12px;padding:10px 18px;font-size:14px;border-top:1px solid rgba(255,255,255,.1)}
.details div:first-child{border-top:0}
.details dt{opacity:.75}.details dd{margin:0;font-weight:600;word-break:break-word}
.actions{margin-top:28px}
button{background:#fff;color:#8f1414;border:0;border-radius:8px;padding:13px 28px;font-weight:700;font-size:15px;font-family:inherit;cursor:pointer;
box-shadow:0 8px 20px rgba(0,0,0,.25)}
button:hover{background:#fde8e8}
.hint{font-size:13px;opacity:.8;margin-top:10px}
.ok,.err{margin:28px auto 0;max-width:600px;padding:14px 18px;border-radius:10px;font-size:14.5px;text-align:left}
.ok{background:#fff;color:#14532d;border-left:6px solid #16a34a}
.err{background:#fff;color:#7f1d1d;border-left:6px solid #f5c400}
.contact{margin-top:26px;font-size:14px;opacity:.95}
.contact a{color:#fff;font-weight:700}
footer{text-align:center;font-size:12px;padding:16px;opacity:.75;border-top:1px solid rgba(255,255,255,.14)}
@media (max-width:600px){h1{font-size:28px} .details div{grid-template-columns:1fr;gap:2px} header{padding:14px 18px} }
</style></head>
<body>
<div class="stripe"></div>
<header><div class="brand">{{logo}}{{org}}</div><span class="tag">Securitate IT</span></header>
<main><div class="box">
<div class="icon"><svg width="56" height="56" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M7.86 2h8.28L22 7.86v8.28L16.14 22H7.86L2 16.14V7.86z"/><path d="M12 7v6"/><path d="M12 17h.01"/></svg></div>
<div class="kicker">Avertisment de securitate</div>
<h1>{{E(t.Title)}}</h1>
<div class="domain">{{E(c.Domain)}}</div>
<div class="msg">{{Paragraphs(t.Message)}}
""");
        if (!string.IsNullOrWhiteSpace(t.SecondaryMessage) && c.RequestSent is not true)
            sb.Append(Paragraphs(t.SecondaryMessage, "sec"));
        sb.Append("</div><div class=\"logged\"><i></i>Încercarea de acces a fost înregistrată</div>");

        if (t.ShowDetails)
        {
            sb.Append("<dl class=\"details\">");
            void Row(string k, string? v) { if (!string.IsNullOrWhiteSpace(v)) sb.Append($"<div><dt>{k}</dt><dd>{E(v)}</dd></div>"); }
            Row("Motiv", c.Reason);
            Row("Stație", c.Hostname);
            Row("Data și ora", c.Time.ToString("dd.MM.yyyy HH:mm"));
            Row("Cod referință", c.Reference);
            sb.Append("</dl>");
        }

        if (c.LeaveButton)
            sb.Append($"<div class=\"actions\"><button type=\"button\" id=\"{LeaveButtonId}\">Părăsește pagina</button></div>");

        if (c.RequestSent is true)
            sb.Append("<div class=\"ok\"><b>Cererea de deblocare a fost transmisă administratorului.</b><br>Solicitarea va fi analizată. " +
                      "Dacă este aprobată, site-ul va deveni accesibil în câteva minute.</div>");
        else if (c.RequestSent is false)
            sb.Append($"<div class=\"err\"><b>Cererea nu a putut fi transmisă.</b><br>{E(c.RequestError ?? "Încercați din nou mai târziu sau contactați administratorul.")}</div>");
        else if (t.AllowUnblockRequest && c.RequestToken is not null)
            sb.Append($"""
<form class="actions" method="post" action="{RequestPath}">
<input type="hidden" name="token" value="{E(c.RequestToken)}">
<button type="submit">Solicită deblocarea</button>
<div class="hint">Administratorul primește automat site-ul, stația și ora accesului.</div>
</form>
""");

        if (!string.IsNullOrWhiteSpace(t.ContactEmail) || !string.IsNullOrWhiteSpace(t.ContactPhone))
        {
            sb.Append("<div class=\"contact\">Asistență: departamentul IT");
            if (!string.IsNullOrWhiteSpace(t.ContactEmail))
            {
                var subject = Uri.EscapeDataString($"Site blocat: {c.Domain}" + (c.Reference is null ? "" : $" ({c.Reference})"));
                sb.Append($" · <a href=\"mailto:{E(t.ContactEmail)}?subject={E(subject)}\">{E(t.ContactEmail)}</a>");
            }
            if (!string.IsNullOrWhiteSpace(t.ContactPhone)) sb.Append($" · tel. <b>{E(t.ContactPhone)}</b>");
            sb.Append("</div>");
        }

        var footer = !string.IsNullOrWhiteSpace(t.Footer) ? E(t.Footer)
            : (string.IsNullOrWhiteSpace(t.Organization) ? "" : E(t.Organization) + " · ") + "Protejat de NetGuard";
        sb.Append($"</div></main><footer>{footer}</footer></body></html>");
        return sb.ToString();
    }
}

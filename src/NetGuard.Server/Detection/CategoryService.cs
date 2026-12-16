using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using NetGuard.Shared;

namespace NetGuard.Server.Detection;

/// <summary>O sursă originală dintr-o listă agregată (proiect, pagină, licență).</summary>
public sealed record CategoryOrigin(string Name, string Homepage, string License);

public sealed record SiteCategory(string Id, string Name, string Url, string Source)
{
    public string Description { get; init; } = "";
    public string Homepage { get; init; } = "";
    /// <summary>Cât de des e actualizată lista de autorii ei (serverul NetGuard o descarcă la 24 h).</summary>
    public string Frequency { get; init; } = "";
    public CategoryOrigin[] Origins { get; init; } = [];
    /// <summary>Observații importante (licențe necomerciale, sursă neactualizată etc.).</summary>
    public string? Note { get; init; }
}

public sealed record CategoryStatus(string Id, string Name, string Source, int Count, DateTime? UpdatedAt, string? Error, string? Sha256);

/// <summary>
/// Categorii de site-uri pentru filtrul DNS al agenților, din liste publice întreținute de comunitate.
/// Serverul le descarcă, le normalizează (un domeniu valid pe linie, sortat, fără duplicate) și le
/// servește agenților; hash-ul SHA-256 al fiecărei liste intră în politica semnată.
/// </summary>
public sealed class CategoryService(IHttpClientFactory http, IConfiguration config, IWebHostEnvironment env,
    ILogger<CategoryService> log) : BackgroundService
{
    private const string Hosts = "https://raw.githubusercontent.com/StevenBlack/hosts/master/";

    private const string StevenBlack = "https://github.com/StevenBlack/hosts";

    // Metadatele surselor sunt cele publicate de proiecte (ex. extensions/*/update.json și data/*/update.json din StevenBlack/hosts)
    public static readonly SiteCategory[] All =
    [
        new("ads", "Reclame și urmărire (tracking)", Hosts + "hosts", "StevenBlack/hosts")
        {
            Description = "Servere de reclame, de urmărire (tracking, analytics publicitar) și domenii de adware/malware cunoscute. " +
                          "Lista „Unified hosts” a proiectului StevenBlack/hosts, care consolidează mai multe liste comunitare și elimină duplicatele.",
            Homepage = StevenBlack, Frequency = "de mai multe ori pe săptămână",
            Origins =
            [
                new("AdAway", "https://adaway.org/", "CC BY 3.0"),
                new("add.2o7Net / add.Dead / add.Risk / add.Spam / UncheckyAds (FadeMind)", "https://github.com/FadeMind/hosts.extras", "MIT"),
                new("Mitchell Krog – Badd Boyz Hosts", "https://github.com/mitchellkrogza/Badd-Boyz-Hosts", "MIT"),
                new("hostsVN (bigdargon)", "https://github.com/bigdargon/hostsVN", "MIT"),
                new("KADhosts", "https://kadantiscam.netlify.app/", "CC BY-SA 4.0"),
                new("MVPS hosts file", "https://winhelp2002.mvps.org/", "CC BY-NC-SA 4.0"),
                new("Dan Pollock – someonewhocares", "https://someonewhocares.org/hosts/", "necomercială, cu atribuire"),
                new("Tiuxo hostlist – ads", "https://github.com/tiuxo/hosts", "CC BY 4.0"),
                new("yoyo.org (Peter Lowe)", "https://pgl.yoyo.org/adservers/", "nespecificată"),
                new("minecraft-hosts", "https://github.com/jamiemansfield/minecraft-hosts", "CC0-1.0"),
                new("Steven Black – listă proprie", StevenBlack, "MIT")
            ],
            Note = "Două surse (MVPS și someonewhocares) au licențe necomerciale. Pentru utilizare într-o firmă, verifică dacă " +
                   "licențele se aplică situației tale (de regulă e permisă utilizarea internă, nu redistribuirea)."
        },
        new("malware", "Malware (distribuție activă)", "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt", "URLhaus (abuse.ch) via malware-filter")
        {
            Description = "Domenii care distribuie activ malware (fișiere infectate, payload-uri, servere de comandă), raportate de comunitatea " +
                          "de securitate în URLhaus (abuse.ch). Proiectul malware-filter transformă baza URLhaus într-o listă de domenii.",
            Homepage = "https://gitlab.com/malware-filter/urlhaus-filter", Frequency = "la fiecare 12 ore",
            Origins =
            [
                new("URLhaus – abuse.ch", "https://urlhaus.abuse.ch/", "CC0 (date)"),
                new("malware-filter / urlhaus-filter", "https://gitlab.com/malware-filter/urlhaus-filter", "vezi pagina proiectului")
            ],
            Note = "Lista conține doar domeniile cu distribuție activă; intrările dispar când URLhaus le marchează inactive."
        },
        new("phishing", "Phishing", "https://openphish.com/feed.txt", "OpenPhish (community)")
        {
            Description = "Pagini de phishing (furt de parole, date bancare) detectate automat de OpenPhish. Feed-ul comunitar conține URL-uri; " +
                          "NetGuard păstrează domeniul fiecăruia.",
            Homepage = "https://openphish.com/", Frequency = "la câteva ore (feed comunitar)",
            Origins = [new("OpenPhish – Community Feed", "https://openphish.com/phishing_feeds.html", "gratuit; condiții pe site-ul OpenPhish")],
            Note = "Phishing-ul e adesea găzduit pe servicii legitime (ex. pagini pe platforme de hosting): blocarea se face pe domeniu, " +
                   "deci poate prinde și alte pagini de pe același domeniu."
        },
        new("adult", "Conținut pentru adulți", Hosts + "alternates/porn-only/hosts", "StevenBlack/hosts")
        {
            Description = "Site-uri cu conținut pornografic. Extensia „porn” a proiectului StevenBlack/hosts, compusă din mai multe liste comunitare.",
            Homepage = StevenBlack + "/tree/master/extensions/porn", Frequency = "ocazional",
            Origins =
            [
                new("Sinfonietta – pornography-hosts / snuff-hosts", "https://github.com/Sinfonietta/hostfiles", "MIT"),
                new("Clefspeare13 – pornhosts", "https://github.com/Clefspeare13/pornhosts", "MIT"),
                new("Tiuxo hostlist – pornography", "https://github.com/tiuxo/hosts", "CC BY 4.0"),
                new("bigdargon – hostsVN adult", "https://github.com/bigdargon/hostsVN/", "MIT"),
                new("brijrajparmar27 – host-sources", "https://github.com/brijrajparmar27/host-sources", "CC BY 4.0")
            ]
        },
        new("gambling", "Jocuri de noroc", Hosts + "alternates/gambling-only/hosts", "StevenBlack/hosts")
        {
            Description = "Cazinouri online, pariuri sportive și alte site-uri de jocuri de noroc. Extensia „gambling” a proiectului StevenBlack/hosts.",
            Homepage = StevenBlack + "/tree/master/extensions/gambling", Frequency = "ocazional",
            Origins =
            [
                new("Sinfonietta – gambling-hosts", "https://github.com/Sinfonietta/hostfiles", "MIT"),
                new("bigdargon – hostsVN gambling", "https://github.com/bigdargon/hostsVN/", "MIT")
            ]
        },
        new("social", "Rețele sociale", Hosts + "alternates/social-only/hosts", "StevenBlack/hosts")
        {
            Description = "Rețele sociale (Facebook, Instagram, TikTok, X/Twitter, LinkedIn, Pinterest etc.) cu domeniile lor tehnice. " +
                          "Extensia „social” a proiectului StevenBlack/hosts.",
            Homepage = StevenBlack + "/tree/master/extensions/social", Frequency = "ocazional",
            Origins = [new("Sinfonietta – social-hosts", "https://github.com/Sinfonietta/hostfiles", "MIT")],
            Note = "Categoria blochează total (inclusiv butoanele și scripturile încorporate pe alte site-uri). Pentru a bloca doar " +
                   "deschiderea unei rețele sociale, folosește o regulă de site („doar pagina”)."
        },
        new("fakenews", "Știri false", Hosts + "alternates/fakenews-only/hosts", "StevenBlack/hosts")
        {
            Description = "Publicații cunoscute pentru știri false, conform colecției comunitare marktron/fakenews " +
                          "(preluată ca extensie „fakenews” în StevenBlack/hosts). Lista e predominant în limba engleză (SUA).",
            Homepage = "https://github.com/marktron/fakenews", Frequency = "ocazional",
            Origins = [new("marktron/fakenews", "https://github.com/marktron/fakenews", "MIT")],
            Note = "Sursa originală e marcată „pause” în StevenBlack/hosts (nu mai e actualizată activ). Nu include site-uri românești."
        },
    ];

    private sealed record ListData(byte[] Content, string Sha256, int Count, DateTime UpdatedAt);

    private readonly ConcurrentDictionary<string, ListData> _lists = new();
    private readonly ConcurrentDictionary<string, string> _errors = new();

    public event Func<Task>? Updated;

    private string Dir => Path.Combine(env.ContentRootPath, "categories");

    public static bool Exists(string id) => All.Any(c => c.Id == id);

    public IReadOnlyList<CategoryStatus> Status() => All.Select(c =>
    {
        var d = _lists.GetValueOrDefault(c.Id);
        return new CategoryStatus(c.Id, c.Name, c.Source, d?.Count ?? 0, d?.UpdatedAt, _errors.GetValueOrDefault(c.Id), d?.Sha256);
    }).ToList();

    public CategoryListInfo? Info(string id)
    {
        var c = All.FirstOrDefault(x => x.Id == id);
        return c is not null && _lists.TryGetValue(id, out var d) ? new CategoryListInfo(id, c.Name, d.Sha256, d.Count) : null;
    }

    public byte[]? Content(string id) => _lists.TryGetValue(id, out var d) ? d.Content : null;

    private readonly ConcurrentDictionary<string, (string Sha, string[] Domains, HashSet<string> Set)> _parsed = new();

    /// <summary>Domeniile unei categorii (sortate), din cache-ul listei curente.</summary>
    public string[] Domains(string id)
    {
        if (!_lists.TryGetValue(id, out var d)) return [];
        if (_parsed.TryGetValue(id, out var p) && p.Sha == d.Sha256) return p.Domains;
        var domains = Encoding.UTF8.GetString(d.Content).Split('\n', StringSplitOptions.RemoveEmptyEntries);
        _parsed[id] = (d.Sha256, domains, domains.ToHashSet(StringComparer.Ordinal));
        return domains;
    }

    /// <summary>Categoriile care conțin numele sau un domeniu părinte (ca filtrul DNS al agentului).</summary>
    public List<(string Category, string MatchedDomain)> Lookup(string name)
    {
        name = name.Trim().TrimEnd('.').ToLowerInvariant();
        var result = new List<(string, string)>();
        foreach (var c in All)
        {
            Domains(c.Id);
            if (!_parsed.TryGetValue(c.Id, out var p)) continue;
            for (var cand = name; ; )
            {
                if (p.Set.Contains(cand)) { result.Add((c.Id, cand)); break; }
                var dot = cand.IndexOf('.');
                if (dot < 0 || cand.IndexOf('.', dot + 1) < 0) break;
                cand = cand[(dot + 1)..];
            }
        }
        return result;
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        Directory.CreateDirectory(Dir);
        foreach (var c in All)
        {
            var path = Path.Combine(Dir, c.Id + ".txt");
            if (File.Exists(path)) Store(c.Id, await File.ReadAllBytesAsync(path, ct), File.GetLastWriteTimeUtc(path));
        }
        if (!config.GetValue("NetGuard:Categories:Enabled", true)) return;
        var hours = config.GetValue("NetGuard:Categories:RefreshHours", 24);
        while (!ct.IsCancellationRequested)
        {
            await RefreshAsync(ct);
            await Task.Delay(TimeSpan.FromHours(hours), ct);
        }
    }

    public async Task RefreshAsync(CancellationToken ct = default)
    {
        var client = http.CreateClient("threatintel");
        var changed = false;
        foreach (var c in All)
        {
            try
            {
                var text = await client.GetStringAsync(c.Url, ct);
                var domains = Parse(text);
                if (domains.Count == 0) throw new InvalidDataException("Listă goală sau format necunoscut");
                var bytes = Encoding.UTF8.GetBytes(string.Join('\n', domains));
                var old = _lists.GetValueOrDefault(c.Id);
                await File.WriteAllBytesAsync(Path.Combine(Dir, c.Id + ".txt"), bytes, ct);
                Store(c.Id, bytes, DateTime.UtcNow);
                _errors.TryRemove(c.Id, out _);
                if (old?.Sha256 != _lists[c.Id].Sha256) changed = true;
                log.LogInformation("Categorie {Id}: {Count} domenii", c.Id, domains.Count);
            }
            catch (Exception ex) when (!ct.IsCancellationRequested)
            {
                _errors[c.Id] = ex.Message;
                log.LogWarning("Categoria {Id} nu a putut fi descărcată: {Message}", c.Id, ex.Message);
            }
        }
        if (changed && Updated is not null) await Updated.Invoke();
    }

    private void Store(string id, byte[] bytes, DateTime updatedAt)
    {
        var count = bytes.Length == 0 ? 0 : bytes.Count(b => b == (byte)'\n') + 1;
        _lists[id] = new ListData(bytes, Convert.ToHexString(SHA256.HashData(bytes)), count, updatedAt);
    }

    /// <summary>Acceptă format hosts ("0.0.0.0 domeniu"), un domeniu pe linie sau URL-uri complete.</summary>
    internal static List<string> Parse(string text)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in text.Split('\n'))
        {
            var line = raw;
            var hash = line.IndexOf('#');
            if (hash >= 0) line = line[..hash];
            line = line.Trim();
            if (line.Length == 0) continue;

            string candidate;
            if (line.Contains("://"))
            {
                if (!Uri.TryCreate(line.Split(' ', '\t')[0], UriKind.Absolute, out var u)) continue;
                candidate = u.Host;
            }
            else
            {
                var parts = line.Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
                candidate = parts[^1];
            }
            candidate = candidate.ToLowerInvariant().TrimEnd('.');
            if (candidate is "localhost" or "localhost.localdomain" or "local" or "broadcasthost" or "0.0.0.0") continue;
            if (System.Net.IPAddress.TryParse(candidate, out _)) continue;
            if (RuleValidator.IsValidDomain(candidate)) set.Add(candidate);
        }
        return set.Order(StringComparer.Ordinal).ToList();
    }
}

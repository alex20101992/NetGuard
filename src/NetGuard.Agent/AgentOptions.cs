namespace NetGuard.Agent;

public sealed class AgentOptions
{
    public const string Section = "NetGuard";

    /// <summary>Adresa serverului (https:// în producție).</summary>
    public string ServerUrl { get; set; } = "http://localhost:5080";

    /// <summary>Token de înrolare (din dashboard → Setări). Folosit doar la prima pornire.</summary>
    public string EnrollmentToken { get; set; } = "";

    /// <summary>
    /// Opțional: amprenta SHA-256 (hex) a certificatului serverului (certificate pinning).
    /// Dacă e setată, agentul acceptă DOAR acest certificat (permite și certificate self-signed).
    /// </summary>
    public string ServerCertSha256 { get; set; } = "";

    /// <summary>
    /// Amprenta SHA-256 (hex) a CA interne NetGuard (dashboard → Setări → mTLS). Cu ea, agentul se poate
    /// înrola prin HTTPS la un server cu certificat emis de CA internă: descarcă CA, verifică amprenta și o fixează.
    /// </summary>
    public string ServerCaSha256 { get; set; } = "";

    /// <summary>Motorul de blocare: "Wfp" (implicit, filtre WFP persistente) sau "WindowsFirewall".</summary>
    public string Enforcement { get; set; } = "Wfp";

    /// <summary>Blocarea domeniilor/categoriilor: "Sinkhole" (filtru DNS local, implicit) sau "Hosts".</summary>
    public string DnsFilter { get; set; } = "Sinkhole";

    /// <summary>Cu filtrul DNS activ: blochează DNS-ul direct (port 53) al aplicațiilor, ca filtrul să nu fie ocolit.</summary>
    public bool StrictDns { get; set; } = true;

    /// <summary>Servere DNS pentru forward (implicit cele configurate pe plăcile de rețea).</summary>
    public string[] DnsUpstreams { get; set; } = [];

    /// <summary>Permite HTTP necriptat către un server non-local. NU activa în producție.</summary>
    public bool AllowInsecureHttp { get; set; }

    public int PollIntervalMs { get; set; } = 1000;
    public int UploadIntervalSeconds { get; set; } = 5;
    public int SnapshotIntervalSeconds { get; set; } = 15;
    public int PolicyResyncSeconds { get; set; } = 60;

    /// <summary>
    /// Pagina de blocare: site-urile blocate de filtrul DNS afișează un mesaj („blocat de administrator”)
    /// în loc de o eroare de conexiune. Șablonul vine de la server; aici se poate dezactiva local.
    /// </summary>
    public bool BlockPage { get; set; } = true;

    /// <summary>Pagina și pe HTTPS: instalează pe stație un CA local (doar pentru autentificare server, pathLen 0).</summary>
    public bool BlockPageHttps { get; set; } = true;

    /// <summary>Adresa loopback pe care ascultă pagina de blocare (porturile 80 și 443).</summary>
    public string BlockPageAddress { get; set; } = "127.78.71.1";

    /// <summary>Portul local (127.0.0.1) prin care extensia NetGuard din browser întreabă agentul; 0 = dezactivat.</summary>
    public int ExtensionBridgePort { get; set; } = 48653;

    /// <summary>Include conexiunile loopback (127.0.0.1 / ::1) – de obicei zgomot.</summary>
    public bool IncludeLoopback { get; set; }

    /// <summary>Include traficul UDP multicast/broadcast (SSDP, mDNS, LLMNR) – de obicei zgomot.</summary>
    public bool IncludeMulticast { get; set; }

    /// <summary>
    /// Trimite la server linia de comandă a proceselor care folosesc rețeaua (util în investigații;
    /// poate conține date sensibile – dezactivează dacă politica internă nu o permite).
    /// </summary>
    public bool CollectCommandLines { get; set; } = true;

    /// <summary>Monitorizează toate pornirile de procese (linie de comandă, părinte, cont) și programele cu pornire automată.</summary>
    public bool MonitorProcesses { get; set; } = true;

    /// <summary>Loghează primele evenimente ETW brute (diagnostic).</summary>
    public bool EtwDebug { get; set; }

    /// <summary>Număr maxim de evenimente păstrate pe disc cât serverul e indisponibil.</summary>
    public int OfflineQueueMaxEvents { get; set; } = 500_000;

    /// <summary>
    /// Pe lângă hosts, blochează în firewall și IP-urile rezolvate pentru domeniile blocate.
    /// Atenție: IP-urile de CDN sunt partajate între multe site-uri (risc de blocare colaterală).
    /// </summary>
    public bool BlockResolvedDomainIps { get; set; }

    /// <summary>Director pentru identitate și politica locală. Implicit %ProgramData%\NetGuard.</summary>
    public string DataDirectory { get; set; } = "";

    public string ResolvedDataDirectory => string.IsNullOrWhiteSpace(DataDirectory)
        ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NetGuard")
        : DataDirectory;
}

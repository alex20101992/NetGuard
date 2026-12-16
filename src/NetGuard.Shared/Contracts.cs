using System.Text.Json.Serialization;

namespace NetGuard.Shared;

// ───────────────────────── Enumerări ─────────────────────────

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum NetProtocol { Any, Tcp, Udp }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum TrafficDirection { Outbound, Inbound, Listen, Both }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum ConnectionEventType { Opened, Closed }

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum RuleType
{
    /// <summary>Blochează un IP / CIDR / interval (ex. 1.2.3.4, 10.0.0.0/8).</summary>
    BlockIp,
    /// <summary>Blochează un port sau interval de porturi (ex. 445, 6881-6889).</summary>
    BlockPort,
    /// <summary>Blochează un domeniu (hosts + IP-urile rezolvate).</summary>
    BlockDomain,
    /// <summary>Blochează accesul la rețea pentru o aplicație (cale completă .exe).</summary>
    BlockApp,
    /// <summary>Izolează stația: doar traficul către serverul NetGuard e permis.</summary>
    Isolate,
    /// <summary>Blochează o țară (cod ISO 3166-1 alfa-2, ex. RU). Serverul o expandează în intervale IP (GeoIP).</summary>
    BlockCountry,
    /// <summary>Blochează o categorie de site-uri (ex. ads, malware, adult) prin filtrul DNS local al agentului.</summary>
    BlockCategory,
    /// <summary>
    /// Excepție: domeniul (și subdomeniile) rămâne accesibil chiar dacă e blocat de o regulă globală,
    /// de grup sau de categorie. Serverul o rezolvă la generarea politicii (lista AllowedDomains).
    /// </summary>
    AllowDomain,
    /// <summary>
    /// Interzice pornirea unui program: id din catalogul LaunchControl (cmd, powershell, vbs…) sau numele unui .exe.
    /// Conturile de sistem (servicii, actualizări) rămân exceptate.
    /// </summary>
    BlockLaunch,
    /// <summary>
    /// Interzice pornirea unei aplicații după cale: un executabil sau un dosar (toate programele din el).
    /// Agentul oprește imediat procesul și anunță utilizatorul. Conturile de sistem rămân exceptate.
    /// </summary>
    BlockAppRun,
    /// <summary>
    /// Dosar în care execuția e interzisă: programe, instalatoare, scripturi de toate tipurile (vezi ExecFolders).
    /// Blocare nativă Windows (Software Restriction Policies) + oprirea de către agent, inclusiv pentru USB și rețea.
    /// </summary>
    BlockExecFolder
}

// ───────────────────────── Agent → Server ─────────────────────────

public sealed record EnrollRequest(
    string EnrollmentToken,
    string Hostname,
    string OsVersion,
    string AgentVersion,
    string? LoggedUser,
    /// <summary>Cerere de certificat PKCS#10 (base64) pentru mTLS; cheia privată nu părăsește stația.</summary>
    string? Csr = null);

/// <param name="PolicySigningKey">Cheia publică (SPKI, base64) cu care agentul verifică semnătura politicilor.</param>
/// <param name="ClientCertificate">Certificatul de client emis pentru agent (DER, base64), dacă a trimis CSR.</param>
/// <param name="CaCertificate">Certificatul CA intern NetGuard (DER, base64): agentul îl folosește pentru a valida serverul.</param>
public sealed record EnrollResponse(Guid AgentId, string AgentKey, string PolicySigningKey,
    string? ClientCertificate = null, string? CaCertificate = null);

/// <summary>Reînnoirea / emiterea certificatului de client pentru un agent deja înrolat.</summary>
public sealed record CertificateRequest(string Csr);
public sealed record CertificateResponse(string ClientCertificate, string CaCertificate);

public sealed record ConnectionEvent
{
    public DateTimeOffset Timestamp { get; init; }
    public ConnectionEventType EventType { get; init; }
    public NetProtocol Protocol { get; init; }
    public TrafficDirection Direction { get; init; }
    public string LocalAddress { get; init; } = "";
    public int LocalPort { get; init; }
    public string RemoteAddress { get; init; } = "";
    public int RemotePort { get; init; }
    public string State { get; init; } = "";
    public int Pid { get; init; }
    public string ProcessName { get; init; } = "";
    public string? ProcessPath { get; init; }
    /// <summary>Domeniul asociat IP-ului remote (din cache-ul DNS al agentului), dacă e cunoscut.</summary>
    public string? RemoteDomain { get; init; }
    /// <summary>Octeți trimiși / primiți pe durata conexiunii (din ETW; 0 dacă nu sunt disponibili).</summary>
    public long BytesSent { get; init; }
    public long BytesReceived { get; init; }
    /// <summary>Sursa evenimentului: "poll" (tabele IP Helper) sau "etw" (captură kernel).</summary>
    public string Source { get; init; } = "poll";
    /// <summary>Țara adresei remote (ISO 3166-1 alfa-2). Completată de server (GeoIP), nu de agent.</summary>
    public string? Country { get; init; }
    /// <summary>Organizația care deține adresa remote (ASN), completată de server.</summary>
    public long? Asn { get; init; }
    public string? AsnOrg { get; init; }
}

public sealed record DnsQueryEvent
{
    public DateTimeOffset Timestamp { get; init; }
    public string QueryName { get; init; } = "";
    public string Results { get; init; } = "";
    public int Pid { get; init; }
    public string ProcessName { get; init; } = "";
    public int Status { get; init; }
    /// <summary>Motivul blocării de către filtrul DNS local (ex. "categorie: ads", "domeniu: example.com").</summary>
    public string? BlockedBy { get; init; }
}

public sealed record NetworkInterfaceInfo(
    string Name,
    string Description,
    string Type,
    string Status,
    string Mac,
    string[] Addresses);

/// <summary>Instantaneu complet al stării de rețea a stației (trimis periodic).</summary>
public sealed record NetworkSnapshot
{
    public DateTimeOffset Timestamp { get; init; }
    public List<ConnectionEvent> OpenConnections { get; init; } = [];
    public List<ConnectionEvent> ListeningPorts { get; init; } = [];
    public List<NetworkInterfaceInfo> Interfaces { get; init; } = [];
}

/// <summary>Detaliile unui executabil (trimise o singură dată per fișier / la modificarea lui).</summary>
public sealed record ApplicationInfo
{
    public string Path { get; init; } = "";
    public string? CompanyName { get; init; }
    public string? ProductName { get; init; }
    public string? FileDescription { get; init; }
    public string? FileVersion { get; init; }
    public string? OriginalFilename { get; init; }
    /// <summary>Valid, Unsigned, Invalid (modificat după semnare), Untrusted, Unknown.</summary>
    public string Signature { get; init; } = "Unknown";
    public string? Signer { get; init; }
    /// <summary>embedded (în fișier) sau catalog (fișierele Windows).</summary>
    public string? SignatureSource { get; init; }
    public string? Sha256 { get; init; }
    public long Size { get; init; }
    public DateTimeOffset? Modified { get; init; }
}

/// <summary>O instanță de proces care a folosit rețeaua: cine a pornit-o, cu ce comandă, din ce părinte.</summary>
public sealed record ProcessDetails
{
    public int Pid { get; init; }
    public DateTimeOffset? StartTime { get; init; }
    public string? Path { get; init; }
    public string? CommandLine { get; init; }
    /// <summary>Contul sub care rulează procesul (ex. FIRMA\ion, NT AUTHORITY\SYSTEM).</summary>
    public string? User { get; init; }
    public int ParentPid { get; init; }
    public string? ParentName { get; init; }
    public string? ParentPath { get; init; }
}

public sealed record TelemetryBatch
{
    public string Hostname { get; init; } = "";
    public string? LoggedUser { get; init; }
    public string AgentVersion { get; init; } = "";
    public long AppliedPolicyRevision { get; init; }
    public string? PolicyError { get; init; }
    public List<ConnectionEvent> Connections { get; init; } = [];
    public List<DnsQueryEvent> DnsQueries { get; init; } = [];
    public NetworkSnapshot? Snapshot { get; init; }
    public List<ApplicationInfo> Applications { get; init; } = [];
    public List<ProcessDetails> Processes { get; init; } = [];
    /// <summary>Inventarul complet al programelor instalate (trimis doar când s-a schimbat; null = neschimbat).</summary>
    public List<InstalledProgram>? InstalledPrograms { get; init; }
    /// <summary>Toate procesele pornite (inclusiv încercările blocate de NetGuard).</summary>
    public List<ProcessStartEvent> ProcessStarts { get; init; } = [];
    /// <summary>Lista completă a programelor care pornesc automat (trimisă doar când s-a schimbat; null = neschimbată).</summary>
    public List<AutorunEntry>? Autoruns { get; init; }
}

/// <summary>Pornirea unui proces (ETW kernel: linia de comandă e capturată chiar și pentru procesele de scurtă durată).</summary>
public sealed record ProcessStartEvent
{
    public DateTimeOffset Timestamp { get; init; }
    public int Pid { get; init; }
    public int ParentPid { get; init; }
    public string Name { get; init; } = "";
    public string? Path { get; init; }
    public string? CommandLine { get; init; }
    public string? User { get; init; }
    public string? ParentName { get; init; }
    public string? ParentPath { get; init; }
    /// <summary>Rulează cu drepturi de administrator (token elevat); null = necunoscut.</summary>
    public bool? Elevated { get; init; }
    public int SessionId { get; init; }
    /// <summary>Pornirea a fost interzisă de NetGuard (regulă BlockLaunch).</summary>
    public bool Blocked { get; init; }
    /// <summary>Pornit de un cont de sistem (SYSTEM, LOCAL SERVICE, NETWORK SERVICE): servicii, actualizări, instalări.</summary>
    public bool SystemAccount { get; init; }
    /// <summary>Aplicația nu e în lista albă (în modul „audit” doar raportată, în „enforce” și blocată).</summary>
    public bool NotAllowed { get; init; }
    /// <summary>Execuție blocată dintr-un dosar interzis (BlockExecFolder): fișierul rulat (programul sau scriptul).</summary>
    public string? BlockedFile { get; init; }
    /// <summary>Regula (dosarul) care a blocat execuția.</summary>
    public string? BlockedFolder { get; init; }
}

/// <summary>Un program care pornește automat: cheile Run, dosarele Startup, serviciile și sarcinile programate.</summary>
public sealed record AutorunEntry(string Location, string Name, string Command);

/// <summary>Un program instalat pe stație (din „Aplicații instalate” / registry Uninstall).</summary>
public sealed record InstalledProgram
{
    public string Name { get; init; } = "";
    public string? Publisher { get; init; }
    public string? Version { get; init; }
    /// <summary>Dosarul programului (cu bară finală), dacă se cunoaște.</summary>
    public string? InstallLocation { get; init; }
    /// <summary>Executabilul principal (din pictograma programului), dacă se cunoaște.</summary>
    public string? MainExe { get; init; }
    /// <summary>„machine” = pentru toți utilizatorii; „user:NUME” = instalat doar pentru un utilizator.</summary>
    public string Scope { get; init; } = "machine";
    public string? InstallDate { get; init; }
    /// <summary>Cheia de dezinstalare: „HKLM64\{id}”, „HKLM32\{id}” sau „HKU\{SID}\{id}”.</summary>
    public string? RegistryKey { get; init; }
    public string? UninstallString { get; init; }
    public string? QuietUninstallString { get; init; }
    /// <summary>Instalat prin Windows Installer (MSI): dezinstalare cu msiexec /x.</summary>
    public bool WindowsInstaller { get; init; }
}

/// <summary>Răspunsul la telemetrie: revizia politicii și comenzile semnate de executat (dezinstalări…).</summary>
/// <remarks>Live: vederile deschise acum în dashboard pentru stație („tasks”, „services”): agentul trimite un instantaneu.</remarks>
public sealed record TelemetryResponse(long PolicyRevision, List<SignedPolicy>? Commands = null, List<string>? Live = null);

/// <summary>Programul vizat de o comandă (identificat prin cheia de dezinstalare; agentul verifică și numele).</summary>
public sealed record ProgramRef(string Name, string? RegistryKey, string? Publisher, string? InstallLocation, string? MainExe, string Scope);

/// <summary>
/// Comandă de la server către o stație, semnată cu cheia politicilor: „uninstall” (dezinstalare silențioasă cu
/// programul de dezinstalare al aplicației) sau „remove” (eliminare completă: procese, servicii, sarcini, pornire
/// automată, fișiere, scurtături, chei de registry). Valabilă 24 de ore, executată o singură dată.
/// </summary>
public sealed record AgentCommand
{
    public Guid Id { get; init; }
    public Guid AgentId { get; init; }
    public DateTimeOffset IssuedAt { get; init; }
    public string Type { get; init; } = "";
    public ProgramRef? Program { get; init; }
    /// <summary>Pentru Type = „task”: acțiunea din Managerul de activități / Servicii.</summary>
    public TaskAction? Action { get; init; }
}

/// <summary>
/// Acțiune din Managerul de activități. Kind: process (kill, kill-tree, suspend, resume, priority),
/// service (start, stop, restart, pause, continue, startup) sau session (logoff, disconnect, message).
/// Pentru procese, Started (ms Unix) protejează de reutilizarea PID-ului: dacă procesul s-a încheiat între timp, nu se atinge altul.
/// </summary>
public sealed record TaskAction(string Kind, string Op, int? Pid = null, string? Name = null, long? Started = null,
    string? Value = null, int? SessionId = null);

/// <summary>Instantaneul Managerului de activități: performanță, procese, sesiuni.</summary>
public sealed record TaskSnapshot
{
    public DateTimeOffset At { get; init; }
    public int LogicalCpus { get; init; }
    public double Cpu { get; init; }
    public long MemoryTotal { get; init; }
    public long MemoryUsed { get; init; }
    public long UptimeSeconds { get; init; }
    public List<ProcessInfo> Processes { get; init; } = [];
    public List<SessionInfo> Sessions { get; init; } = [];
}

public sealed record ProcessInfo
{
    public int Pid { get; init; }
    public int ParentPid { get; init; }
    public string Name { get; init; } = "";
    public string? Path { get; init; }
    public string? CommandLine { get; init; }
    public string? Description { get; init; }
    public string? Company { get; init; }
    public string? User { get; init; }
    public bool SystemAccount { get; init; }
    public int SessionId { get; init; }
    /// <summary>Procent din tot procesorul (ca în Managerul de activități).</summary>
    public double Cpu { get; init; }
    /// <summary>Memorie privată în uz (private working set), octeți.</summary>
    public long Memory { get; init; }
    public long Commit { get; init; }
    /// <summary>Citiri + scrieri, octeți/secundă.</summary>
    public long Disk { get; init; }
    public int Threads { get; init; }
    public int Handles { get; init; }
    public int Priority { get; init; }
    public long Started { get; init; }
    public bool? Elevated { get; init; }
    public bool Suspended { get; init; }
    /// <summary>Motivul pentru care procesul nu poate fi oprit de aici (proces critic al sistemului…).</summary>
    public string? Protected { get; init; }
    /// <summary>Serviciile găzduite (svchost…).</summary>
    public List<string>? Services { get; init; }
}

public sealed record SessionInfo(int Id, string? User, string State, string? Station, string? Client);

public sealed record ServicesSnapshot(DateTimeOffset At, List<ServiceInfo> Services);

public sealed record ServiceInfo
{
    public string Name { get; init; } = "";
    public string DisplayName { get; init; } = "";
    public string? Description { get; init; }
    /// <summary>running, stopped, start-pending, stop-pending, paused, pause-pending, continue-pending.</summary>
    public string Status { get; init; } = "";
    /// <summary>auto, delayed, manual, disabled, boot, system.</summary>
    public string StartMode { get; init; } = "";
    public string? Account { get; init; }
    public string? Path { get; init; }
    public int Pid { get; init; }
    public bool CanStop { get; init; }
    public bool CanPause { get; init; }
    public bool PerUser { get; init; }
    public List<string> DependsOn { get; init; } = [];
    public List<string> Dependents { get; init; } = [];
    public string? Protected { get; init; }
}

/// <summary>Rezultatul unei comenzi: done / failed și raportul pașilor.</summary>
public sealed record CommandResult(string Status, string Output);

// ───────────────────────── Server → Agent ─────────────────────────

public sealed record PolicyRuleDto
{
    public long Id { get; init; }
    public RuleType Type { get; init; }
    public string Value { get; init; } = "";
    public TrafficDirection Direction { get; init; } = TrafficDirection.Outbound;
    public NetProtocol Protocol { get; init; } = NetProtocol.Any;
    public string? Description { get; init; }
    /// <summary>Program opțional (ora locală a stației). Null = regula e activă permanent.</summary>
    public RuleSchedule? Schedule { get; init; }
    /// <summary>
    /// BlockDomain: false (implicit) = blocată doar deschiderea paginii, resursele folosite de alte site-uri
    /// (scripturi, imagini, API-uri) merg mai departe; true = blocare totală, inclusiv resursele.
    /// </summary>
    public bool BlockResources { get; init; }
}

/// <summary>Fereastră orară în care regula e activă, ex. Luni–Vineri 09:00–18:00.</summary>
public sealed record RuleSchedule
{
    /// <summary>Zilele săptămânii, 1 = luni … 7 = duminică.</summary>
    public int[] Days { get; init; } = [1, 2, 3, 4, 5];
    public string Start { get; init; } = "09:00";
    public string End { get; init; } = "18:00";

    public bool IsActive(DateTime localNow)
    {
        var day = localNow.DayOfWeek == DayOfWeek.Sunday ? 7 : (int)localNow.DayOfWeek;
        if (!TimeOnly.TryParse(Start, out var s) || !TimeOnly.TryParse(End, out var e)) return true;
        var t = TimeOnly.FromDateTime(localNow);
        if (s <= e) return Days.Contains(day) && t >= s && t < e;
        // Interval peste miezul nopții (ex. 22:00–06:00): după miezul nopții contează ziua precedentă
        var prevDay = day == 1 ? 7 : day - 1;
        return (Days.Contains(day) && t >= s) || (Days.Contains(prevDay) && t < e);
    }
}

/// <summary>Politica semnată: Payload = JSON-ul AgentPolicy (base64), Signature = ECDSA P-256/SHA-256 (base64).</summary>
public sealed record SignedPolicy(string Payload, string Signature);

public sealed record AgentPolicy
{
    /// <summary>Stația căreia îi e destinată politica (o politică semnată nu poate fi refolosită pe altă stație).</summary>
    public Guid AgentId { get; init; }
    public DateTimeOffset IssuedAt { get; init; }
    public long Revision { get; init; }
    public List<PolicyRuleDto> Rules { get; init; } = [];
    /// <summary>IP-urile serverului: nu sunt blocate niciodată și rămân permise în izolare.</summary>
    public List<string> ProtectedAddresses { get; init; } = [];
    /// <summary>
    /// Listele de domenii pentru regulile BlockCategory. Listele sunt descărcate separat (sunt mari),
    /// dar hash-ul lor e în politica semnată, deci agentul verifică integritatea fiecărei liste.
    /// </summary>
    public List<CategoryListInfo> Categories { get; init; } = [];
    /// <summary>Domenii exceptate de la blocare (reguli AllowDomain): au prioritate față de domenii și categorii.</summary>
    public List<string> AllowedDomains { get; init; } = [];
    /// <summary>Șablonul paginii de blocare afișate în browser (null = agentul folosește doar blocarea simplă).</summary>
    public BlockPageTemplate? BlockPage { get; init; }
    /// <summary>Verificarea site-urilor cu VirusTotal (null = dezactivată).</summary>
    public LinkCheckSettings? LinkCheck { get; init; }
    /// <summary>Verificarea linkului complet (extensia de browser + linkurile deschise din programe).</summary>
    public UrlCheckSettings? UrlCheck { get; init; }
    /// <summary>Domenii găsite periculoase de VirusTotal în organizație: blocate pe toate stațiile.</summary>
    public List<ThreatDomain> ThreatDomains { get; init; } = [];
    /// <summary>Lista albă de aplicații (null = dezactivată). Agenții mai vechi ignoră câmpul.</summary>
    public AppAllowlistPolicy? AppAllowlist { get; init; }
}

/// <summary>
/// Lista albă de aplicații: „audit” = doar raportează aplicațiile neaprobate, „enforce” = le oprește la pornire.
/// Allowed: executabile sau dosare (cu bară finală). Componentele Windows, Defender, agentul și conturile de sistem
/// sunt mereu permise (vezi Essential).
/// </summary>
public sealed record AppAllowlistPolicy(string Mode, List<string> Allowed)
{
    public const string Audit = "audit";
    public const string Enforce = "enforce";

    /// <summary>Dosare mereu permise (cu variabile de mediu), ca stația să funcționeze.</summary>
    public static readonly string[] Essential =
    [
        @"%SystemRoot%\", @"%ProgramFiles%\Windows Defender\", @"%ProgramFiles(x86)%\Windows Defender\",
        @"%ProgramData%\Microsoft\Windows Defender\", @"%ProgramFiles%\NetGuard\", @"%ProgramFiles%\Windows Defender Advanced Threat Protection\",
    ];
}

public sealed record ThreatDomain(string Domain, int Malicious, int Total);

/// <summary>Cererea unui utilizator, trimisă din pagina de blocare, de a debloca un site.</summary>
public sealed record UnblockRequest(string Domain, string? Reason, string? BlockedBy, string? User, string? Reference);

public sealed record CategoryListInfo(string Id, string Name, string Sha256, int Count);

public static class AgentHeaders
{
    public const string AgentId = "X-NetGuard-Agent";
    public const string AgentKey = "X-NetGuard-Key";
}

using Microsoft.EntityFrameworkCore;
using NetGuard.Shared;

namespace NetGuard.Server.Data;

public class AgentEntity
{
    public Guid Id { get; set; }
    public string Hostname { get; set; } = "";
    public string OsVersion { get; set; } = "";
    public string AgentVersion { get; set; } = "";
    public string? LoggedUser { get; set; }
    /// <summary>SHA-256 al cheii agentului (cheia în clar nu se stochează).</summary>
    public string KeyHash { get; set; } = "";
    public DateTime EnrolledAt { get; set; }
    public DateTime LastSeen { get; set; }
    public string? LastIp { get; set; }
    public long AppliedRevision { get; set; }
    public string? PolicyError { get; set; }
    /// <summary>mTLS: amprenta SHA-256 a certificatului de client curent (null = agentul nu are certificat).</summary>
    public string? CertThumbprint { get; set; }
    public DateTime? CertNotAfter { get; set; }
}

public class ConnectionRecord
{
    public long Id { get; set; }
    public Guid AgentId { get; set; }
    public DateTime Timestamp { get; set; }
    public ConnectionEventType EventType { get; set; }
    public NetProtocol Protocol { get; set; }
    public TrafficDirection Direction { get; set; }
    public string LocalAddress { get; set; } = "";
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = "";
    public int RemotePort { get; set; }
    public string State { get; set; } = "";
    public int Pid { get; set; }
    public string ProcessName { get; set; } = "";
    public string? ProcessPath { get; set; }
    public string? RemoteDomain { get; set; }
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }
    public string Source { get; set; } = "poll";
    /// <summary>Țara adresei remote (ISO 3166-1 alfa-2), din GeoIP, la ingestie.</summary>
    public string? Country { get; set; }
    /// <summary>Sistemul autonom și organizația care deține adresa remote (ex. 15169 / „Google LLC”).</summary>
    public long? Asn { get; set; }
    public string? AsnOrg { get; set; }
}

public class DnsRecord
{
    public long Id { get; set; }
    public Guid AgentId { get; set; }
    public DateTime Timestamp { get; set; }
    public string QueryName { get; set; } = "";
    public string Results { get; set; } = "";
    public int Pid { get; set; }
    public string ProcessName { get; set; } = "";
    public int Status { get; set; }
    /// <summary>Motivul blocării de către filtrul DNS al agentului (null = nu a fost blocat).</summary>
    public string? BlockedBy { get; set; }
}

public class PolicyRule
{
    public long Id { get; set; }
    /// <summary>Ținta regulii: AgentId = o stație, GroupId = un grup; ambele null = regulă globală (toate stațiile).</summary>
    public Guid? AgentId { get; set; }
    public int? GroupId { get; set; }
    public RuleType Type { get; set; }
    public string Value { get; set; } = "";
    public TrafficDirection Direction { get; set; } = TrafficDirection.Outbound;
    public NetProtocol Protocol { get; set; } = NetProtocol.Any;
    public string? Description { get; set; }
    public bool Enabled { get; set; } = true;
    public string CreatedBy { get; set; } = "";
    public DateTime CreatedAt { get; set; }
    public DateTime UpdatedAt { get; set; }
    /// <summary>Program opțional: zile "1,2,3,4,5" (1 = luni) + interval HH:mm (ora locală a stației).</summary>
    public string? ScheduleDays { get; set; }
    public string? ScheduleStart { get; set; }
    public string? ScheduleEnd { get; set; }
    /// <summary>BlockDomain: true = blocare totală (și resursele folosite de alte site-uri); false = doar deschiderea paginii.</summary>
    public bool BlockResources { get; set; }

    public RuleSchedule? GetSchedule() => string.IsNullOrEmpty(ScheduleDays) ? null : new RuleSchedule
    {
        Days = ScheduleDays.Split(',', StringSplitOptions.RemoveEmptyEntries).Select(int.Parse).ToArray(),
        Start = ScheduleStart ?? "00:00",
        End = ScheduleEnd ?? "23:59"
    };
}

/// <summary>Grup de stații (ex. „Contabilitate”, „Laborator”): regulile pe grup se aplică tuturor membrilor.</summary>
public class AgentGroup
{
    public int Id { get; set; }
    public string Name { get; set; } = "";
    public string? Description { get; set; }
    /// <summary>Culoare de afișare (#rrggbb).</summary>
    public string? Color { get; set; }
    public DateTime CreatedAt { get; set; }
}

/// <summary>Apartenența unei stații la un grup (o stație poate fi în mai multe grupuri).</summary>
public class AgentGroupMember
{
    public int GroupId { get; set; }
    public Guid AgentId { get; set; }
}

public class AuditEntry
{
    public long Id { get; set; }
    public DateTime Timestamp { get; set; }
    public string User { get; set; } = "";
    public string Action { get; set; } = "";
    public string Details { get; set; } = "";
    public string? Ip { get; set; }
}

public class AdminUser
{
    public int Id { get; set; }
    public string Username { get; set; } = "";
    public string PasswordHash { get; set; } = "";
    public DateTime CreatedAt { get; set; }
    /// <summary>Admin = tot; Operator = monitorizare + blocare + alerte; Viewer = doar vizualizare.</summary>
    public string Role { get; set; } = Roles.Admin;
    public bool Disabled { get; set; }
    /// <summary>Secretul TOTP, criptat cu ASP.NET Data Protection.</summary>
    public string? TotpSecret { get; set; }
    public string? TotpPendingSecret { get; set; }
    public bool TotpEnabled { get; set; }
    /// <summary>Ultimul pas TOTP folosit (protecție împotriva reutilizării codului).</summary>
    public long TotpLastStep { get; set; }
}

public static class Roles
{
    public const string Admin = "Admin";
    public const string Operator = "Operator";
    public const string Viewer = "Viewer";
    public static readonly string[] All = [Admin, Operator, Viewer];
}

public enum AlertSeverity { Low, Medium, High, Critical }
public enum AlertStatus { New, Acknowledged, Resolved }

public class Alert
{
    public long Id { get; set; }
    public Guid? AgentId { get; set; }
    public string Hostname { get; set; } = "";
    public DateTime FirstSeen { get; set; }
    public DateTime LastSeen { get; set; }
    public int Count { get; set; } = 1;
    public AlertSeverity Severity { get; set; }
    /// <summary>Identificator tehnic al detecției, ex. "threat-intel", "port-scan-inbound".</summary>
    public string Type { get; set; } = "";
    public string Title { get; set; } = "";
    public string Details { get; set; } = "";
    public string? ProcessName { get; set; }
    public string? RemoteAddress { get; set; }
    public int? RemotePort { get; set; }
    public AlertStatus Status { get; set; } = AlertStatus.New;
    public string? HandledBy { get; set; }
    public string? Note { get; set; }
    /// <summary>Alertele cu aceeași cheie (și nerezolvate) sunt agregate: Count++ în loc de alertă nouă.</summary>
    public string DedupKey { get; set; } = "";
    /// <summary>Incidentul din care face parte (alertele legate ale aceleiași stații).</summary>
    public long? IncidentId { get; set; }
    /// <summary>Tehnica MITRE ATT&amp;CK (ex. „T1059.001 PowerShell”).</summary>
    public string? Mitre { get; set; }
}

/// <summary>Un executabil văzut pe o stație: producător, versiune, semnătură digitală, hash.</summary>
public class AppRecord
{
    public long Id { get; set; }
    public Guid AgentId { get; set; }
    public string Path { get; set; } = "";
    public string? CompanyName { get; set; }
    public string? ProductName { get; set; }
    public string? FileDescription { get; set; }
    public string? FileVersion { get; set; }
    public string? OriginalFilename { get; set; }
    /// <summary>Valid, Unsigned, Invalid, Untrusted, Unknown.</summary>
    public string Signature { get; set; } = "Unknown";
    public string? Signer { get; set; }
    public string? SignatureSource { get; set; }
    public string? Sha256 { get; set; }
    public long Size { get; set; }
    public DateTime? Modified { get; set; }
    public DateTime FirstSeen { get; set; }
    public DateTime LastSeen { get; set; }
}

/// <summary>O instanță de proces care a folosit rețeaua (cont, linie de comandă, părinte).</summary>
public class ProcessRecord
{
    public long Id { get; set; }
    public Guid AgentId { get; set; }
    public int Pid { get; set; }
    public DateTime? StartTime { get; set; }
    public string? Path { get; set; }
    public string? CommandLine { get; set; }
    public string? User { get; set; }
    public int ParentPid { get; set; }
    public string? ParentName { get; set; }
    public string? ParentPath { get; set; }
    public DateTime SeenAt { get; set; }
}

/// <summary>Un program instalat pe o stație (inventarul complet e înlocuit la fiecare raportare).</summary>
public class InstalledProgramRecord
{
    public long Id { get; set; }
    public Guid AgentId { get; set; }
    public string Name { get; set; } = "";
    public string? Publisher { get; set; }
    public string? Version { get; set; }
    public string? InstallLocation { get; set; }
    public string? MainExe { get; set; }
    public string Scope { get; set; } = "machine";
    public string? InstallDate { get; set; }
    public DateTime ReportedAt { get; set; }
    public string? RegistryKey { get; set; }
    public string? UninstallString { get; set; }
    public string? QuietUninstallString { get; set; }
    public bool WindowsInstaller { get; set; }
}

/// <summary>Comandă trimisă unei stații (dezinstalare / eliminare completă), cu starea și raportul agentului.</summary>
public class AgentCommandRecord
{
    public Guid Id { get; set; }
    public Guid AgentId { get; set; }
    /// <summary>uninstall sau remove.</summary>
    public string Type { get; set; } = "";
    public string ProgramName { get; set; } = "";
    public string? RegistryKey { get; set; }
    /// <summary>ProgramRef serializat (semnat la trimitere).</summary>
    public string Payload { get; set; } = "";
    /// <summary>pending, sent, running, done, failed, expired.</summary>
    public string Status { get; set; } = "pending";
    public string? Output { get; set; }
    public string CreatedBy { get; set; } = "";
    public DateTime CreatedAt { get; set; }
    public DateTime? SentAt { get; set; }
    public DateTime? CompletedAt { get; set; }
}

/// <summary>Fișier descărcat de pe un link / site periculos: oprit în browser sau mutat în carantină de agent.</summary>
public class DownloadEvent
{
    public long Id { get; set; }
    public Guid AgentId { get; set; }
    public string Hostname { get; set; } = "";
    /// <summary>cancelled, quarantined, removed (detectare ulterioară).</summary>
    public string Action { get; set; } = "";
    public string FileName { get; set; } = "";
    public string? Path { get; set; }
    public string? Url { get; set; }
    public string? Referrer { get; set; }
    public string? Host { get; set; }
    public string? Sha256 { get; set; }
    public long Size { get; set; }
    public string? User { get; set; }
    public string? Reason { get; set; }
    public string? QuarantinePath { get; set; }
    public DateTime DownloadedAt { get; set; }
    public DateTime At { get; set; }
}

/// <summary>Reputația unui link complet (verificat înainte de deschidere): VirusTotal, bază proprie sau marcaj manual.</summary>
public class UrlReputation
{
    public long Id { get; set; }
    /// <summary>SHA-256 al linkului normalizat (identificatorul VirusTotal).</summary>
    public string UrlHash { get; set; } = "";
    public string Url { get; set; } = "";
    public string Host { get; set; } = "";
    /// <summary>clean, suspicious, malicious, unknown, pending.</summary>
    public string Verdict { get; set; } = "unknown";
    public int Malicious { get; set; }
    public int Suspicious { get; set; }
    public int Total { get; set; }
    /// <summary>virustotal, domeniu, manual.</summary>
    public string Source { get; set; } = "virustotal";
    public string? Engines { get; set; }
    /// <summary>Scanarea VirusTotal în curs (analysis id).</summary>
    public string? AnalysisId { get; set; }
    public DateTime CheckedAt { get; set; }
    public DateTime LastSeenAt { get; set; }
    public int Hits { get; set; }
    public Guid? LastAgentId { get; set; }
    public string? LastUser { get; set; }
    /// <summary>extension (extensia din browser) sau launch (link deschis dintr-un program).</summary>
    public string? LastSource { get; set; }
    public bool BlockedOnce { get; set; }
}

/// <summary>Reputația unui site, verificată la VirusTotal (cache pentru toată organizația).</summary>
public class DomainReputation
{
    public string Domain { get; set; } = "";
    /// <summary>clean, suspicious, malicious, unknown.</summary>
    public string Verdict { get; set; } = "unknown";
    public int Malicious { get; set; }
    public int Suspicious { get; set; }
    public int Harmless { get; set; }
    public int Undetected { get; set; }
    public int Total { get; set; }
    public int Reputation { get; set; }
    public string? Categories { get; set; }
    public DateTime FirstSeen { get; set; }
    public Guid? FirstAgentId { get; set; }
    public DateTime CheckedAt { get; set; }
}

/// <summary>Alarmă de consum: o aplicație (sau oricare) transferă mai mult de N MB într-un interval.</summary>
public class TrafficAlertRule
{
    public long Id { get; set; }
    /// <summary>null = toate stațiile.</summary>
    public Guid? AgentId { get; set; }
    /// <summary>Executabil sau dosar (cu \ final); null = orice aplicație (fiecare separat).</summary>
    public string? AppPath { get; set; }
    public string? AppName { get; set; }
    public int ThresholdMb { get; set; }
    /// <summary>total, sent, received.</summary>
    public string Direction { get; set; } = "total";
    public int WindowMinutes { get; set; } = 1440;
    public bool Enabled { get; set; } = true;
    public string CreatedBy { get; set; } = "";
    public DateTime CreatedAt { get; set; }
    public DateTime? LastTriggeredAt { get; set; }
}

/// <summary>
/// Notificare activă: când apare (sau reapare) o alertă care se potrivește, se trimite pe canalele alese
/// (Telegram, e-mail, Teams…), indiferent de severitatea minimă generală a canalului.
/// </summary>
public class NotificationRule
{
    public long Id { get; set; }
    public string Name { get; set; } = "";
    public bool Enabled { get; set; } = true;
    /// <summary>Tipul alertei (ex. dga, threat-intel); null = orice tip.</summary>
    public string? AlertType { get; set; }
    public AlertSeverity MinSeverity { get; set; } = AlertSeverity.Low;
    /// <summary>null (și GroupId null) = toate stațiile.</summary>
    public Guid? AgentId { get; set; }
    public int? GroupId { get; set; }
    /// <summary>Text căutat (fără majuscule) în titlu, detalii, proces sau adresa remote; null = orice.</summary>
    public string? Contains { get; set; }
    /// <summary>Canale separate prin virgulă: telegram,email,teams,slack,webhook,syslog.</summary>
    public string Channels { get; set; } = "";
    /// <summary>Anunță și când aceeași alertă se repetă (contorul crește), nu doar la prima apariție.</summary>
    public bool OnRepeat { get; set; } = true;
    /// <summary>Pauza minimă între două notificări pentru aceeași alertă.</summary>
    public int CooldownMinutes { get; set; } = 60;
    /// <summary>Alerta din care a fost creată regula (informativ).</summary>
    public long? SourceAlertId { get; set; }
    /// <summary>
    /// Notificare la pornirea unui program (id din catalogul LaunchControl sau nume .exe): stațiile vizate generează
    /// alerta „launch-watch” la fiecare pornire de către un utilizator (și „launch-blocked” la încercările blocate).
    /// </summary>
    public string? LaunchTool { get; set; }
    public string CreatedBy { get; set; } = "";
    public DateTime CreatedAt { get; set; }
    public DateTime? LastFiredAt { get; set; }
    public int FireCount { get; set; }
}

/// <summary>O pornire de proces pe o stație (inclusiv încercările blocate).</summary>
public class ProcessStartRecord
{
    public long Id { get; set; }
    public Guid AgentId { get; set; }
    public DateTime Timestamp { get; set; }
    public int Pid { get; set; }
    public int ParentPid { get; set; }
    public string Name { get; set; } = "";
    public string? Path { get; set; }
    public string? CommandLine { get; set; }
    public string? User { get; set; }
    public string? ParentName { get; set; }
    public string? ParentPath { get; set; }
    public bool? Elevated { get; set; }
    public bool Blocked { get; set; }
    /// <summary>terminal, script, admin sau null.</summary>
    public string? Category { get; set; }
    /// <summary>Tipul detecției, dacă pornirea a generat o alertă.</summary>
    public string? Flag { get; set; }
    public bool SystemAccount { get; set; }
    /// <summary>Aplicația nu era în lista albă (raportată sau blocată).</summary>
    public bool NotAllowed { get; set; }
    /// <summary>Execuție blocată dintr-un dosar interzis: fișierul (program / script) și regula.</summary>
    public string? BlockedFile { get; set; }
    public string? BlockedFolder { get; set; }
}

/// <summary>O aplicație aprobată (lista albă): executabil sau dosar, pe o stație, un grup sau toate stațiile.</summary>
public class AppAllowEntry
{
    public long Id { get; set; }
    public Guid? AgentId { get; set; }
    public int? GroupId { get; set; }
    /// <summary>Executabil sau dosar (cu bară finală).</summary>
    public string Path { get; set; } = "";
    public string Name { get; set; } = "";
    public string CreatedBy { get; set; } = "";
    public DateTime CreatedAt { get; set; }
}

/// <summary>Modul listei albe: pentru o stație sau implicit pentru toate (AgentId null). off / audit / enforce.</summary>
public class AppAllowlistMode
{
    public long Id { get; set; }
    public Guid? AgentId { get; set; }
    public string Mode { get; set; } = "off";
    public string UpdatedBy { get; set; } = "";
    public DateTime UpdatedAt { get; set; }
}

/// <summary>Un program cu pornire automată raportat de o stație (lista curentă).</summary>
public class AutorunRecord
{
    public long Id { get; set; }
    public Guid AgentId { get; set; }
    public string Location { get; set; } = "";
    public string Name { get; set; } = "";
    public string Command { get; set; } = "";
    public DateTime FirstSeen { get; set; }
    public DateTime LastSeen { get; set; }
}

/// <summary>Verdictul VirusTotal pentru un fișier (după SHA-256), comun organizației.</summary>
public class FileReputation
{
    public string Sha256 { get; set; } = "";
    /// <summary>malicious, suspicious, clean, unknown (VirusTotal nu cunoaște fișierul).</summary>
    public string Verdict { get; set; } = "";
    public int Malicious { get; set; }
    public int Suspicious { get; set; }
    public int Total { get; set; }
    public string? Label { get; set; }
    public string? FirstPath { get; set; }
    public Guid? FirstAgentId { get; set; }
    public DateTime FirstSeen { get; set; }
    public DateTime CheckedAt { get; set; }
}

/// <summary>Incident: alertele legate (aceeași stație, apropiate în timp) analizate și tratate împreună.</summary>
public class Incident
{
    public long Id { get; set; }
    public Guid? AgentId { get; set; }
    public string Hostname { get; set; } = "";
    public string Title { get; set; } = "";
    public AlertSeverity Severity { get; set; }
    public AlertStatus Status { get; set; } = AlertStatus.New;
    public DateTime FirstSeen { get; set; }
    public DateTime LastSeen { get; set; }
    public int AlertCount { get; set; }
    /// <summary>Tipurile de alerte, separate prin virgulă.</summary>
    public string Types { get; set; } = "";
    /// <summary>Tehnicile MITRE ATT&amp;CK distincte, separate prin „; ”.</summary>
    public string? Mitre { get; set; }
    public string? HandledBy { get; set; }
    public string? Note { get; set; }
}

public class Setting
{
    public string Key { get; set; } = "";
    public string Value { get; set; } = "";
}

public class UtcDateTimeConverter() : Microsoft.EntityFrameworkCore.Storage.ValueConversion.ValueConverter<DateTime, DateTime>(
    v => v.Kind == DateTimeKind.Utc ? v : v.ToUniversalTime(),
    v => DateTime.SpecifyKind(v, DateTimeKind.Utc));

public class NetGuardDb(DbContextOptions<NetGuardDb> options) : DbContext(options)
{
    public DbSet<AgentEntity> Agents => Set<AgentEntity>();
    public DbSet<ConnectionRecord> Connections => Set<ConnectionRecord>();
    public DbSet<DnsRecord> DnsQueries => Set<DnsRecord>();
    public DbSet<PolicyRule> Rules => Set<PolicyRule>();
    public DbSet<AuditEntry> Audit => Set<AuditEntry>();
    public DbSet<AdminUser> Admins => Set<AdminUser>();
    public DbSet<Setting> Settings => Set<Setting>();
    public DbSet<Alert> Alerts => Set<Alert>();
    public DbSet<AppRecord> Applications => Set<AppRecord>();
    public DbSet<ProcessRecord> Processes => Set<ProcessRecord>();
    public DbSet<AgentGroup> Groups => Set<AgentGroup>();
    public DbSet<InstalledProgramRecord> InstalledPrograms => Set<InstalledProgramRecord>();
    public DbSet<DomainReputation> DomainReputations => Set<DomainReputation>();
    public DbSet<UrlReputation> UrlReputations => Set<UrlReputation>();
    public DbSet<DownloadEvent> DownloadEvents => Set<DownloadEvent>();
    public DbSet<TrafficAlertRule> TrafficAlerts => Set<TrafficAlertRule>();
    public DbSet<AgentGroupMember> GroupMembers => Set<AgentGroupMember>();
    public DbSet<NotificationRule> NotificationRules => Set<NotificationRule>();
    public DbSet<ProcessStartRecord> ProcessStarts => Set<ProcessStartRecord>();
    public DbSet<AutorunRecord> Autoruns => Set<AutorunRecord>();
    public DbSet<FileReputation> FileReputations => Set<FileReputation>();
    public DbSet<Incident> Incidents => Set<Incident>();
    public DbSet<AgentCommandRecord> Commands => Set<AgentCommandRecord>();
    public DbSet<AppAllowEntry> AllowEntries => Set<AppAllowEntry>();
    public DbSet<AppAllowlistMode> AllowlistModes => Set<AppAllowlistMode>();

    protected override void ConfigureConventions(ModelConfigurationBuilder b)
    {
        b.Properties<RuleType>().HaveConversion<string>();
        b.Properties<NetProtocol>().HaveConversion<string>();
        b.Properties<TrafficDirection>().HaveConversion<string>();
        b.Properties<ConnectionEventType>().HaveConversion<string>();
        b.Properties<AlertSeverity>().HaveConversion<string>();
        b.Properties<AlertStatus>().HaveConversion<string>();
        // SQLite nu păstrează DateTimeKind: marcăm explicit toate datele ca UTC la citire,
        // altfel JSON-ul iese fără "Z" și browserul le interpretează ca oră locală.
        b.Properties<DateTime>().HaveConversion<UtcDateTimeConverter>();
    }

    protected override void OnModelCreating(ModelBuilder m)
    {
        m.Entity<ConnectionRecord>().HasIndex(x => new { x.AgentId, x.Timestamp });
        m.Entity<ConnectionRecord>().HasIndex(x => x.Timestamp);
        m.Entity<DnsRecord>().HasIndex(x => new { x.AgentId, x.Timestamp });
        m.Entity<DnsRecord>().HasIndex(x => x.Timestamp);
        m.Entity<AuditEntry>().HasIndex(x => x.Timestamp);
        m.Entity<AdminUser>().HasIndex(x => x.Username).IsUnique();
        m.Entity<Setting>().HasKey(x => x.Key);
        m.Entity<Alert>().HasIndex(x => new { x.Status, x.LastSeen });
        m.Entity<Alert>().HasIndex(x => x.DedupKey);
        m.Entity<AppRecord>().HasIndex(x => new { x.AgentId, x.Path }).IsUnique();
        m.Entity<AppRecord>().HasIndex(x => x.Sha256);
        m.Entity<ProcessRecord>().HasIndex(x => new { x.AgentId, x.Pid });
        m.Entity<ProcessRecord>().HasIndex(x => x.SeenAt);
        m.Entity<AgentGroup>().HasIndex(x => x.Name).IsUnique();
        m.Entity<AgentGroupMember>().HasKey(x => new { x.GroupId, x.AgentId });
        m.Entity<AgentGroupMember>().HasIndex(x => x.AgentId);
        m.Entity<PolicyRule>().HasIndex(x => x.GroupId);
        m.Entity<InstalledProgramRecord>().HasIndex(x => x.AgentId);
        m.Entity<DomainReputation>().HasKey(x => x.Domain);
        m.Entity<UrlReputation>().HasIndex(x => x.UrlHash).IsUnique();
        m.Entity<UrlReputation>().HasIndex(x => x.LastSeenAt);
        m.Entity<DownloadEvent>().HasIndex(x => x.At);
        m.Entity<ProcessStartRecord>().HasIndex(x => new { x.AgentId, x.Timestamp });
        m.Entity<ProcessStartRecord>().HasIndex(x => x.Timestamp);
        m.Entity<AutorunRecord>().HasIndex(x => x.AgentId);
        m.Entity<FileReputation>().HasKey(x => x.Sha256);
        m.Entity<Incident>().HasIndex(x => new { x.Status, x.LastSeen });
        m.Entity<AgentCommandRecord>().HasIndex(x => new { x.AgentId, x.Status });
        m.Entity<AppAllowEntry>().HasIndex(x => x.AgentId);
        m.Entity<AppAllowlistMode>().HasIndex(x => x.AgentId);
        m.Entity<Incident>().HasIndex(x => new { x.AgentId, x.LastSeen });
        m.Entity<Alert>().HasIndex(x => x.IncidentId);
        m.Entity<DomainReputation>().HasIndex(x => new { x.Verdict, x.CheckedAt });
    }
}


// Client API + tipuri (oglindesc contractele din NetGuard.Shared / serverul ASP.NET Core)

export type Protocol = "Any" | "Tcp" | "Udp";
export type Direction = "Outbound" | "Inbound" | "Listen" | "Both";
export type RuleType = "BlockIp" | "BlockPort" | "BlockDomain" | "BlockApp" | "Isolate" | "BlockCountry" | "BlockCategory" | "AllowDomain" | "BlockLaunch" | "BlockAppRun" | "BlockExecFolder";

export interface ConnectionEvent {
  id?: number;
  agentId?: string;
  timestamp: string;
  eventType: "Opened" | "Closed";
  protocol: Protocol;
  direction: Direction;
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  state: string;
  pid: number;
  processName: string;
  processPath?: string | null;
  remoteDomain?: string | null;
  bytesSent?: number;
  bytesReceived?: number;
  source?: string;
  /** Țara adresei remote (ISO 3166-1 alfa-2), calculată de server (GeoIP). */
  country?: string | null;
  /** Sistemul autonom și organizația care deține adresa remote (ex. 15169 / „Google LLC”). */
  asn?: number | null;
  asnOrg?: string | null;
}

export interface DnsQuery {
  id?: number;
  agentId?: string;
  timestamp: string;
  queryName: string;
  results: string;
  pid: number;
  processName: string;
  status: number;
  /** Motivul blocării de către filtrul DNS al agentului (ex. "categorie: ads"). */
  blockedBy?: string | null;
}

export interface Agent {
  id: string;
  hostname: string;
  osVersion: string;
  agentVersion: string;
  loggedUser?: string | null;
  lastIp?: string | null;
  enrolledAt: string;
  lastSeen: string;
  appliedRevision: number;
  policyError?: string | null;
  online: boolean;
  policyInSync: boolean;
  hasCertificate?: boolean;
  certNotAfter?: string | null;
  groupIds: number[];
}

export interface Group {
  id: number;
  name: string;
  description?: string | null;
  color?: string | null;
  createdAt: string;
  agentIds: string[];
  ruleCount: number;
}

export interface NetworkInterfaceInfo {
  name: string;
  description: string;
  type: string;
  status: string;
  mac: string;
  addresses: string[];
}

export interface Snapshot {
  timestamp: string;
  openConnections: ConnectionEvent[];
  listeningPorts: ConnectionEvent[];
  interfaces: NetworkInterfaceInfo[];
}

export interface Rule {
  id: number;
  agentId?: string | null;
  groupId?: number | null;
  type: RuleType;
  value: string;
  direction: Direction;
  protocol: Protocol;
  description?: string | null;
  enabled: boolean;
  createdBy: string;
  createdAt: string;
  scheduleDays?: string | null;
  scheduleStart?: string | null;
  scheduleEnd?: string | null;
  /** Blocare site: true = totală (și resursele folosite de alte site-uri), false = doar deschiderea paginii. */
  blockResources?: boolean;
}

export interface RuleSchedule {
  days: number[];
  start: string;
  end: string;
}

export interface CreateRule {
  type: RuleType;
  value: string;
  agentId?: string | null;
  groupId?: number | null;
  direction?: Direction;
  protocol?: Protocol;
  description?: string;
  schedule?: RuleSchedule | null;
}

export type Severity = "Low" | "Medium" | "High" | "Critical";
export type AlertStatus = "New" | "Acknowledged" | "Resolved";
export type Role = "Admin" | "Operator" | "Viewer";

export interface Alert {
  id: number;
  agentId?: string | null;
  hostname: string;
  firstSeen: string;
  lastSeen: string;
  count: number;
  severity: Severity;
  type: string;
  title: string;
  details: string;
  processName?: string | null;
  remoteAddress?: string | null;
  remotePort?: number | null;
  status: AlertStatus;
  handledBy?: string | null;
  note?: string | null;
  mitre?: string | null;
  incidentId?: number | null;
}

/** O pornire de proces pe o stație. */
export interface ProcessStart {
  id: number; agentId: string; hostname?: string; timestamp: string; pid: number; parentPid: number; name: string;
  path?: string | null; commandLine?: string | null; user?: string | null; parentName?: string | null; parentPath?: string | null;
  elevated?: boolean | null; blocked: boolean; category?: "terminal" | "script" | "admin" | null; flag?: string | null;
  signature?: string | null; signer?: string | null; sha256?: string | null;
  vt?: { verdict: string; malicious: number; total: number; label?: string | null } | null;
}

export interface LaunchTool { id: string; name: string; description: string; risk: string; executables: string[] }

export interface LaunchToolState extends LaunchTool {
  blocked: { ruleId: number; exact: boolean; scope: "agent" | "group" | "global"; group?: string | null; scheduled: boolean } | null;
  usage: { starts: number; blockedAttempts: number; last?: string | null };
  watch: { ruleId: number; exact: boolean; enabled: boolean; channels: NotifyChannel[]; scope: "agent" | "group" | "global"; group?: string | null; fireCount: number; lastFiredAt?: string | null } | null;
}

export interface Incident {
  id: number; agentId?: string | null; hostname: string; title: string; severity: Severity; status: AlertStatus;
  firstSeen: string; lastSeen: string; alertCount: number; types: string; mitre?: string | null; handledBy?: string | null; note?: string | null;
}

export type TimelineItem =
  | { kind: "alert"; time: string; id: number; type: string; title: string; severity: Severity; mitre?: string | null; count: number; processName?: string | null; remoteAddress?: string | null }
  | { kind: "process"; time: string; id: number; pid: number; parentPid: number; name: string; path?: string | null; commandLine?: string | null; user?: string | null; parentName?: string | null; elevated?: boolean | null; blocked: boolean; category?: string | null; flag?: string | null; relevant: boolean }
  | { kind: "dns"; time: string; id: number; queryName: string; processName: string; blockedBy: string; relevant: boolean }
  | { kind: "connection"; time: string; id: number; processName: string; remoteAddress: string; remotePort: number; remoteDomain?: string | null; country?: string | null; direction: string; relevant: boolean };

export interface Me {
  username: string;
  role: Role;
  mfaEnabled: boolean;
}

export interface User {
  id: number;
  username: string;
  role: Role;
  disabled: boolean;
  mfaEnabled: boolean;
  createdAt: string;
}

export interface FeedStatus {
  name: string;
  category: string;
  entries: number;
  updatedAt?: string | null;
  error?: string | null;
  block: boolean;
}

export interface AuditEntry {
  id: number;
  timestamp: string;
  user: string;
  action: string;
  details: string;
  ip?: string;
}

export interface Stats {
  agentsTotal: number;
  agentsOnline: number;
  connections24h: number;
  inbound24h: number;
  dnsQueries24h: number;
  activeRules: number;
  bytesSent24h: number;
  bytesReceived24h: number;
  openAlerts: number;
  topProcesses: { name: string; count: number }[];
  topRemote: { name: string; count: number }[];
  topPorts: { port: number; count: number }[];
  topUpload: { name: string; count: number }[];
}

// ───────────── Faza 3: GeoIP, categorii DNS, notificări, mTLS ─────────────

export interface CategoryStatus {
  id: string;
  name: string;
  source: string;
  count: number;
  updatedAt?: string | null;
  error?: string | null;
  sha256?: string | null;
}

export interface GeoInfo {
  status: { enabled: boolean; source: string; updatedAt?: string | null; error?: string | null; attribution: string };
  watched: string;
  topCountries: { country: string; connections: number; bytes: number }[];
  topOrganizations: { org: string; connections: number; bytes: number }[];
}

export interface TlsInfo {
  caSha256: string;
  caSubject: string;
  caNotAfter: string;
  agentUrl: string;
  requireAgentCertificate: boolean;
  agents: number;
  agentsWithCertificate: number;
}

export interface ChannelBase {
  enabled: boolean;
  minSeverity: Severity;
  /** Canalul primește doar alertele din „Notificări active”. */
  rulesOnly: boolean;
}
export interface TelegramChannel extends ChannelBase { botToken: string; chatIds: string }
export interface EmailChannel extends ChannelBase {
  host: string; port: number; security: "StartTls" | "SslOnConnect" | "None";
  username: string; password: string; from: string; to: string;
}
export interface WebhookChannel extends ChannelBase { url: string; secret: string }
export interface SyslogChannel extends ChannelBase {
  host: string; port: number; protocol: "udp" | "tcp"; format: "cef" | "json"; includeAudit: boolean;
}
export interface NotificationSettings {
  email: EmailChannel;
  teams: WebhookChannel;
  slack: WebhookChannel;
  webhook: WebhookChannel;
  telegram: TelegramChannel;
  syslog: SyslogChannel;
}

export type NotifyChannel = "telegram" | "email" | "teams" | "slack" | "webhook" | "syslog";

export interface NotificationRule {
  id: number; name: string; enabled: boolean; alertType: string | null; minSeverity: Severity;
  agentId: string | null; hostname: string | null; groupId: number | null; groupName: string | null;
  contains: string | null; channels: NotifyChannel[]; onRepeat: boolean; cooldownMinutes: number;
  sourceAlertId: number | null; createdBy: string; createdAt: string; lastFiredAt: string | null; fireCount: number;
  launchTool?: string | null; launchToolName?: string | null;
}

export interface NotificationRulesInfo {
  rules: NotificationRule[];
  channels: { id: NotifyChannel; label: string; enabled: boolean; rulesOnly: boolean; minSeverity: Severity }[];
  maxPerHour: number;
}

export interface NotificationLogEntry {
  time: string; channel: NotifyChannel; alertId: number; hostname: string; title: string;
  rule: string | null; repeat: boolean; ok: boolean; error: string | null;
}

/** Tipurile de alerte, cu denumirile afișate. */
export const ALERT_TYPE_LABELS: Record<string, string> = {
  "threat-intel": "Threat intel",
  "port-scan-inbound": "Scanare porturi (intrare)",
  "port-scan-outbound": "Scanare porturi (ieșire)",
  "network-sweep": "Baleiere rețea",
  "brute-force": "Brute-force",
  "inbound-exposed": "Serviciu expus",
  "beaconing": "Beaconing",
  "lolbin-network": "LOLBin în rețea",
  "suspicious-path": "Locație suspectă",
  "risky-port-outbound": "Port riscant",
  "new-listener": "Port nou deschis",
  "data-exfiltration": "Exfiltrare date",
  "dga": "DGA / DNS suspect",
  "agent-offline": "Stație offline",
  "policy-error": "Eroare politică",
  "unblock-request": "Cerere de deblocare",
  "traffic-threshold": "Consum de trafic",
  "virustotal-malicious": "Site periculos (VirusTotal)",
  "app-signature-invalid": "Semnătură invalidă",
  "geo-watch": "Țară monitorizată",
  "office-child-process": "Document Office → shell",
  "powershell-encoded": "PowerShell codat",
  "powershell-download": "PowerShell descarcă cod",
  "powershell-suspicious": "PowerShell ascuns",
  "lolbin-execution": "Unealtă Windows abuzată",
  "ransomware-prep": "Pregătire ransomware",
  "credential-dumping": "Furt de parole",
  "defense-evasion": "Dezactivarea protecției",
  "log-clearing": "Ștergerea jurnalelor",
  "account-manipulation": "Cont nou / administrator",
  "persistence-command": "Persistență (comandă)",
  "persistence-new": "Pornire automată nouă",
  "persistence-changed": "Pornire automată modificată",
  "script-from-download": "Script din Descărcări",
  "dropper-execution": "Program descărcat pornit",
  "discovery-burst": "Recunoaștere sistem",
  "launch-blocked": "Pornire blocată",
  "launch-watch": "Pornire program urmărit",
  "allowlist-blocked": "Aplicație neaprobată blocată",
  "exec-folder-blocked": "Execuție blocată (dosar interzis / USB)",
  "malicious-link": "Link periculos blocat", "malicious-download": "Descărcare periculoasă",
  "python-download-exec": "Python descarcă și rulează cod",
  "python-reverse-shell": "Python: reverse shell",
  "file-malicious": "Program periculos (VirusTotal)",
};

const regionNames = (() => {
  try { return new Intl.DisplayNames(["ro"], { type: "region" }); } catch { return null; }
})();

/** Numele țării în română, din codul ISO (ex. "RU" → "Rusia"). */
export function countryName(code?: string | null) {
  if (!code) return "";
  try { return regionNames?.of(code.toUpperCase()) ?? code; } catch { return code; }
}

/** Adresă din rețeaua locală / rezervată (RFC 1918, loopback, link-local, CGNAT, ULA IPv6). */
export function isPrivateIp(ip: string) {
  if (ip.includes(":")) return /^(::1$|fe[89ab]|f[cd])/i.test(ip);
  const p = ip.split(".").map(Number);
  return p[0] === 10 || p[0] === 127 || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168)
    || (p[0] === 169 && p[1] === 254) || (p[0] === 100 && p[1] >= 64 && p[1] <= 127) || p[0] === 0;
}

export class UnauthorizedError extends Error {}

export async function api<T = unknown>(path: string, method = "GET", body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      // Header anti-CSRF cerut de server pentru cererile care modifică starea
      "X-NetGuard-Csrf": "1",
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 401) {
    let detail = "";
    try {
      detail = JSON.parse(await res.text()).detail ?? "";
    } catch {
      /* fără corp */
    }
    // 401 cu mesaj (ex. cod MFA greșit) nu înseamnă sesiune expirată
    if (detail) throw new Error(detail);
    window.dispatchEvent(new Event("netguard:unauthorized"));
    throw new UnauthorizedError("Neautentificat");
  }
  if (res.status === 403) throw new Error("Nu ai drepturi pentru această acțiune (rolul tău nu o permite).");
  if (!res.ok) {
    let msg = await res.text();
    try {
      const j = JSON.parse(msg);
      msg = j.detail ?? j.title ?? msg;
    } catch {
      /* text simplu */
    }
    throw new Error(msg.replace(/^"|"$/g, "") || `Eroare ${res.status}`);
  }
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

export const RULE_LABELS: Record<RuleType, string> = {
  BlockIp: "Blocare IP",
  BlockPort: "Blocare port",
  BlockDomain: "Blocare site/domeniu",
  BlockApp: "Blocare aplicație",
  Isolate: "Izolare stație",
  BlockCountry: "Blocare țară",
  BlockCategory: "Blocare categorie de site-uri",
  AllowDomain: "Excepție: site permis",
  BlockLaunch: "Interzice pornirea unui program",
  BlockAppRun: "Interzice pornirea unei aplicații (cale)",
  BlockExecFolder: "Execuție interzisă într-un dosar (exe, msi, scripturi)",
};

export const DIR_LABELS: Record<Direction, string> = {
  Outbound: "Ieșire",
  Inbound: "Intrare",
  Listen: "Ascultă",
  Both: "Ambele",
};

export const SEVERITY_LABELS: Record<Severity, string> = {
  Low: "Scăzută",
  Medium: "Medie",
  High: "Ridicată",
  Critical: "Critică",
};

export const STATUS_LABELS: Record<AlertStatus, string> = {
  New: "Nouă",
  Acknowledged: "În analiză",
  Resolved: "Rezolvată",
};

export const ROLE_LABELS: Record<Role, string> = {
  Admin: "Administrator",
  Operator: "Operator",
  Viewer: "Doar vizualizare",
};

export const DAY_LABELS = ["L", "Ma", "Mi", "J", "V", "S", "D"];

export function fmtTime(iso: string) {
  const d = new Date(iso);
  return d.toLocaleTimeString("ro-RO", { hour12: false });
}

export function fmtDateTime(iso: string) {
  const d = new Date(iso);
  return d.toLocaleString("ro-RO", { hour12: false });
}

export function ago(iso: string) {
  const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
  if (s < 60) return `acum ${s}s`;
  if (s < 3600) return `acum ${Math.round(s / 60)} min`;
  if (s < 86400) return `acum ${Math.round(s / 3600)} h`;
  return `acum ${Math.round(s / 86400)} zile`;
}

export function fmtBytes(n?: number | null) {
  if (!n) return "–";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  let v = n;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v < 10 && i > 0 ? v.toFixed(1) : Math.round(v)} ${units[i]}`;
}

export function fmtSchedule(r: { scheduleDays?: string | null; scheduleStart?: string | null; scheduleEnd?: string | null }) {
  if (!r.scheduleDays) return null;
  const days = r.scheduleDays.split(",").map((d) => DAY_LABELS[Number(d) - 1]).join(" ");
  return `${days} · ${r.scheduleStart}–${r.scheduleEnd}`;
}

/** Porturi cunoscute – pentru a da context adminului. */
export const WELL_KNOWN_PORTS: Record<number, string> = {
  20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP", 68: "DHCP",
  80: "HTTP", 110: "POP3", 123: "NTP", 135: "RPC", 137: "NetBIOS", 138: "NetBIOS", 139: "NetBIOS",
  143: "IMAP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP", 636: "LDAPS",
  853: "DoT", 993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN", 1433: "MSSQL", 1723: "PPTP",
  3306: "MySQL", 3389: "RDP", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 5900: "VNC",
  5985: "WinRM", 5986: "WinRM-S", 6881: "BitTorrent", 8080: "HTTP-alt", 8443: "HTTPS-alt",
  9001: "Tor", 9050: "Tor", 51820: "WireGuard",
};

/** Porturi considerate riscante când sunt expuse sau folosite (evidențiate în UI). */
export const RISKY_PORTS = new Set([21, 23, 135, 137, 138, 139, 445, 1080, 3389, 4444, 5900, 5985, 5986, 6881, 9001, 9050]);

export function portLabel(port: number) {
  const name = WELL_KNOWN_PORTS[port];
  return name ? `${port} (${name})` : String(port);
}

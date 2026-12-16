import { useEffect, useState } from "react";
import { AlertTriangle, Bell, BellRing, ChevronDown, ChevronRight, Lock, PackageX, Plus, Search, ShieldCheck, ShieldOff, ShieldX, Trash2 } from "lucide-react";
import { ago, api, fmtBytes, fmtDateTime } from "../api";
import { useMe } from "../auth";
import { Empty, ErrorBox, useAsync } from "../components";
import { subscribe } from "../live";
import { rangeQuery, type Range } from "../Filters";
import { Table } from "../table";

interface BlockInfo { ruleId: number; scope: "agent" | "group" | "global"; group?: string | null; exact: boolean }
interface ProgramRow {
  name: string;
  description?: string | null;
  publisher?: string | null;
  version?: string | null;
  installLocation?: string | null;
  mainExe?: string | null;
  scope?: string;
  target?: string | null;
  blockable: boolean;
  protectedReason?: string | null;
  blocked?: BlockInfo | null;
  lastNetwork?: string | null;
  connections?: number;
  catalogSeen?: string | null;
  networkExes?: string[];
  signature?: string;
  signer?: string | null;
  kind?: "app" | "windows" | "store";
  suspicious?: string | null;
  versioned?: boolean;
  versions?: number;
  sent?: number;
  received?: number;
  runBlocked?: BlockInfo | null;
  registryKey?: string | null;
  uninstallable?: boolean;
  lastCommand?: { id: string; type: "uninstall" | "remove"; status: CommandStatus; createdAt: string; completedAt?: string | null; output?: string | null } | null;
}
type CommandStatus = "pending" | "sent" | "running" | "done" | "failed" | "expired";
interface ProgramsResponse { reportedAt?: string | null; days: number; programs: ProgramRow[]; others: ProgramRow[]; appManagement: boolean; agentVersion: string }
interface TrafficRule {
  id: number; agentId?: string | null; hostname?: string | null; appPath?: string | null; appName?: string | null;
  thresholdMb: number; direction: "total" | "sent" | "received"; windowMinutes: number; window: string; enabled: boolean;
  lastTriggeredAt?: string | null;
}
type AlarmTarget = { appPath: string | null; appName: string | null };

const PERIODS: [number, string][] = [[1, "24 h"], [7, "7 zile"], [30, "30 zile"]];
const DIR_LABEL = { total: "trimis + primit", sent: "trimis", received: "primit" } as const;

/** Comutator internet permis / blocat pentru fiecare aplicație a unei stații. */
export function AppControlTab({ agentId, range }: { agentId: string; range?: Range }) {
  const { canOperate, isAdmin } = useMe();
  const [removing, setRemoving] = useState<ProgramRow | null>(null);
  const [report, setReport] = useState<ProgramRow | null>(null);
  const [days, setDays] = useState(1);
  const [sortTraffic, setSortTraffic] = useState(false);
  // Perioada vine din selectorul paginii stației (dacă există), altfel din butoanele proprii
  const { data, error, reload } = useAsync(() => api<ProgramsResponse>(
    `/api/agents/${agentId}/programs?days=${days}${range ? rangeQuery(range) : ""}`), [agentId, days, range?.from, range?.to]);
  const alarms = useAsync(() => api<TrafficRule[]>(`/api/traffic-alerts?agentId=${agentId}`), [agentId]);
  const [alarmFor, setAlarmFor] = useState<AlarmTarget | null>(null);
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<"all" | "blocked" | "network">("all");
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [showSystem, setShowSystem] = useState(false);

  useEffect(() => subscribe({ rules: reload, commands: (id) => { if (id === agentId) reload(); } }), [reload, agentId]);

  /** Pornire permisă / interzisă (după dosar sau executabil). */
  const launch = async (row: ProgramRow, allowed: boolean) => {
    if (!row.target) return;
    if (!allowed && !confirm(`Interzici pornirea aplicației „${row.description ?? row.name}” pe această stație?\n\nOrice program din ${row.target} va fi oprit imediat la pornire, iar utilizatorul va vedea un mesaj de blocare.`)) return;
    setBusy("run:" + row.target);
    setMsg(null);
    try {
      const r = await api<{ warning?: string | null }>(`/api/agents/${agentId}/programs/launch`, "PUT", { target: row.target, name: row.description ?? row.name, allowed });
      if (r?.warning) setMsg(r.warning);
    } catch (e) {
      setMsg((e as Error).message);
    } finally {
      setBusy(null);
      reload();
    }
  };

  const toggle = async (row: ProgramRow, allowed: boolean) => {
    if (!row.target) return;
    if (!allowed && !confirm(`Blochezi accesul la internet pentru „${row.description ?? row.name}” pe această stație?\n\n${row.target}`)) return;
    setBusy(row.target);
    setMsg(null);
    try {
      await api(`/api/agents/${agentId}/programs/internet`, "PUT", { target: row.target, name: row.description ?? row.name, allowed });
    } catch (e) {
      setMsg((e as Error).message);
    } finally {
      setBusy(null);
      reload();
    }
  };

  const match = (r: ProgramRow) => {
    const t = q.trim().toLowerCase();
    if (t && !`${r.name} ${r.description ?? ""} ${r.publisher ?? ""} ${r.target ?? ""}`.toLowerCase().includes(t)) return false;
    if (filter === "blocked") return !!r.blocked;
    if (filter === "network") return !!r.lastNetwork;
    return true;
  };

  if (error) return <ErrorBox error={error} />;
  if (!data) return <div className="muted">Se încarcă…</div>;
  const bytes = (r: ProgramRow) => (r.sent ?? 0) + (r.received ?? 0);
  const order = (rows: ProgramRow[]) => (sortTraffic ? [...rows].sort((a, b) => bytes(b) - bytes(a)) : rows);
  const programs = order(data.programs.filter(match));
  const others = order(data.others.filter(match));
  const apps = others.filter((r) => r.kind === "app");
  const system = others.filter((r) => r.kind !== "app");
  const suspicious = data.others.filter((r) => r.suspicious).length;
  const blockedCount = [...data.programs, ...data.others].filter((r) => r.blocked).length;
  const hasAlarm = (target?: string | null) => !!target && (alarms.data ?? []).some((a) => a.appPath?.toLowerCase() === target.toLowerCase());
  const rowProps = {
    canOperate, busy, onToggle: toggle, onLaunch: launch, onAlarm: (r: ProgramRow) => setAlarmFor({ appPath: r.target ?? null, appName: r.description ?? r.name }), hasAlarm,
    canRemove: isAdmin && data.appManagement, onRemove: setRemoving, onReport: setReport,
  };

  return (
    <div>
      <div className="toolbar">
        <div className="search-box"><Search size={14} />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Caută aplicație, fișier, producător sau dosar…" />
        </div>
        <div className="seg">
          <button className={filter === "all" ? "active" : ""} onClick={() => setFilter("all")}>Toate ({data.programs.length + data.others.length})</button>
          <button className={filter === "network" ? "active" : ""} onClick={() => setFilter("network")}>Folosesc rețeaua</button>
          <button className={filter === "blocked" ? "active" : ""} onClick={() => setFilter("blocked")}>Blocate ({blockedCount})</button>
        </div>
        {!range && (
          <div className="seg" title="Perioada pentru traficul trimis / primit">
            {PERIODS.map(([d, l]) => <button key={d} className={days === d ? "active" : ""} onClick={() => setDays(d)}>Trafic {l}</button>)}
          </div>
        )}
        <label className="check small inline-check"><input type="checkbox" checked={sortTraffic} onChange={(e) => setSortTraffic(e.target.checked)} /> sortează după trafic</label>
        <span className="muted small">
          {data.reportedAt ? `Inventar raportat ${ago(data.reportedAt)}` : "Inventarul nu a fost încă raportat (agent ≥ 0.4.0)"}
        </span>
      </div>
      <AlarmList agentId={agentId} rules={alarms.data ?? []} canOperate={canOperate} reload={alarms.reload}
        onAdd={() => setAlarmFor({ appPath: null, appName: null })} />
      <ErrorBox error={msg} />
      {!data.appManagement && (
        <div className="cat-note"><AlertTriangle size={16} />
          <span>Agentul de pe această stație are versiunea {data.agentVersion}: interzicerea pornirii aplicațiilor și dezinstalarea de la distanță funcționează de la 0.6.0.</span>
        </div>
      )}
      {suspicious > 0 && (
        <div className="cat-note"><AlertTriangle size={16} />
          <span>{suspicious} {suspicious === 1 ? "aplicație merită" : "aplicații merită"} verificate (nesemnate digital sau pornite din locații folosite de malware) – sunt marcate cu roșu mai jos.</span>
        </div>
      )}

      <h4 className="apps-section">Programe instalate ({programs.length})</h4>
      {programs.length === 0 ? <Empty>Niciun program.</Empty> : (
        <div className="table-wrap">
          <Table noSearch className="apps-table">
            <thead><tr><th>Aplicație</th><th>Dosar</th><th>Rețea</th><th className="num">Trimis</th><th className="num">Primit</th><th>Pornire</th><th>Internet</th><th /></tr></thead>
            <tbody>{programs.map((r, i) => <ProgramTableRow key={i} r={r} {...rowProps} />)}</tbody>
          </Table>
        </div>
      )}

      <h4 className="apps-section">Alte aplicații care au folosit rețeaua ({apps.length})</h4>
      <p className="muted small">Programe portabile sau pornite din alte dosare (ex. Descărcări, Desktop). Blocarea se face pe executabil.</p>
      {apps.length === 0 ? <Empty>Nicio altă aplicație.</Empty> : <OthersTable rows={apps} {...rowProps} />}

      {system.length > 0 && (
        <>
          <button className="link apps-section-toggle" onClick={() => setShowSystem(!showSystem)}>
            {showSystem ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
            Componente Windows și aplicații Microsoft Store ({system.length})
          </button>
          {showSystem && <OthersTable rows={system} {...rowProps} />}
        </>
      )}

      {removing && <RemoveDialog agentId={agentId} r={removing} onClose={(done) => { setRemoving(null); if (done) reload(); }} />}
      {report?.lastCommand && (
        <div className="modal-backdrop" onClick={() => setReport(null)}>
          <div className="modal wide" onClick={(e) => e.stopPropagation()}>
            <h3><PackageX size={16} /> {report.lastCommand.type === "remove" ? "Eliminare completă" : "Dezinstalare"}: {report.name}</h3>
            <p className="small"><CommandBadge c={report.lastCommand} /> · cerută {fmtDateTime(report.lastCommand.createdAt)}
              {report.lastCommand.completedAt && <> · terminată {fmtDateTime(report.lastCommand.completedAt)}</>}</p>
            <pre className="cmd-report">{report.lastCommand.output || "Fără raport încă."}</pre>
            {report.lastCommand.status === "failed" && report.lastCommand.type === "uninstall" && (
              <p className="small">Dezinstalarea nu a reușit: poți folosi <b>Eliminare completă</b>, care șterge programul și fără programul lui de dezinstalare.</p>
            )}
            <div className="modal-actions"><button onClick={() => setReport(null)}>Închide</button></div>
          </div>
        </div>
      )}
      {alarmFor && <AlarmDialog agentId={agentId} target={alarmFor} onClose={(saved) => { setAlarmFor(null); if (saved) alarms.reload(); }} />}
      <p className="muted small">
        Trimis / primit: octeții raportați de agent la închiderea conexiunilor, în perioada aleasă (o descărcare lungă e numărată când se
        termină). Blocarea unui program instalat se aplică tuturor executabilelor din dosarul lui (inclusiv celor apărute după actualizări), pe ieșire
        și intrare. Dosarele Windows, procesele critice și agentul NetGuard nu pot fi blocate. Coloana „Rețea” arată ultima conexiune reală
        și numărul de conexiuni din ultimele 30 de zile.
      </p>
    </div>
  );
}

type RowProps = {
  canOperate: boolean; busy: string | null; onToggle: (r: ProgramRow, allowed: boolean) => void;
  onLaunch: (r: ProgramRow, allowed: boolean) => void;
  onAlarm: (r: ProgramRow) => void; hasAlarm: (target?: string | null) => boolean;
  canRemove: boolean; onRemove: (r: ProgramRow) => void; onReport: (r: ProgramRow) => void;
};

function OthersTable({ rows, ...p }: { rows: ProgramRow[] } & RowProps) {
  return (
    <div className="table-wrap">
      <Table className="apps-table">
        <thead><tr><th>Aplicație</th><th>Semnătură</th><th>Executabil</th><th>Rețea</th><th className="num">Trimis</th><th className="num">Primit</th><th>Pornire</th><th>Internet</th></tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.target} className={[r.blocked ? "app-blocked" : "", r.suspicious ? "app-suspicious" : ""].join(" ").trim() || undefined}>
              <td>
                <b>{r.description || r.name}</b>
                <div className="muted small">
                  <span className="mono">{r.name}</span>
                  {r.publisher && <> · {r.publisher}</>}
                  {r.version && <> · {r.version.split(" ")[0].slice(0, 24)}</>}
                </div>
                {r.suspicious && <div className="suspicious-note"><AlertTriangle size={12} /> {r.suspicious}</div>}
              </td>
              <td><Signature r={r} /></td>
              <td className="mono small break">
                {r.target}
                {r.versioned && (
                  <div className="muted" style={{ fontFamily: "inherit" }}>
                    {(r.versions ?? 1) > 1 ? `${r.versions} versiuni văzute; ` : ""}dosar versionat – blocarea se pierde la actualizare
                  </div>
                )}
              </td>
              <td className="small"><NetworkCell r={r} /></td>
              <TrafficCells r={r} />
              <td><LaunchSwitch r={r} {...p} /></td>
              <td><InternetCell r={r} {...p} /></td>
            </tr>
          ))}
        </tbody>
      </Table>
    </div>
  );
}

function ProgramTableRow({ r, ...p }: { r: ProgramRow } & RowProps) {
  const c = r.lastCommand;
  const inProgress = c && (c.status === "pending" || c.status === "sent" || c.status === "running");
  return (
    <tr className={r.blocked || r.runBlocked ? "app-blocked" : undefined}>
      <td>
        <b>{r.name}</b>{r.version && <span className="muted small"> {r.version}</span>}
        <div className="muted small">{r.publisher ?? "producător necunoscut"}{r.scope && r.scope !== "machine" ? ` · doar pentru ${r.scope.replace("user:", "")}` : ""}</div>
        {c && <button className="link small" onClick={() => p.onReport(r)} title="Raportul stației"><CommandBadge c={c} /></button>}
      </td>
      <td className="mono small break" title={r.mainExe ?? undefined}>{r.target ?? <span className="muted">dosar necunoscut</span>}</td>
      <td className="small">
        <NetworkCell r={r} />
        {r.networkExes && r.networkExes.length > 0 && <div className="muted mono">{r.networkExes.slice(0, 3).join(", ")}{r.networkExes.length > 3 ? "…" : ""}</div>}
      </td>
      <TrafficCells r={r} />
      <td><LaunchSwitch r={r} {...p} /></td>
      <td><InternetCell r={r} {...p} /></td>
      <td>
        {p.canRemove && r.registryKey && !r.name.toLowerCase().includes("netguard") && (
          <button className="btn-icon danger" disabled={!!inProgress} title={inProgress ? "Comandă în curs" : "Dezinstalează / elimină complet"} onClick={() => p.onRemove(r)}>
            <PackageX size={15} />
          </button>
        )}
      </td>
    </tr>
  );
}

const COMMAND_LABELS: Record<CommandStatus, string> = {
  pending: "în așteptare (stația o preia în câteva secunde)", sent: "trimisă stației", running: "în curs pe stație",
  done: "reușită", failed: "eșuată – vezi raportul", expired: "expirată (stația nu a preluat-o)",
};

function CommandBadge({ c }: { c: NonNullable<ProgramRow["lastCommand"]> }) {
  const cls = c.status === "done" ? "good" : c.status === "failed" || c.status === "expired" ? "bad" : "warn";
  return <span className={`badge ${cls}`}>{c.type === "remove" ? "Eliminare completă" : "Dezinstalare"}: {COMMAND_LABELS[c.status]}</span>;
}

/** Pornire permisă / interzisă (regulă BlockAppRun pe dosarul sau executabilul aplicației). */
function LaunchSwitch({ r, canOperate, busy, onLaunch }: { r: ProgramRow } & RowProps) {
  const blocked = !!r.runBlocked;
  if (!r.blockable) return <span className="badge" title={r.protectedReason ?? undefined}><Lock size={11} /> protejat</span>;
  if (blocked && !r.runBlocked!.exact) {
    const label = r.runBlocked!.scope === "group" ? `prin grupul ${r.runBlocked!.group ?? ""}` : r.runBlocked!.scope === "global" ? "prin regulă globală" : `prin regula #${r.runBlocked!.ruleId}`;
    return <span className="badge bad" title="Modifică regula din Politici"><Lock size={11} /> interzisă {label}</span>;
  }
  const isBusy = busy === "run:" + r.target;
  return (
    <label className={`switch ${blocked ? "off" : "on"} ${isBusy ? "busy" : ""}`} title={blocked ? "Pornirea e interzisă – clic pentru a permite" : "Pornirea e permisă – clic pentru a interzice"}>
      <input type="checkbox" checked={!blocked} disabled={!canOperate || isBusy} onChange={(e) => onLaunch(r, e.target.checked)} />
      <span className="track"><span className="thumb" /></span>
      <span className="switch-label">{blocked ? "Interzisă" : "Permisă"}</span>
    </label>
  );
}

interface RemovalPreview { name: string; publisher?: string | null; version?: string | null; folder?: string | null; autoruns: { location: string; name: string; command: string }[]; recentStarts: number }

/** Dezinstalare (silențioasă) sau eliminare completă a unui program instalat, cu confirmare. */
function RemoveDialog({ agentId, r, onClose }: { agentId: string; r: ProgramRow; onClose: (done: boolean) => void }) {
  const [mode, setMode] = useState<"uninstall" | "remove">(r.uninstallable ? "uninstall" : "remove");
  const [agree, setAgree] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const preview = useAsync(() => api<RemovalPreview>(`/api/agents/${agentId}/programs/removal-preview?registryKey=${encodeURIComponent(r.registryKey!)}`), [agentId, r.registryKey]);
  const pv = preview.data;
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setError(null);
    try { await api(`/api/agents/${agentId}/programs/remove`, "POST", { registryKey: r.registryKey, mode }); onClose(true); }
    catch (err) { setError((err as Error).message); setBusy(false); }
  };
  return (
    <div className="modal-backdrop" onClick={() => onClose(false)}>
      <form className="modal wide" onClick={(e) => e.stopPropagation()} onSubmit={submit}>
        <h3><PackageX size={16} /> Dezinstalare: {r.name}{r.version ? ` ${r.version}` : ""}</h3>
        <p className="muted small">{r.publisher ?? "producător necunoscut"}{r.scope && r.scope !== "machine" ? ` · instalat doar pentru ${r.scope.replace("user:", "")}` : ""}</p>
        <div className="remove-modes">
          <label className={`remove-mode ${mode === "uninstall" ? "active" : ""} ${r.uninstallable ? "" : "disabled"}`}>
            <input type="radio" name="mode" checked={mode === "uninstall"} disabled={!r.uninstallable} onChange={() => { setMode("uninstall"); setAgree(false); }} />
            <div>
              <b>Dezinstalare</b>
              <div className="small muted">Rulează programul de dezinstalare al aplicației, fără ferestre (MSI, Inno Setup, NSIS…). Metoda recomandată.
                {!r.uninstallable && " Programul nu are o comandă de dezinstalare."}</div>
            </div>
          </label>
          <label className={`remove-mode danger ${mode === "remove" ? "active" : ""}`}>
            <input type="radio" name="mode" checked={mode === "remove"} onChange={() => { setMode("remove"); setAgree(false); }} />
            <div>
              <b>Eliminare completă</b>
              <div className="small muted">Pentru programele care nu se dezinstalează: șterge programul și urmele lui, fără programul de dezinstalare.</div>
            </div>
          </label>
        </div>
        {mode === "remove" && (
          <div className="small preview-box">
            <b>Se vor elimina de pe stație:</b>
            <ul>
              <li>procesele care rulează din dosarul programului{pv && pv.recentStarts > 0 ? ` (${pv.recentStarts} porniri în ultimele 7 zile)` : ""};</li>
              <li>serviciile și sarcinile programate care pornesc din dosar{pv && pv.autoruns.length > 0 ? ":" : ";"}
                {pv && pv.autoruns.length > 0 && <ul className="mono">{pv.autoruns.map((a, i) => <li key={i}>{a.location}: {a.name}</li>)}</ul>}
              </li>
              <li>dosarul programului: <span className="mono">{pv?.folder ?? r.installLocation ?? "necunoscut"}</span>;</li>
              <li>scurtăturile din meniul Start și de pe desktop care indică spre dosar;</li>
              <li>datele aplicației din profilurile utilizatorilor și ProgramData (dosare cu numele exact al programului – <b>inclusiv setările și fișierele salvate de aplicație</b>);</li>
              <li>cheile de registry: cheia de dezinstalare, App Paths, <span className="mono">{"Software\\" + (r.publisher ? "Producător\\" : "") + r.name.replace(/\s*\(.*?\)|\s+v?\d+(\.\d+)+.*/g, "")}</span>, pornirea automată.</li>
            </ul>
            <span className="muted">Protecții: dosarele de sistem (Windows, Program Files, profiluri) și dosarele care nu poartă numele programului nu sunt șterse niciodată. Fișierele folosite sunt șterse la repornire.</span>
          </div>
        )}
        <label className="check" style={{ marginTop: 8 }}>
          <input type="checkbox" checked={agree} onChange={(e) => setAgree(e.target.checked)} />
          {mode === "remove" ? "Înțeleg că eliminarea completă este ireversibilă" : "Confirm dezinstalarea programului de pe această stație"}
        </label>
        <ErrorBox error={error ?? preview.error} />
        <div className="modal-actions">
          <button type="button" onClick={() => onClose(false)}>Anulează</button>
          <button type="submit" className="primary danger" disabled={!agree || busy}>{mode === "remove" ? "Elimină complet" : "Dezinstalează"}</button>
        </div>
        <p className="muted small">Comanda e semnată de server și executată de agent în fundal; rezultatul apare lângă numele programului.</p>
      </form>
    </div>
  );
}

function Signature({ r }: { r: ProgramRow }) {
  switch (r.signature) {
    case "Valid": return <span className="sig sig-ok" title={`Semnat de ${r.signer ?? "?"}`}><ShieldCheck size={13} /> {r.signer ?? "semnat"}</span>;
    case "Invalid": return <span className="sig sig-bad" title="Fișierul a fost modificat după semnare"><ShieldX size={13} /> invalidă</span>;
    case "Unsigned": return <span className="sig sig-warn"><ShieldOff size={13} /> nesemnat</span>;
    case "Untrusted": return <span className="sig sig-warn" title="Semnătură de la o autoritate în care Windows nu are încredere"><ShieldOff size={13} /> neîncredere</span>;
    default: return <span className="muted small" title="Detaliile fișierului nu au fost încă raportate de agent">neverificată</span>;
  }
}

function NetworkCell({ r }: { r: ProgramRow }) {
  if (r.lastNetwork)
    return <span title={fmtDateTime(r.lastNetwork)}>{ago(r.lastNetwork)}{r.connections ? <span className="muted"> · {r.connections.toLocaleString("ro-RO")} conex.</span> : null}</span>;
  if (r.catalogSeen)
    return <span className="muted" title="Fără conexiuni în ultimele 30 de zile; data la care agentul a văzut aplicația folosind rețeaua">văzută {ago(r.catalogSeen)}</span>;
  return <span className="muted">–</span>;
}

function TrafficCells({ r }: { r: ProgramRow }) {
  const cell = (n?: number) => <td className="num small">{n ? fmtBytes(n) : <span className="muted">–</span>}</td>;
  return <>{cell(r.sent)}{cell(r.received)}</>;
}

function AlarmButton({ r, canOperate, onAlarm, hasAlarm }: { r: ProgramRow } & RowProps) {
  if (!canOperate || !r.target) return null;
  const on = hasAlarm(r.target);
  return (
    <button className={`btn-icon alarm-btn ${on ? "on" : ""}`} onClick={() => onAlarm(r)}
      title={on ? "Are o alarmă de trafic – clic pentru încă una" : "Alarmă când aplicația consumă peste N MB"}>
      {on ? <BellRing size={14} /> : <Bell size={14} />}
    </button>
  );
}

function InternetCell(props: { r: ProgramRow } & RowProps) {
  return <span className="internet-cell"><InternetSwitch {...props} /><AlarmButton {...props} /></span>;
}

function InternetSwitch({ r, canOperate, busy, onToggle }: { r: ProgramRow } & RowProps) {
  const blocked = !!r.blocked;
  if (!r.blockable)
    return <span className="badge" title={r.protectedReason ?? undefined}><Lock size={11} /> protejat</span>;
  if (blocked && !r.blocked!.exact) {
    const label = r.blocked!.scope === "group" ? `prin grupul ${r.blocked!.group ?? ""}` : r.blocked!.scope === "global" ? "prin regulă globală" : `prin regula #${r.blocked!.ruleId}`;
    return <span className="badge bad" title="Modifică regula din Politici"><Lock size={11} /> blocat {label}</span>;
  }
  const isBusy = busy === r.target;
  return (
    <label className={`switch ${blocked ? "off" : "on"} ${isBusy ? "busy" : ""}`} title={blocked ? "Internet blocat – clic pentru a permite" : "Internet permis – clic pentru a bloca"}>
      <input type="checkbox" checked={!blocked} disabled={!canOperate || isBusy} onChange={(e) => onToggle(r, e.target.checked)} />
      <span className="track"><span className="thumb" /></span>
      <span className="switch-label">{blocked ? "Blocat" : "Permis"}</span>
    </label>
  );
}

function AlarmList({ agentId, rules, canOperate, reload, onAdd }: {
  agentId: string; rules: TrafficRule[]; canOperate: boolean; reload: () => void; onAdd: () => void;
}) {
  const [err, setErr] = useState<string | null>(null);
  const update = async (r: TrafficRule, enabled: boolean) => {
    try {
      await api(`/api/traffic-alerts/${r.id}`, "PUT", { ...r, enabled });
      reload();
    } catch (e) { setErr((e as Error).message); }
  };
  const remove = async (r: TrafficRule) => {
    if (!confirm(`Ștergi alarma pentru ${r.appName ?? "orice aplicație"}?`)) return;
    await api(`/api/traffic-alerts/${r.id}`, "DELETE").catch((e) => setErr(e.message));
    reload();
  };
  return (
    <div className="card alarm-card">
      <div className="chart-head" style={{ marginBottom: rules.length ? 8 : 0 }}>
        <div>
          <b><Bell size={14} /> Alarme de trafic ({rules.length})</b>
          <div className="muted small">Alertă când o aplicație transferă mai mult decât limita aleasă. Verificare la 5 minute; alerta apare în Alerte și pe canalele de notificare.</div>
        </div>
        {canOperate && <button onClick={onAdd}><Plus size={14} /> Alarmă pentru orice aplicație</button>}
      </div>
      <ErrorBox error={err} />
      {rules.length > 0 && (
        <Table className="compact">
          <thead><tr><th>Aplicație</th><th>Limită</th><th>Interval</th><th>Stații</th><th>Ultima declanșare</th><th>Activă</th><th /></tr></thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.id} className={r.enabled ? undefined : "closed"}>
                <td>{r.appName ?? <i>orice aplicație</i>}{r.appPath && <div className="muted small mono break">{r.appPath}</div>}</td>
                <td><b>{r.thresholdMb.toLocaleString("ro-RO")} MB</b> <span className="muted small">{DIR_LABEL[r.direction]}</span></td>
                <td className="small">{r.window}</td>
                <td className="small">{r.agentId ? (r.agentId === agentId ? "această stație" : r.hostname) : "toate stațiile"}</td>
                <td className="small">{r.lastTriggeredAt ? <span title={fmtDateTime(r.lastTriggeredAt)}>{ago(r.lastTriggeredAt)}</span> : <span className="muted">niciodată</span>}</td>
                <td><input type="checkbox" checked={r.enabled} disabled={!canOperate} onChange={(e) => update(r, e.target.checked)} /></td>
                <td>{canOperate && <button className="btn-icon" onClick={() => remove(r)} title="Șterge"><Trash2 size={14} /></button>}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      )}
    </div>
  );
}

function AlarmDialog({ agentId, target, onClose }: { agentId: string; target: AlarmTarget; onClose: (saved: boolean) => void }) {
  const [threshold, setThreshold] = useState(500);
  const [direction, setDirection] = useState<"total" | "sent" | "received">("total");
  const [windowMinutes, setWindowMinutes] = useState(1440);
  const [allStations, setAllStations] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await api("/api/traffic-alerts", "POST", {
        agentId: allStations ? null : agentId, appPath: target.appPath, appName: target.appName,
        thresholdMb: threshold, direction, windowMinutes, enabled: true,
      });
      onClose(true);
    } catch (err) { setError((err as Error).message); }
  };

  return (
    <div className="modal-backdrop" onClick={() => onClose(false)}>
      <form className="modal" onClick={(e) => e.stopPropagation()} onSubmit={save}>
        <h3><Bell size={16} /> Alarmă de trafic</h3>
        <p className="small">
          {target.appPath
            ? <>Aplicația <b>{target.appName}</b><br /><span className="mono muted break">{target.appPath}</span></>
            : <>Pentru <b>orice aplicație</b> – fiecare aplicație e verificată separat.</>}
        </p>
        <div className="form-grid">
          <label className="field"><span>Limită (MB)</span>
            <input type="number" min={1} required value={threshold} onChange={(e) => setThreshold(Number(e.target.value))} /></label>
          <label className="field"><span>Ce se măsoară</span>
            <select value={direction} onChange={(e) => setDirection(e.target.value as typeof direction)}>
              <option value="total">Total (trimis + primit)</option>
              <option value="sent">Doar trimis (upload)</option>
              <option value="received">Doar primit (download)</option>
            </select></label>
          <label className="field"><span>În intervalul</span>
            <select value={windowMinutes} onChange={(e) => setWindowMinutes(Number(e.target.value))}>
              <option value={60}>ultima oră</option>
              <option value={1440}>ultimele 24 de ore</option>
              <option value={10080}>ultimele 7 zile</option>
            </select></label>
        </div>
        <div className="seg" style={{ margin: "4px 0 10px" }}>
          {[1, 100, 500, 1024, 5120].map((v) => (
            <button type="button" key={v} className={threshold === v ? "active" : ""} onClick={() => setThreshold(v)}>{v >= 1024 ? `${v / 1024} GB` : `${v} MB`}</button>
          ))}
        </div>
        <label className="check"><input type="checkbox" checked={allStations} onChange={(e) => setAllStations(e.target.checked)} /> Aplică pe toate stațiile (nu doar pe aceasta)</label>
        <p className="muted small">
          Exemplu: o alarmă „trimis &gt; 500 MB în 24 de ore” pe un program de contabilitate semnalează o posibilă scurgere de date.
          Alerta se declanșează cel mult o dată pe interval pentru fiecare stație și aplicație.
        </p>
        <ErrorBox error={error} />
        <div className="modal-actions">
          <button type="button" onClick={() => onClose(false)}>Anulează</button>
          <button type="submit" className="primary">Creează alarma</button>
        </div>
      </form>
    </div>
  );
}

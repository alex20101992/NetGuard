import { useEffect, useState } from "react";
import { ArrowLeft, Ban, Globe, Network, ShieldAlert, SquareTerminal } from "lucide-react";
import {
  ago, ALERT_TYPE_LABELS, api, fmtDateTime, SEVERITY_LABELS, STATUS_LABELS,
  type Alert, type AlertStatus, type Incident, type TimelineItem,
} from "../api";
import { useMe } from "../auth";
import { Empty, ErrorBox, SeverityBadge, useAgents, useAsync } from "../components";
import { subscribe } from "../live";
import { ProcBadges } from "./Processes";
import { Table } from "../table";

/** Tehnicile MITRE ca etichete scurte (T1059.001 PowerShell → T1059.001). */
function MitreChips({ mitre, max = 6 }: { mitre?: string | null; max?: number }) {
  if (!mitre) return null;
  const items = mitre.split(/; |, (?=T\d)/).map((x) => x.trim()).filter(Boolean);
  return (
    <span className="mitre-chips">
      {items.slice(0, max).map((m) => {
        const id = m.split(" ")[0];
        return (
          <a key={m} className="mitre" href={`https://attack.mitre.org/techniques/${id.replace(".", "/")}/`} target="_blank" rel="noreferrer noopener" title={m}
            onClick={(e) => e.stopPropagation()}>{id}</a>
        );
      })}
      {items.length > max && <span className="muted small">+{items.length - max}</span>}
    </span>
  );
}

export default function Incidents({ id }: { id?: number }) {
  if (id) return <IncidentDetail id={id} />;
  return <IncidentList />;
}

function IncidentList() {
  const { agents } = useAgents();
  const [status, setStatus] = useState<"open" | AlertStatus | "">("open");
  const [agentId, setAgentId] = useState("");
  const qs = new URLSearchParams();
  if (status === "open") qs.set("open", "true"); else if (status) qs.set("status", status);
  if (agentId) qs.set("agentId", agentId);
  const { data, error, reload } = useAsync(() => api<Incident[]>(`/api/incidents?${qs}`), [status, agentId]);
  useEffect(() => subscribe({ incidentsChanged: reload }), [reload]);

  return (
    <div>
      <h2>Incidente</h2>
      <p className="muted small">
        Alertele legate ale aceleiași stații (apărute la cel mult 2 ore una de alta) sunt grupate într-un incident, cu cronologia completă:
        procese, comenzi, site-uri blocate, conexiuni. Mai multe tipuri de alerte în același incident = atac în mai multe etape (severitate crescută).
      </p>
      <div className="toolbar">
        <select value={status} onChange={(e) => setStatus(e.target.value as typeof status)}>
          <option value="open">Deschise (noi + în analiză)</option>
          <option value="">Toate</option>
          {(Object.keys(STATUS_LABELS) as AlertStatus[]).map((s) => <option key={s} value={s}>{STATUS_LABELS[s]}</option>)}
        </select>
        <select value={agentId} onChange={(e) => setAgentId(e.target.value)}>
          <option value="">Toate stațiile</option>
          {agents.map((a) => <option key={a.id} value={a.id}>{a.hostname}</option>)}
        </select>
        <button onClick={reload}>↻</button>
        <span className="muted small">{data?.length ?? 0} incidente</span>
      </div>
      <ErrorBox error={error} />
      {data && data.length === 0 && <Empty>Niciun incident pentru filtrele alese. 🎉</Empty>}
      {data && data.length > 0 && (
        <div className="table-wrap">
          <Table>
            <thead><tr><th>Severitate</th><th>Ultima activitate</th><th>Stație</th><th>Incident</th><th>Alerte</th><th>MITRE ATT&amp;CK</th><th>Stare</th></tr></thead>
            <tbody>
              {data.map((i) => (
                <tr key={i.id} className={`clickable ${i.status === "Resolved" ? "closed" : ""}`} onClick={() => { location.hash = `#/incidents/${i.id}`; }}>
                  <td><SeverityBadge s={i.severity} /></td>
                  <td className="small" title={fmtDateTime(i.lastSeen)}>{ago(i.lastSeen)}</td>
                  <td>{i.hostname}</td>
                  <td className="wrap">
                    <b>#{i.id} {i.title}</b>
                    <div className="small muted">{i.types.split(",").map((t) => ALERT_TYPE_LABELS[t] ?? t).join(" · ")}</div>
                  </td>
                  <td>{i.alertCount}</td>
                  <td><MitreChips mitre={i.mitre} max={4} /></td>
                  <td className="small">{STATUS_LABELS[i.status]}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      )}
    </div>
  );
}

interface IncidentDetailData { incident: Incident; alerts: Alert[]; timeline: TimelineItem[]; window: { from: string; to: string } }

function IncidentDetail({ id }: { id: number }) {
  const { canOperate } = useMe();
  const { data, error, reload } = useAsync(() => api<IncidentDetailData>(`/api/incidents/${id}`), [id]);
  const [all, setAll] = useState(false);
  const [note, setNote] = useState("");
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => subscribe({ incidentsChanged: reload, alertsChanged: reload }), [reload]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <div className="muted">Se încarcă…</div>;
  const inc = data.incident;
  const setStatus = async (s: AlertStatus) => {
    setErr(null);
    try { await api(`/api/incidents/${id}/status`, "PUT", { status: s, note: note || undefined }); setNote(""); reload(); }
    catch (e) { setErr((e as Error).message); }
  };
  const items = data.timeline.filter((t) => all || t.kind === "alert" || t.relevant);
  const hidden = data.timeline.length - items.length;

  return (
    <div>
      <a href="#/incidents" className="small"><ArrowLeft size={13} /> Toate incidentele</a>
      <h2 style={{ marginTop: 6 }}><SeverityBadge s={inc.severity} /> Incident #{inc.id}: {inc.title}</h2>
      <div className="card incident-head">
        <div className="small">
          Stație: {inc.agentId ? <a href={`#/endpoints/${inc.agentId}`}>{inc.hostname}</a> : inc.hostname} ·
          Severitate: {SEVERITY_LABELS[inc.severity]} · {inc.alertCount} alerte · Stare: <b>{STATUS_LABELS[inc.status]}</b><br />
          Prima activitate: {fmtDateTime(inc.firstSeen)} · Ultima: {fmtDateTime(inc.lastSeen)}
          {inc.handledBy && <><br />Tratat de: {inc.handledBy}{inc.note ? ` – ${inc.note}` : ""}</>}
        </div>
        {inc.mitre && <div className="small" style={{ marginTop: 6 }}>Tehnici MITRE ATT&amp;CK: <MitreChips mitre={inc.mitre} max={20} /></div>}
        {canOperate && (
          <div className="toolbar" style={{ marginTop: 10 }}>
            <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="notă (concluzia analizei, măsuri luate)" maxLength={2000} style={{ flex: 1, minWidth: 260 }} />
            {inc.status !== "Acknowledged" && inc.status !== "Resolved" && <button onClick={() => setStatus("Acknowledged")}>În analiză</button>}
            {inc.status !== "Resolved" && <button className="primary" onClick={() => setStatus("Resolved")}>Rezolvat (închide și alertele)</button>}
            {inc.status === "Resolved" && <button onClick={() => setStatus("New")}>Redeschide</button>}
            {inc.agentId && <a className="btn" href={`#/endpoints/${inc.agentId}`}>Izolează / blochează din pagina stației</a>}
          </div>
        )}
        <ErrorBox error={err} />
      </div>

      <h3>Cronologie</h3>
      <div style={{ display: "flex", gap: 12, alignItems: "center", margin: "6px 0 12px" }}>
        <label className="small" style={{ display: "inline-flex", alignItems: "center", gap: 6, cursor: "pointer" }}>
          <input type="checkbox" checked={all} onChange={(e) => setAll(e.target.checked)} style={{ width: "auto", margin: 0 }} />
          toate procesele din interval ({fmtDateTime(data.window.from)} – {fmtDateTime(data.window.to)})
        </label>
        {!all && hidden > 0 && <span className="muted small">{hidden} evenimente obișnuite ascunse</span>}
      </div>
      <div className="timeline">
        {items.map((t) => <TimelineRow key={`${t.kind}-${t.id}`} t={t} />)}
        {items.length === 0 && <p className="muted small">Fără evenimente în interval.</p>}
      </div>
    </div>
  );
}

function TimelineRow({ t }: { t: TimelineItem }) {
  const time = new Date(t.time).toLocaleTimeString("ro-RO", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  if (t.kind === "alert")
    return (
      <div className="tl-row tl-alert">
        <span className="tl-time">{time}</span>
        <span className="tl-icon"><ShieldAlert size={15} /></span>
        <div>
          <SeverityBadge s={t.severity} /> <b>{t.title}</b>{t.count > 1 && <span className="muted"> ×{t.count}</span>}
          <div className="small muted">{ALERT_TYPE_LABELS[t.type] ?? t.type} <MitreChips mitre={t.mitre} /> · <a href="#/alerts">alerta #{t.id}</a></div>
        </div>
      </div>
    );
  if (t.kind === "process")
    return (
      <div className={`tl-row tl-process ${t.blocked || t.flag ? "tl-hot" : ""}`}>
        <span className="tl-time">{time}</span>
        <span className="tl-icon">{t.blocked ? <Ban size={15} /> : <SquareTerminal size={15} />}</span>
        <div>
          <b>{t.name}</b> <ProcBadges p={{ blocked: t.blocked, flag: t.flag, elevated: t.elevated, category: t.category as "terminal" | null, vt: null, signature: null }} />
          <span className="small muted"> pornit de {t.parentName ?? "?"} · {t.user ?? "?"} · PID {t.pid}</span>
          {t.commandLine && <div className="mono small break tl-cmd">{t.commandLine}</div>}
        </div>
      </div>
    );
  if (t.kind === "dns")
    return (
      <div className="tl-row">
        <span className="tl-time">{time}</span>
        <span className="tl-icon"><Globe size={15} /></span>
        <div className="small">Site blocat: <b className="mono">{t.queryName}</b> <span className="muted">({t.processName} · {t.blockedBy})</span></div>
      </div>
    );
  return (
    <div className="tl-row">
      <span className="tl-time">{time}</span>
      <span className="tl-icon"><Network size={15} /></span>
      <div className="small">
        Conexiune {t.direction === "Inbound" ? "de la" : "către"} <b className="mono">{t.remoteDomain ?? t.remoteAddress}:{t.remotePort}</b>
        <span className="muted"> ({t.processName}{t.country ? ` · ${t.country}` : ""})</span>
      </div>
    </div>
  );
}

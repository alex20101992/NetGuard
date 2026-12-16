import { useEffect, useState } from "react";
import {
  ALERT_TYPE_LABELS, ago, api, fmtDateTime, SEVERITY_LABELS, STATUS_LABELS,
  type Alert, type AlertStatus, type Severity,
} from "../api";
import { useMe } from "../auth";
import { BlockDialog, Empty, ErrorBox, SeverityBadge, useAgents, useAsync, type BlockTarget } from "../components";
import { subscribe } from "../live";
import { draftFromAlert, RuleDialog } from "./Notifications";
import { Table } from "../table";

const TYPE_LABELS = ALERT_TYPE_LABELS;

export default function Alerts() {
  const { canOperate, isAdmin } = useMe();
  const [notifyFrom, setNotifyFrom] = useState<Alert | null>(null);
  const { agents } = useAgents();
  const [status, setStatus] = useState<"" | AlertStatus>("New");
  const [severity, setSeverity] = useState<"" | Severity>("");
  const [agentId, setAgentId] = useState("");
  const [selected, setSelected] = useState<Alert | null>(null);
  const [block, setBlock] = useState<BlockTarget | null>(null);
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);

  const qs = new URLSearchParams();
  if (status) qs.set("status", status);
  if (severity) qs.set("severity", severity);
  if (agentId) qs.set("agentId", agentId);
  const { data, error: loadError, reload } = useAsync(() => api<Alert[]>(`/api/alerts?${qs}`), [status, severity, agentId]);

  useEffect(() => subscribe({ alertsChanged: reload }), [reload]);

  /** Aprobă o cerere de deblocare: excepție pentru site (pe stație sau global) + alerta devine rezolvată. */
  const approveUnblock = async (a: Alert, scope: "agent" | "all") => {
    setError(null);
    try {
      await api("/api/rules", "POST", {
        type: "AllowDomain", value: a.remoteAddress, agentId: scope === "agent" ? a.agentId : null,
        description: `Cerere de deblocare aprobată (${a.hostname})` + (note ? `: ${note}` : ""),
      });
      await api(`/api/alerts/${a.id}/status`, "PUT", { status: "Resolved", note: `Aprobată – ${a.remoteAddress} permis ${scope === "agent" ? "pe " + a.hostname : "pe toate stațiile"}` + (note ? `. ${note}` : "") });
      setSelected(null);
      setNote("");
      reload();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const setAlertStatus = async (a: Alert, s: AlertStatus) => {
    setError(null);
    try {
      await api(`/api/alerts/${a.id}/status`, "PUT", { status: s, note: note || undefined });
      setSelected(null);
      setNote("");
      reload();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  return (
    <div>
      <h2>Alerte de securitate</h2>
      <div className="toolbar">
        <select value={status} onChange={(e) => setStatus(e.target.value as AlertStatus | "")}>
          <option value="">Toate stările</option>
          {(Object.keys(STATUS_LABELS) as AlertStatus[]).map((s) => <option key={s} value={s}>{STATUS_LABELS[s]}</option>)}
        </select>
        <select value={severity} onChange={(e) => setSeverity(e.target.value as Severity | "")}>
          <option value="">Orice severitate</option>
          {(Object.keys(SEVERITY_LABELS) as Severity[]).reverse().map((s) => <option key={s} value={s}>{SEVERITY_LABELS[s]}</option>)}
        </select>
        <select value={agentId} onChange={(e) => setAgentId(e.target.value)}>
          <option value="">Toate stațiile</option>
          {agents.map((a) => <option key={a.id} value={a.id}>{a.hostname}</option>)}
        </select>
        <button onClick={reload}>↻</button>
        <span className="muted small">{data?.length ?? 0} alerte</span>
      </div>
      <ErrorBox error={loadError ?? error} />

      {data && data.length === 0 && <Empty>Nicio alertă pentru filtrele alese. 🎉</Empty>}
      {data && data.length > 0 && (
        <div className="table-wrap">
          <Table>
            <thead>
              <tr><th>Severitate</th><th>Ultima dată</th><th>Stație</th><th>Tip</th><th>Alertă</th><th>×</th><th>Stare</th><th /></tr>
            </thead>
            <tbody>
              {data.map((a) => (
                <tr key={a.id} className={`clickable ${a.status === "Resolved" ? "closed" : ""}`} onClick={() => setSelected(a)}>
                  <td><SeverityBadge s={a.severity} /></td>
                  <td className="small" title={fmtDateTime(a.lastSeen)}>{ago(a.lastSeen)}</td>
                  <td>{a.agentId ? <a href={`#/endpoints/${a.agentId}`} onClick={(e) => e.stopPropagation()}>{a.hostname}</a> : a.hostname}</td>
                  <td className="small">{TYPE_LABELS[a.type] ?? a.type}</td>
                  <td className="wrap">{a.title}</td>
                  <td className="small">{a.count > 1 ? a.count : ""}</td>
                  <td className="small">{STATUS_LABELS[a.status]}</td>
                  <td>
                    {canOperate && a.remoteAddress && a.type !== "unblock-request" && (
                      <button className="btn-icon danger" title={`Blochează ${a.remoteAddress}`}
                        onClick={(e) => {
                          e.stopPropagation();
                          setBlock({
                            conn: {
                              timestamp: a.lastSeen, eventType: "Opened", protocol: "Tcp",
                              direction: a.type === "port-scan-inbound" || a.type === "brute-force" || a.type === "inbound-exposed" ? "Inbound" : "Outbound",
                              localAddress: "", localPort: 0, remoteAddress: a.remoteAddress!, remotePort: a.remotePort ?? 0,
                              state: "", pid: 0, processName: a.processName ?? "",
                            },
                            agentId: a.agentId ?? undefined, hostname: a.hostname,
                          });
                        }}>⛔</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      )}

      {selected && (
        <div className="modal-backdrop" onClick={() => setSelected(null)}>
          <div className="modal" onClick={(e) => e.stopPropagation()}>
            <h3><SeverityBadge s={selected.severity} /> {selected.title}</h3>
            <AlertDetails text={selected.details} />
            <div className="small muted">
              Stație: {selected.hostname} · Tip: {TYPE_LABELS[selected.type] ?? selected.type} · De {selected.count} ori<br />
              {selected.mitre && <>MITRE ATT&amp;CK: {selected.mitre}<br /></>}
              {selected.incidentId && <>Face parte din <a href={`#/incidents/${selected.incidentId}`}>incidentul #{selected.incidentId}</a><br /></>}
              Prima dată: {fmtDateTime(selected.firstSeen)} · Ultima dată: {fmtDateTime(selected.lastSeen)}
              {selected.handledBy && <><br />Tratată de: {selected.handledBy}{selected.note ? ` – ${selected.note}` : ""}</>}
            </div>
            {canOperate && (
              <>
                <label className="field" style={{ marginTop: 12 }}>
                  <span>Notă (opțional, apare în audit)</span>
                  <input value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} />
                </label>
                {selected.type === "unblock-request" && selected.remoteAddress && selected.status !== "Resolved" && (
                  <div className="unblock-actions">
                    <span className="small muted">Aprobă cererea (se creează o excepție pentru <b>{selected.remoteAddress}</b>):</span>
                    <div className="actions">
                      {selected.agentId && <button className="primary" onClick={() => approveUnblock(selected, "agent")}>Permite pe {selected.hostname}</button>}
                      <button onClick={() => approveUnblock(selected, "all")}>Permite pe toate stațiile</button>
                    </div>
                    <span className="small muted">Respingere: marchează alerta „Rezolvată” cu o notă.</span>
                  </div>
                )}
                <ErrorBox error={error} />
                <div className="modal-actions">
                  {isAdmin && <button style={{ marginRight: "auto" }} title="Primește un mesaj (Telegram, e-mail…) când apare din nou o astfel de alertă"
                    onClick={() => { setNotifyFrom(selected); setSelected(null); }}>🔔 Anunță-mă la astfel de alerte</button>}
                  {selected.status !== "Acknowledged" && <button onClick={() => setAlertStatus(selected, "Acknowledged")}>În analiză</button>}
                  {selected.status !== "Resolved" && <button className="primary" onClick={() => setAlertStatus(selected, "Resolved")}>Rezolvată</button>}
                  {selected.status === "Resolved" && <button onClick={() => setAlertStatus(selected, "New")}>Redeschide</button>}
                </div>
              </>
            )}
          </div>
        </div>
      )}
      {notifyFrom && <RuleDialog draft={draftFromAlert(notifyFrom)} alert={notifyFrom} onClose={() => setNotifyFrom(null)} />}
      {block && <BlockDialog target={block} onClose={() => setBlock(null)} />}
    </div>
  );
}

/** Detaliile alertei: liniile „Domenii: a, b, c” sunt afișate ca listă completă (pe coloane), restul ca text. */
function AlertDetails({ text }: { text: string }) {
  return (
    <div className="alert-details small">
      {text.split("\n").map((line, i) => {
        const m = line.match(/^(Domenii|Site-uri|IP-uri|Executabile):\s*(.*)$/);
        if (!m) return <p key={i}>{line}</p>;
        const more = m[2].match(/\s…\s(și încă \d+)$/);
        const items = (more ? m[2].slice(0, more.index) : m[2]).split(",").map((x) => x.trim()).filter(Boolean);
        return (
          <div key={i}>
            <b>{m[1]} ({items.length}{more ? "+" : ""}):</b>
            <ul className="detail-list mono">{items.map((x) => <li key={x}>{x}</li>)}</ul>
            {more && <div className="muted">… {more[1]}</div>}
          </div>
        );
      })}
    </div>
  );
}

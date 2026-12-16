import { useState } from "react";
import { Bell, BellOff, ChevronDown, ChevronRight, Lock, Plus, ShieldAlert, SquareTerminal } from "lucide-react";
import {
  ago, ALERT_TYPE_LABELS, api, fmtDateTime,
  type LaunchToolState, type ProcessStart,
} from "../api";
import { useMe } from "../auth";
import { Empty, ErrorBox, useAgents, useAsync } from "../components";
import { PeriodPicker, periodRange, rangeQuery, type Period, type Range } from "../Filters";
import { Table } from "../table";

type ProcFilter = "" | "terminals" | "suspicious" | "blocked" | "admin";

const FILTERS: [ProcFilter, string][] = [
  ["", "Toate"], ["terminals", "Terminale și scripturi"], ["suspicious", "⚠ Suspecte"], ["blocked", "⛔ Blocate"], ["admin", "Unelte de administrare"],
];

const CATEGORY_LABELS: Record<string, string> = { terminal: "terminal", script: "script", admin: "administrare" };

/** Lista pornirilor de procese (o stație sau toate), cu filtre, căutare și detaliile fiecărui proces. */
export function ProcessPanel({ agentId, range, showHost }: { agentId?: string; range: Range; showHost?: boolean }) {
  const [filter, setFilter] = useState<ProcFilter>("");
  const [q, setQ] = useState("");
  const [search, setSearch] = useState("");
  const [open, setOpen] = useState<number | null>(null);
  const base = `${agentId ? `agentId=${agentId}` : ""}${rangeQuery(range)}`;
  const summary = useAsync(() => api<{ total: number; terminals: number; suspicious: number; blocked: number }>(`/api/process-starts/summary?${base}`), [base]);
  const { data, error, reload } = useAsync(
    () => api<ProcessStart[]>(`/api/process-starts?${base}&limit=1000${filter ? `&filter=${filter}` : ""}${search ? `&q=${encodeURIComponent(search)}` : ""}`),
    [base, filter, search]);
  const counts: Record<ProcFilter, number | undefined> = {
    "": summary.data?.total, terminals: summary.data?.terminals, suspicious: summary.data?.suspicious, blocked: summary.data?.blocked, admin: undefined,
  };

  return (
    <div>
      <div className="toolbar">
        <div className="chip-filter" style={{ margin: 0 }}>
          {FILTERS.map(([k, label]) => (
            <button key={k} className={`${filter === k ? "active" : ""} ${k === "blocked" || k === "suspicious" ? "blocked" : ""}`} onClick={() => setFilter(k)}>
              {label}{counts[k] !== undefined && <span className="chip-count">{counts[k]!.toLocaleString("ro-RO")}</span>}
            </button>
          ))}
        </div>
        <form onSubmit={(e) => { e.preventDefault(); setSearch(q.trim()); }} style={{ display: "flex", gap: 6 }}>
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="caută proces, comandă, utilizator…" style={{ minWidth: 240 }} />
          <button type="submit">Caută</button>
        </form>
        <button onClick={() => { reload(); summary.reload(); }}>↻</button>
        <span className="muted small">{data ? `${data.length.toLocaleString("ro-RO")} procese${data.length >= 1000 ? " (cele mai recente 1000)" : ""}` : "Se încarcă…"}</span>
      </div>
      <ErrorBox error={error} />
      {data && data.length === 0 && <Empty>Niciun proces pentru filtrele alese. Stațiile cu agent mai vechi de 0.5.0 nu trimit pornirile de procese.</Empty>}
      {data && data.length > 0 && (
        <div className="table-wrap">
          <Table className="proc-table">
            <thead>
              <tr><th /><th>Ora</th>{showHost && <th>Stație</th>}<th>Proces</th><th>Linie de comandă</th><th>Pornit de</th><th>Utilizator</th></tr>
            </thead>
            <tbody>
              {data.map((p) => (
                <ProcessRow key={p.id} p={p} showHost={showHost} open={open === p.id} onToggle={() => setOpen(open === p.id ? null : p.id)} />
              ))}
            </tbody>
          </Table>
        </div>
      )}
    </div>
  );
}

function ProcessRow({ p, showHost, open, onToggle }: { p: ProcessStart; showHost?: boolean; open: boolean; onToggle: () => void }) {
  const danger = p.blocked || (p.flag && p.flag !== "launch-blocked") || p.vt?.verdict === "malicious";
  return (
    <>
      <tr className={`clickable ${p.blocked ? "proc-blocked" : danger ? "proc-flag" : ""}`} onClick={onToggle}>
        <td>{open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</td>
        <td className="small nowrap" title={fmtDateTime(p.timestamp)}>{new Date(p.timestamp).toLocaleString("ro-RO", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" })}</td>
        {showHost && <td className="small">{p.hostname}</td>}
        <td className="proc-name">
          <b>{p.name}</b>
          <ProcBadges p={p} />
        </td>
        <td className="mono small cmdline" title={p.commandLine ?? ""}>{p.commandLine ?? <span className="muted">—</span>}</td>
        <td className="small">{p.parentName ?? "—"}</td>
        <td className="small">{p.user ?? "—"}</td>
      </tr>
      {open && (
        <tr className="proc-detail">
          <td />
          <td colSpan={showHost ? 6 : 5}>
            <div className="small proc-detail-grid">
              <span className="muted">Cale</span><span className="mono break">{p.path ?? "—"}</span>
              <span className="muted">Linie de comandă</span><span className="mono break">{p.commandLine ?? "—"}</span>
              <span className="muted">Părinte</span><span className="mono break">{p.parentName ?? "—"} (PID {p.parentPid}){p.parentPath ? ` – ${p.parentPath}` : ""}</span>
              <span className="muted">PID</span><span>{p.pid}</span>
              <span className="muted">Utilizator</span><span>{p.user ?? "—"}{p.elevated ? " · rulat ca administrator" : ""}</span>
              <span className="muted">Semnătură</span><span>{p.signature ? `${p.signature}${p.signer ? ` – ${p.signer}` : ""}` : "—"}</span>
              <span className="muted">SHA-256</span>
              <span className="mono break">
                {p.sha256 ? <a href={`https://www.virustotal.com/gui/file/${p.sha256}`} target="_blank" rel="noreferrer noopener">{p.sha256}</a> : "—"}
              </span>
              {p.vt && <><span className="muted">VirusTotal</span><span>{p.vt.verdict === "unknown" ? "fișier necunoscut la VirusTotal" : `${p.vt.malicious}/${p.vt.total} motoare${p.vt.label ? ` – ${p.vt.label}` : ""}`}</span></>}
              {p.flag && <><span className="muted">Detecție</span><span>{ALERT_TYPE_LABELS[p.flag] ?? p.flag} – vezi <a href="#/incidents">Incidente</a></span></>}
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

export function ProcBadges({ p }: { p: Pick<ProcessStart, "blocked" | "flag" | "elevated" | "category" | "vt" | "signature"> }) {
  return (
    <span className="proc-badges">
      {p.blocked && <span className="badge bad">⛔ blocat</span>}
      {p.flag && p.flag !== "launch-blocked" && <span className="badge bad" title="A generat o alertă"><ShieldAlert size={11} /> {ALERT_TYPE_LABELS[p.flag] ?? p.flag}</span>}
      {p.vt?.verdict === "malicious" && <span className="badge bad">VirusTotal {p.vt.malicious}/{p.vt.total}</span>}
      {p.vt?.verdict === "suspicious" && <span className="badge warn">VirusTotal suspect</span>}
      {p.category && !p.blocked && <span className={`badge cat-${p.category}`}>{CATEGORY_LABELS[p.category]}</span>}
      {p.elevated && <span className="badge warn" title="Rulează cu drepturi de administrator">admin</span>}
      {(p.signature === "Unsigned" || p.signature === "Invalid") && <span className={`badge ${p.signature === "Invalid" ? "bad" : ""}`}>{p.signature === "Invalid" ? "semnătură invalidă" : "nesemnat"}</span>}
    </span>
  );
}

/** Comutatoarele de pornire pentru terminale și interpretoare de scripturi, pe o stație. */
export function LaunchControlCard({ agentId }: { agentId: string }) {
  const { canOperate, isAdmin } = useMe();
  const { data, error, reload } = useAsync(() => api<{ supported: boolean; agentVersion: string; tools: LaunchToolState[] }>(`/api/agents/${agentId}/launch-control`), [agentId]);
  const [busy, setBusy] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [custom, setCustom] = useState("");

  const toggle = async (tool: string, blocked: boolean) => {
    setBusy(tool); setMsg(null);
    try {
      const r = await api<{ warning?: string | null }>(`/api/agents/${agentId}/launch-control`, "PUT", { tool, blocked });
      if (r?.warning) setMsg(r.warning);
    } catch (e) { setMsg((e as Error).message); }
    setBusy(null);
    reload();
  };

  /** Notificare (Telegram / e-mail…) la fiecare pornire a programului pe această stație. */
  const watch = async (tool: string, on: boolean) => {
    setBusy("w:" + tool); setMsg(null);
    try {
      const r = await api<{ warning?: string | null }>(`/api/agents/${agentId}/launch-control/watch`, "PUT", { tool, watch: on });
      if (r?.warning) setMsg(r.warning);
    } catch (e) { setMsg((e as Error).message); }
    setBusy(null);
    reload();
  };

  if (error) return <ErrorBox error={error} />;
  if (!data) return <div className="muted">Se încarcă…</div>;
  return (
    <div className="card">
      <h3><SquareTerminal size={17} /> Terminale și scripturi – pornire permisă / interzisă, notificări</h3>
      <p className="muted small">
        Programul interzis nu mai pornește pentru utilizatori: apare un mesaj de blocare, iar încercarea se vede mai jos (⛔) și ca alertă.
        Serviciile Windows, actualizările și instalările (cont SYSTEM) nu sunt afectate.
        Cu <Bell size={12} /> primești un mesaj (Telegram, e-mail… din <a href="#/notifications">Notificări active</a>) de fiecare dată când un utilizator pornește programul sau încearcă să-l pornească.
        {!data.supported && <><br /><b className="bad-text">Agentul de pe această stație are versiunea {data.agentVersion}: blocarea pornirii și lista proceselor funcționează de la 0.5.0.</b></>}
      </p>
      <ErrorBox error={msg} />
      <div className="launch-grid">
        {data.tools.map((t) => {
          const b = t.blocked;
          const inherited = b && !b.exact;
          return (
            <div key={t.id} className={`launch-item ${b ? "is-blocked" : ""}`}>
              <div className="launch-head">
                <b>{t.name}</b>
                {inherited
                  ? <span className="badge bad" title="Modifică regula din Politici"><Lock size={11} /> interzis {b.scope === "group" ? `prin grupul ${b.group ?? ""}` : "prin regulă globală"}</span>
                  : (
                    <label className={`switch ${b ? "off" : "on"} ${busy === t.id ? "busy" : ""}`}>
                      <input type="checkbox" checked={!b} disabled={!canOperate || busy === t.id} onChange={(e) => toggle(t.id, !e.target.checked)} />
                      <span className="track"><span className="thumb" /></span>
                      <span className="switch-label">{b ? "Interzis" : "Permis"}</span>
                    </label>
                  )}
              </div>
              <div className="small muted">{t.description} <span className="mono">({t.executables.join(", ")})</span></div>
              {t.risk && <div className="small launch-risk">{t.risk}</div>}
              <div className="small">
                {t.usage.starts > 0 ? <>pornit de {t.usage.starts} ori în 30 de zile</> : <span className="muted">nepornit în ultimele 30 de zile</span>}
                {t.usage.blockedAttempts > 0 && <> · <span className="bad-text">{t.usage.blockedAttempts} încercări blocate</span></>}
                {t.usage.last && <span className="muted"> · ultima dată {ago(t.usage.last)}</span>}
              </div>
              <WatchToggle t={t} isAdmin={isAdmin} busy={busy === "w:" + t.id} onChange={(on) => watch(t.id, on)} />
            </div>
          );
        })}
      </div>
      {canOperate && (
        <form className="toolbar" style={{ marginTop: 10 }} onSubmit={(e) => { e.preventDefault(); if (custom.trim()) { toggle(custom.trim(), true); setCustom(""); } }}>
          <input value={custom} onChange={(e) => setCustom(e.target.value)} placeholder="alt program, ex. anydesk.exe" style={{ minWidth: 220 }} />
          <button type="submit"><Plus size={14} /> Interzice pornirea</button>
        </form>
      )}
    </div>
  );
}

function WatchToggle({ t, isAdmin, busy, onChange }: { t: LaunchToolState; isAdmin: boolean; busy: boolean; onChange: (on: boolean) => void }) {
  const w = t.watch;
  const chans = w?.channels.map((c) => c === "telegram" ? "Telegram" : c === "email" ? "e-mail" : c).join(", ");
  if (w && !w.exact)
    return (
      <div className="small watch-row on" title="Modifică regula din Notificări active">
        <Bell size={13} /> notificare la pornire {w.scope === "group" ? `prin grupul ${w.group ?? ""}` : "pentru toate stațiile"} ({chans})
      </div>
    );
  return (
    <div className={`small watch-row ${w ? "on" : ""}`}>
      <button type="button" className={`watch-btn ${w ? "on" : ""}`} disabled={!isAdmin || busy}
        title={isAdmin ? (w ? "Oprește notificarea" : "Primește un mesaj la fiecare pornire") : "Doar administratorii"}
        onClick={() => onChange(!w)}>
        {w ? <Bell size={13} /> : <BellOff size={13} />} {w ? "Notificare la pornire: activă" : "Notificare la pornire"}
      </button>
      {w && <span className="muted"> · {chans}{w.fireCount > 0 ? ` · ${w.fireCount} trimise` : ""}{w.lastFiredAt ? `, ultima ${ago(w.lastFiredAt)}` : ""}</span>}
    </div>
  );
}

/** Programele cu pornire automată raportate de stație (Run, Startup, servicii, sarcini programate). */
export function AutorunsList({ agentId }: { agentId: string }) {
  const [open, setOpen] = useState(false);
  const { data, error } = useAsync(() => open ? api<{ location: string; name: string; command: string; firstSeen: string }[]>(`/api/agents/${agentId}/autoruns`) : Promise.resolve(null), [agentId, open]);
  return (
    <div className="card" style={{ marginTop: 16 }}>
      <h3 className="clickable" onClick={() => setOpen(!open)}>
        {open ? <ChevronDown size={16} /> : <ChevronRight size={16} />} Programe cu pornire automată
        <span className="muted small"> – unde se ascunde malware-ul pentru a reporni; elementele noi devin alerte</span>
      </h3>
      <ErrorBox error={error} />
      {open && data && data.length === 0 && <p className="muted small">Stația nu a raportat încă lista (agent 0.5.0, la fiecare 10 minute).</p>}
      {open && data && data.length > 0 && (
        <div className="table-wrap">
          <Table>
            <thead><tr><th>Locație</th><th>Nume</th><th>Comandă</th><th>Văzut prima dată</th></tr></thead>
            <tbody>
              {data.map((a, i) => (
                <tr key={i}>
                  <td className="small nowrap">{a.location}</td>
                  <td className="small">{a.name}</td>
                  <td className="mono small break">{a.command}</td>
                  <td className="small nowrap" title={fmtDateTime(a.firstSeen)}>{ago(a.firstSeen)}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      )}
    </div>
  );
}

/** Pagina globală: procesele de pe toate stațiile (sau una), cu perioada. */
export default function Processes() {
  const { agents } = useAgents();
  const [period, setPeriod] = useState<Period>({ preset: "today" });
  const [agentId, setAgentId] = useState("");
  const range = periodRange(period);
  return (
    <div>
      <h2>Procese și terminale</h2>
      <p className="muted small">
        Fiecare program pornit pe stații, cu linia de comandă și cine l-a pornit. Pornirile de CMD, PowerShell sau scripturi (.vbs, .js, .hta)
        sunt marcate, iar comportamentele tipice atacurilor generează alerte grupate în <a href="#/incidents">Incidente</a>.
        Pornirea programelor se interzice din pagina fiecărei stații (tab-ul „Procese și terminale”) sau din <a href="#/rules">Politici</a>.
      </p>
      <div className="toolbar">
        <PeriodPicker value={period} onChange={setPeriod} />
        <select value={agentId} onChange={(e) => setAgentId(e.target.value)}>
          <option value="">Toate stațiile</option>
          {agents.map((a) => <option key={a.id} value={a.id}>{a.hostname}</option>)}
        </select>
      </div>
      <ProcessPanel agentId={agentId || undefined} range={range} showHost={!agentId} />
    </div>
  );
}

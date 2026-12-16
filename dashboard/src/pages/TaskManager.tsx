import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  Activity, ChevronDown, ChevronRight, Cpu, Lock, LogOut, MemoryStick, MessageSquare, MoreHorizontal, Pause, Play, RotateCw,
  Search, Square, Unplug, Users, XCircle,
} from "lucide-react";
import { ago, api, fmtBytes, fmtDateTime } from "../api";
import { useMe } from "../auth";
import { Empty, ErrorBox, useAsync } from "../components";
import { subscribe } from "../live";
import { Table } from "../table";

// ───────────────────────── Tipuri ─────────────────────────

interface ProcessInfo {
  pid: number; parentPid: number; name: string; path?: string | null; commandLine?: string | null; description?: string | null;
  company?: string | null; user?: string | null; systemAccount: boolean; sessionId: number; cpu: number; memory: number; commit: number;
  disk: number; threads: number; handles: number; priority: number; started: number; elevated?: boolean | null; suspended: boolean;
  protected?: string | null; services?: string[] | null;
}
interface SessionInfo { id: number; user?: string | null; state: string; station?: string | null; client?: string | null }
interface TaskSnapshot {
  at: string; logicalCpus: number; cpu: number; memoryTotal: number; memoryUsed: number; uptimeSeconds: number;
  processes: ProcessInfo[]; sessions: SessionInfo[];
}
interface ServiceInfo {
  name: string; displayName: string; description?: string | null; status: string; startMode: string; account?: string | null;
  path?: string | null; pid: number; canStop: boolean; canPause: boolean; perUser: boolean; dependsOn: string[]; dependents: string[];
  protected?: string | null;
}
interface ServicesSnapshot { at: string; services: ServiceInfo[] }
interface LiveResponse<T> { supported: boolean; agentVersion?: string | null; online: boolean; receivedAt?: string | null; data?: T | null }
interface TaskActionRow { id: string; label: string; status: string; output?: string | null; createdBy: string; createdAt: string; completedAt?: string | null }
interface TaskAction { kind: "process" | "service" | "session"; op: string; pid?: number; name?: string; started?: number; value?: string; sessionId?: number }

// ───────────────────────── Date live + acțiuni ─────────────────────────

/** Cere stației instantanee cât timp vederea e deschisă (serverul le cere agentului la fiecare telemetrie, ~5 s). */
function useLive<T>(agentId: string, kind: "tasks" | "services", paused: boolean) {
  const [resp, setResp] = useState<LiveResponse<T> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    try { setResp(await api<LiveResponse<T>>(`/api/agents/${agentId}/live/${kind}`)); setError(null); }
    catch (e) { setError((e as Error).message); }
  }, [agentId, kind]);
  useEffect(() => {
    if (paused) return;
    load();
    const t = setInterval(() => { if (!document.hidden) load(); }, 3000);
    return () => clearInterval(t);
  }, [load, paused]);
  return { resp, error, reload: load };
}

function useTaskActions(agentId: string) {
  const { data, reload } = useAsync(() => api<TaskActionRow[]>(`/api/agents/${agentId}/task-actions`), [agentId]);
  useEffect(() => subscribe({ commands: (id) => { if (id === agentId) reload(); } }), [agentId, reload]);
  // Cât timp o acțiune e în curs, verificăm des
  const busy = (data ?? []).some((a) => a.status === "pending" || a.status === "sent" || a.status === "running");
  useEffect(() => {
    if (!busy) return;
    const t = setInterval(reload, 2000);
    return () => clearInterval(t);
  }, [busy, reload]);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const send = async (a: TaskAction) => {
    setMsg(null);
    try {
      const r = await api<{ label: string }>(`/api/agents/${agentId}/task-action`, "POST", a);
      setMsg({ ok: true, text: `${r.label}: trimisă stației – rezultatul apare în „Acțiuni recente”.` });
      setTimeout(() => setMsg((m) => (m?.ok ? null : m)), 8000);
      reload();
      return true;
    } catch (e) { setMsg({ ok: false, text: (e as Error).message }); return false; }
  };
  return { actions: data ?? [], send, msg, setMsg };
}

const STATUS_LABEL: Record<string, string> = {
  pending: "în așteptare", sent: "trimisă", running: "în curs", done: "reușită", failed: "eșuată", expired: "expirată",
};

function ActionLog({ actions }: { actions: TaskActionRow[] }) {
  const [open, setOpen] = useState<string | null>(null);
  if (actions.length === 0) return null;
  return (
    <div className="card" style={{ marginTop: 16 }}>
      <h3>Acțiuni recente</h3>
      <ul className="task-log">
        {actions.slice(0, 12).map((a) => {
          const cls = a.status === "done" ? "good" : a.status === "failed" || a.status === "expired" ? "bad" : "warn";
          return (
            <li key={a.id}>
              <span className={`badge ${cls}`}>{STATUS_LABEL[a.status] ?? a.status}</span>{" "}
              <button className="link" onClick={() => setOpen(open === a.id ? null : a.id)}>{a.label}</button>
              <span className="muted small"> · {a.createdBy} · {ago(a.createdAt)}</span>
              {(open === a.id || a.status === "failed") && a.output && <pre className="cmd-report">{a.output}</pre>}
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function LiveState<T>({ resp, error, what }: { resp: LiveResponse<T> | null; error: string | null; what: string }) {
  if (error) return <ErrorBox error={error} />;
  if (!resp) return <div className="muted">Se încarcă…</div>;
  if (!resp.supported)
    return <Empty>{what} necesită agentul 0.8.0 sau mai nou (stația are {resp.agentVersion ?? "o versiune necunoscută"}). Actualizează agentul.</Empty>;
  if (!resp.data)
    return <Empty>{resp.online ? `Se cer datele de la stație… (apar în câteva secunde)` : "Stația este offline – datele apar când se reconectează."}</Empty>;
  return null;
}

function Freshness({ at, online, paused, onPause }: { at?: string | null; online: boolean; paused: boolean; onPause: () => void }) {
  return (
    <span className="small muted live-fresh">
      <span className={`dot ${online && !paused ? "on" : "off"}`} />
      {paused ? "Actualizare oprită" : online ? "Live" : "Stație offline"}{at && ` · date de ${ago(at)}`}
      <button className="small" onClick={onPause} title={paused ? "Reia actualizarea" : "Oprește actualizarea"}>
        {paused ? <Play size={13} /> : <Pause size={13} />} {paused ? "Reia" : "Pauză"}
      </button>
    </span>
  );
}

/** Meniu „⋯” cu acțiuni (se închide la click în afară). */
function Menu({ children, disabled, onOpen }: { children: (close: () => void) => React.ReactNode; disabled?: boolean; onOpen?: (open: boolean) => void }) {
  // Poziție fixă (lista nu e tăiată de tabelul cu derulare); deasupra butonului dacă nu încape dedesubt
  const [pos, setPos] = useState<React.CSSProperties | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => { onOpen?.(!!pos); }, [pos, onOpen]);
  useEffect(() => {
    if (!pos) return;
    const h = (e: MouseEvent) => { if (!ref.current?.contains(e.target as Node)) setPos(null); };
    const close = () => setPos(null);
    document.addEventListener("mousedown", h);
    window.addEventListener("scroll", close, true);
    window.addEventListener("resize", close);
    return () => { document.removeEventListener("mousedown", h); window.removeEventListener("scroll", close, true); window.removeEventListener("resize", close); };
  }, [pos]);
  const toggle = (e: React.MouseEvent<HTMLButtonElement>) => {
    e.stopPropagation();
    if (pos) { setPos(null); return; }
    const r = e.currentTarget.getBoundingClientRect();
    const right = window.innerWidth - r.right;
    setPos(window.innerHeight - r.bottom < 300 ? { position: "fixed", bottom: window.innerHeight - r.top + 4, right } : { position: "fixed", top: r.bottom + 4, right });
  };
  return (
    <div className="row-menu" ref={ref}>
      <button className="btn-icon" disabled={disabled} onClick={toggle} title="Acțiuni"><MoreHorizontal size={15} /></button>
      {pos && <div className="row-menu-list" style={pos} onClick={(e) => e.stopPropagation()}>{children(() => setPos(null))}</div>}
    </div>
  );
}

const fmtUptime = (s: number) => {
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d > 0 ? `${d} z ${h} h` : h > 0 ? `${h} h ${m} min` : `${m} min`;
};
const fmtRate = (n: number) => (n > 0 ? `${fmtBytes(n)}/s` : "0");
const PRIORITY: { value: string; label: string; base: number }[] = [
  { value: "idle", label: "Scăzută", base: 4 }, { value: "belownormal", label: "Sub normal", base: 6 },
  { value: "normal", label: "Normală", base: 8 }, { value: "abovenormal", label: "Peste normal", base: 10 }, { value: "high", label: "Ridicată", base: 13 },
];
const priorityLabel = (b: number) => b >= 24 ? "Timp real" : [...PRIORITY].reverse().find((p) => b >= p.base)?.label ?? "Scăzută";

// ───────────────────────── Manager de activități ─────────────────────────

type SortKey = "name" | "pid" | "user" | "cpu" | "memory" | "disk" | "threads" | "started";

interface Row { key: string; name: string; procs: ProcessInfo[]; cpu: number; memory: number; disk: number; threads: number; started: number; pid?: number; user?: string | null }

export function TaskManagerTab({ agentId }: { agentId: string }) {
  const { canOperate } = useMe();
  const [paused, setPaused] = useState(false);
  // Cât timp un meniu e deschis, lista nu se reordonează sub cursor
  const [hold, setHold] = useState(false);
  const { resp, error, reload } = useLive<TaskSnapshot>(agentId, "tasks", paused || hold);
  const { actions, send, msg } = useTaskActions(agentId);
  const [view, setView] = useState<"procs" | "users">("procs");
  const [q, setQ] = useState("");
  const [who, setWho] = useState<"all" | "users" | "system">("all");
  const [grouped, setGrouped] = useState(true);
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean }>({ key: "cpu", desc: true });
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const [details, setDetails] = useState<number | null>(null);
  const snap = resp?.data;

  const rows = useMemo<Row[]>(() => {
    if (!snap) return [];
    const needle = q.trim().toLowerCase();
    const procs = snap.processes.filter((p) =>
      (who === "all" || (who === "system") === (p.systemAccount || p.sessionId === 0 || p.pid === 4)) &&
      (!needle || [p.name, p.description, p.path, p.commandLine, p.user, String(p.pid), ...(p.services ?? [])].some((v) => v?.toLowerCase().includes(needle))));
    const list: Row[] = grouped
      ? Object.values(procs.reduce<Record<string, ProcessInfo[]>>((acc, p) => { (acc[p.name.toLowerCase()] ??= []).push(p); return acc; }, {}))
        .map((ps) => ({
          key: "g:" + ps[0].name.toLowerCase(), name: ps[0].name, procs: ps,
          cpu: ps.reduce((s, p) => s + p.cpu, 0), memory: ps.reduce((s, p) => s + p.memory, 0), disk: ps.reduce((s, p) => s + p.disk, 0),
          threads: ps.reduce((s, p) => s + p.threads, 0), started: Math.min(...ps.map((p) => p.started || Infinity)),
          pid: ps.length === 1 ? ps[0].pid : undefined,
          user: new Set(ps.map((p) => p.user)).size === 1 ? ps[0].user : "mai mulți",
        }))
      : procs.map((p) => ({ key: "p:" + p.pid, name: p.name, procs: [p], cpu: p.cpu, memory: p.memory, disk: p.disk, threads: p.threads, started: p.started, pid: p.pid, user: p.user }));
    const dir = sort.desc ? -1 : 1;
    return list.sort((a, b) => {
      const k = sort.key;
      const va = k === "name" ? a.name.toLowerCase() : k === "user" ? (a.user ?? "") : k === "pid" ? (a.pid ?? 0) : a[k];
      const vb = k === "name" ? b.name.toLowerCase() : k === "user" ? (b.user ?? "") : k === "pid" ? (b.pid ?? 0) : b[k];
      return (va < vb ? -1 : va > vb ? 1 : 0) * dir;
    });
  }, [snap, q, who, grouped, sort]);

  const st = <LiveState resp={resp} error={error} what="Managerul de activități" />;
  if (!snap) return st;

  const memPct = snap.memoryTotal > 0 ? (snap.memoryUsed * 100) / snap.memoryTotal : 0;
  const head = (key: SortKey, label: string, num = false) => (
    <th className={`sortable ${num ? "num" : ""}`} onClick={() => setSort({ key, desc: sort.key === key ? !sort.desc : key !== "name" && key !== "user" })}>
      {label}{sort.key === key ? (sort.desc ? " ▼" : " ▲") : ""}
    </th>
  );
  const act = async (a: TaskAction, confirmText?: string) => {
    if (confirmText && !confirm(confirmText)) return;
    if (await send(a)) setTimeout(reload, 4000);
  };
  const block = async (p: ProcessInfo) => {
    if (!p.path) return;
    if (!confirm(`Interzici pornirea „${p.path}” pe această stație?\n\nProcesele deschise acum sunt oprite, iar pornirile viitoare sunt blocate (regulă „Pornire interzisă”).`)) return;
    try {
      await api(`/api/agents/${agentId}/programs/launch`, "PUT", { target: p.path, name: p.description ?? p.name, allowed: false });
      await send({ kind: "process", op: "kill", pid: p.pid, name: p.name, started: p.started });
    } catch (e) { alert((e as Error).message); }
  };

  const procMenu = (p: ProcessInfo) => (
    <Menu disabled={!canOperate} onOpen={setHold}>
      {(close) => p.protected ? (
        <div className="row-menu-note"><Lock size={13} /> Protejat: {p.protected}. Nu poate fi oprit sau modificat de aici.</div>
      ) : (
        <>
          <button onClick={() => { close(); act({ kind: "process", op: "kill", pid: p.pid, name: p.name, started: p.started }, `Oprești ${p.name} (PID ${p.pid})?\n\nDatele nesalvate din aplicație se pierd.`); }}><XCircle size={14} /> Încheie activitatea</button>
          <button onClick={() => { close(); act({ kind: "process", op: "kill-tree", pid: p.pid, name: p.name, started: p.started }, `Oprești ${p.name} (PID ${p.pid}) și toate procesele pornite de el?`); }}><XCircle size={14} /> Încheie arborele de procese</button>
          {p.suspended
            ? <button onClick={() => { close(); act({ kind: "process", op: "resume", pid: p.pid, name: p.name, started: p.started }); }}><Play size={14} /> Reia</button>
            : <button onClick={() => { close(); act({ kind: "process", op: "suspend", pid: p.pid, name: p.name, started: p.started }, `Suspenzi ${p.name}? Aplicația „îngheață” până la reluare.`); }}><Pause size={14} /> Suspendă</button>}
          <div className="row-menu-sub">Prioritate:
            {PRIORITY.map((x) => (
              <button key={x.value} className={priorityLabel(p.priority) === x.label ? "active" : ""}
                onClick={() => { close(); act({ kind: "process", op: "priority", pid: p.pid, name: p.name, started: p.started, value: x.value }); }}>{x.label}</button>
            ))}
          </div>
          {p.path && !p.systemAccount && <button className="danger" onClick={() => { close(); block(p); }}><Square size={14} /> Oprește și interzice pornirea</button>}
          {p.path && <button onClick={() => { close(); navigator.clipboard?.writeText(p.path!); }}>Copiază calea</button>}
        </>
      )}
    </Menu>
  );

  const procRow = (p: ProcessInfo, child = false) => (
    <Fragment key={p.pid}>
      <tr className={`${child ? "child-row" : ""} ${details === p.pid ? "selected" : ""}`} onClick={() => setDetails(details === p.pid ? null : p.pid)}>
        <td>
          <span className={child ? "indent" : ""}><b>{p.name}</b></span>
          {p.description && p.description.toLowerCase() !== p.name.toLowerCase().replace(/\.exe$/, "") && <span className="muted small"> · {p.description}</span>}
          {p.suspended && <span className="badge warn" style={{ marginLeft: 6 }}>suspendat</span>}
          {p.elevated && !p.systemAccount && <span className="badge" style={{ marginLeft: 6 }} title="Rulează cu drepturi de administrator">admin</span>}
          {p.protected && <span className="muted" title={`Protejat: ${p.protected}`} style={{ marginLeft: 6 }}><Lock size={12} /></span>}
          {p.services && p.services.length > 0 && <div className="muted small">Servicii: {p.services.slice(0, 4).join(", ")}{p.services.length > 4 ? ` +${p.services.length - 4}` : ""}</div>}
        </td>
        <td className="num mono small">{p.pid}</td>
        <td className="small">{p.user ?? <span className="muted">–</span>}</td>
        <td className="num">{p.cpu.toFixed(1)}%</td>
        <td className="num">{fmtBytes(p.memory)}</td>
        <td className="num small">{fmtRate(p.disk)}</td>
        <td className="num small">{p.threads}</td>
        <td className="small">{p.started ? ago(new Date(p.started).toISOString()) : "–"}</td>
        <td onClick={(e) => e.stopPropagation()}>{procMenu(p)}</td>
      </tr>
      {details === p.pid && (
        <tr className="details-row"><td colSpan={9}>
          <dl className="proc-details">
            <dt>Cale</dt><dd className="mono">{p.path ?? "–"}</dd>
            <dt>Linie de comandă</dt><dd className="mono">{p.commandLine ?? "–"}</dd>
            <dt>Producător</dt><dd>{p.company ?? "–"}</dd>
            <dt>Proces părinte</dt><dd>{snap.processes.find((x) => x.pid === p.parentPid)?.name ?? "–"} (PID {p.parentPid})</dd>
            <dt>Pornit</dt><dd>{p.started ? fmtDateTime(new Date(p.started).toISOString()) : "–"}</dd>
            <dt>Sesiune</dt><dd>{p.sessionId}{p.sessionId === 0 ? " (servicii)" : ""}</dd>
            <dt>Prioritate</dt><dd>{priorityLabel(p.priority)}</dd>
            <dt>Memorie</dt><dd>{fmtBytes(p.memory)} privată în uz · {fmtBytes(p.commit)} alocată · {p.handles} handle-uri</dd>
            {p.services && p.services.length > 0 && <><dt>Servicii găzduite</dt><dd>{p.services.join(", ")}</dd></>}
          </dl>
        </td></tr>
      )}
    </Fragment>
  );

  return (
    <div>
      <div className="task-stats">
        <div className="stat"><Cpu size={16} /><div><b>{snap.cpu.toFixed(0)}%</b><span>Procesor · {snap.logicalCpus} nuclee logice</span></div><Meter pct={snap.cpu} /></div>
        <div className="stat"><MemoryStick size={16} /><div><b>{fmtBytes(snap.memoryUsed)} / {fmtBytes(snap.memoryTotal)}</b><span>Memorie · {memPct.toFixed(0)}%</span></div><Meter pct={memPct} /></div>
        <div className="stat"><Activity size={16} /><div><b>{snap.processes.length}</b><span>Procese · {snap.processes.reduce((s, p) => s + p.threads, 0).toLocaleString("ro-RO")} fire</span></div></div>
        <div className="stat"><Users size={16} /><div><b>{snap.sessions.length}</b><span>Utilizatori conectați · pornit de {fmtUptime(snap.uptimeSeconds)}</span></div></div>
      </div>

      <div className="toolbar" style={{ marginTop: 12 }}>
        <div className="seg">
          <button className={view === "procs" ? "active" : ""} onClick={() => setView("procs")}>Procese</button>
          <button className={view === "users" ? "active" : ""} onClick={() => setView("users")}>Utilizatori ({snap.sessions.length})</button>
        </div>
        {view === "procs" && (
          <>
            <div className="search-box"><Search size={14} /><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Caută nume, PID, cale, comandă, utilizator, serviciu…" /></div>
            <div className="seg">
              <button className={who === "all" ? "active" : ""} onClick={() => setWho("all")}>Toate</button>
              <button className={who === "users" ? "active" : ""} onClick={() => setWho("users")}>Ale utilizatorilor</button>
              <button className={who === "system" ? "active" : ""} onClick={() => setWho("system")}>Sistem și servicii</button>
            </div>
            <label className="small check-label"><input type="checkbox" checked={grouped} onChange={(e) => setGrouped(e.target.checked)} /> Grupează după nume</label>
          </>
        )}
        <Freshness at={snap.at} online={resp!.online} paused={paused} onPause={() => setPaused(!paused)} />
      </div>
      {msg && <div className="small" style={{ margin: "6px 0" }}>{msg.ok ? <span className="good-text">{msg.text}</span> : <ErrorBox error={msg.text} />}</div>}

      {view === "procs" ? (
        <div className="table-wrap">
          <Table noSearch className="task-table">
            <thead><tr>
              {head("name", "Nume")}{head("pid", "PID", true)}{head("user", "Utilizator")}{head("cpu", "CPU", true)}{head("memory", "Memorie", true)}
              {head("disk", "Disc", true)}{head("threads", "Fire", true)}{head("started", "Pornit")}<th />
            </tr></thead>
            <tbody>
              {rows.length === 0 && <tr><td colSpan={9} className="muted">Niciun proces pentru filtrul ales.</td></tr>}
              {rows.map((r) => r.procs.length === 1 ? procRow(r.procs[0]) : (
                <Fragment key={r.key}>
                  <tr className="group-row" onClick={() => setExpanded((s) => { const n = new Set(s); if (n.has(r.key)) n.delete(r.key); else n.add(r.key); return n; })}>
                    <td>{expanded.has(r.key) ? <ChevronDown size={13} /> : <ChevronRight size={13} />} <b>{r.name}</b> <span className="muted">({r.procs.length})</span>
                      {r.procs[0].description && <span className="muted small"> · {r.procs[0].description}</span>}</td>
                    <td className="num muted small">–</td>
                    <td className="small">{r.user ?? "–"}</td>
                    <td className="num">{r.cpu.toFixed(1)}%</td>
                    <td className="num">{fmtBytes(r.memory)}</td>
                    <td className="num small">{fmtRate(r.disk)}</td>
                    <td className="num small">{r.threads}</td>
                    <td className="small">{Number.isFinite(r.started) ? ago(new Date(r.started).toISOString()) : "–"}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      {!r.procs.some((p) => p.protected) && (
                        <Menu disabled={!canOperate} onOpen={setHold}>{(close) => (
                          <button onClick={async () => {
                            close();
                            if (!confirm(`Oprești toate cele ${r.procs.length} procese ${r.name}?`)) return;
                            for (const p of r.procs) await send({ kind: "process", op: "kill", pid: p.pid, name: p.name, started: p.started });
                            setTimeout(reload, 4000);
                          }}><XCircle size={14} /> Încheie toate ({r.procs.length})</button>
                        )}</Menu>
                      )}
                    </td>
                  </tr>
                  {expanded.has(r.key) && [...r.procs].sort((a, b) => b.cpu - a.cpu || b.memory - a.memory).map((p) => procRow(p, true))}
                </Fragment>
              ))}
            </tbody>
          </Table>
        </div>
      ) : (
        <SessionsTable snap={snap} canOperate={canOperate} act={act} />
      )}
      <p className="muted small">
        Datele vin de la stație la ~5 secunde cât timp pagina e deschisă. CPU: procent din tot procesorul; Memorie: memoria privată în uz.
        Procesele critice Windows, Microsoft Defender și agentul NetGuard sunt protejate (<Lock size={11} />) și nu pot fi oprite de aici.
        Fiecare acțiune e semnată, executată de agent și trecută în jurnalul de audit.
      </p>
      <ActionLog actions={actions} />
    </div>
  );
}

function Meter({ pct }: { pct: number }) {
  return <div className="meter"><div style={{ width: `${Math.min(100, Math.max(0, pct))}%` }} className={pct > 85 ? "hot" : ""} /></div>;
}

const SESSION_STATE: Record<string, string> = { active: "Activă", disconnected: "Deconectată", connected: "Conectată", idle: "Inactivă" };

function SessionsTable({ snap, canOperate, act }: { snap: TaskSnapshot; canOperate: boolean; act: (a: TaskAction, confirmText?: string) => void }) {
  if (snap.sessions.length === 0) return <Empty>Niciun utilizator conectat la stație.</Empty>;
  return (
    <div className="table-wrap">
      <Table className="task-table">
        <thead><tr><th>Utilizator</th><th>Sesiune</th><th>Stare</th><th>Conectat de la</th><th className="num">Procese</th><th className="num">CPU</th><th className="num">Memorie</th><th /></tr></thead>
        <tbody>
          {snap.sessions.map((s) => {
            const ps = snap.processes.filter((p) => p.sessionId === s.id);
            return (
              <tr key={s.id}>
                <td><b>{s.user}</b></td>
                <td className="small">{s.id} · {s.station}</td>
                <td><span className={`badge ${s.state === "active" ? "good" : ""}`}>{SESSION_STATE[s.state] ?? s.state}</span></td>
                <td className="small">{s.client ?? <span className="muted">local</span>}</td>
                <td className="num">{ps.length}</td>
                <td className="num">{ps.reduce((x, p) => x + p.cpu, 0).toFixed(1)}%</td>
                <td className="num">{fmtBytes(ps.reduce((x, p) => x + p.memory, 0))}</td>
                <td className="nowrap">
                  {canOperate && (
                    <>
                      <button className="small" onClick={() => {
                        const text = prompt(`Mesaj pentru ${s.user} (apare într-o fereastră pe ecranul utilizatorului):`);
                        if (text?.trim()) act({ kind: "session", op: "message", sessionId: s.id, value: text.trim() });
                      }}><MessageSquare size={13} /> Mesaj</button>{" "}
                      {s.state !== "disconnected" && (
                        <button className="small" onClick={() => act({ kind: "session", op: "disconnect", sessionId: s.id },
                          `Deconectezi sesiunea lui ${s.user}?\n\nProgramele rămân deschise; utilizatorul se poate reconecta cu parola.`)}><Unplug size={13} /> Deconectează</button>
                      )}{" "}
                      <button className="small danger" onClick={() => act({ kind: "session", op: "logoff", sessionId: s.id },
                        `Deloghezi utilizatorul ${s.user}?\n\nToate programele lui se închid, iar datele nesalvate se pierd.`)}><LogOut size={13} /> Deloghează</button>
                    </>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </Table>
    </div>
  );
}

// ───────────────────────── Servicii ─────────────────────────

const SVC_STATUS: Record<string, { label: string; cls: string }> = {
  running: { label: "Rulează", cls: "good" }, stopped: { label: "Oprit", cls: "" }, paused: { label: "În pauză", cls: "warn" },
  "start-pending": { label: "Pornește…", cls: "warn" }, "stop-pending": { label: "Se oprește…", cls: "warn" },
  "pause-pending": { label: "Intră în pauză…", cls: "warn" }, "continue-pending": { label: "Continuă…", cls: "warn" },
};
const START_MODES: { value: string; label: string }[] = [
  { value: "auto", label: "Automat" }, { value: "delayed", label: "Automat (întârziat)" }, { value: "manual", label: "Manual" }, { value: "disabled", label: "Dezactivat" },
];
const startModeLabel = (m: string) => START_MODES.find((x) => x.value === m)?.label ?? (m === "boot" ? "Pornire sistem (boot)" : m === "system" ? "Sistem" : m);

export function ServicesTab({ agentId }: { agentId: string }) {
  const { canOperate } = useMe();
  const [paused, setPaused] = useState(false);
  const { resp, error, reload } = useLive<ServicesSnapshot>(agentId, "services", paused);
  const { actions, send, msg } = useTaskActions(agentId);
  const [q, setQ] = useState("");
  const [filter, setFilter] = useState<"all" | "running" | "stopped" | "problem">("all");
  const [open, setOpen] = useState<string | null>(null);
  const snap = resp?.data;

  const inFlight = useMemo(() => new Set(actions.filter((a) => ["pending", "sent", "running"].includes(a.status))
    .map((a) => a.label.split(" ").pop() ?? "")), [actions]);

  const list = useMemo(() => {
    if (!snap) return [];
    const needle = q.trim().toLowerCase();
    return snap.services.filter((s) =>
      (filter === "all" || (filter === "running" ? s.status === "running" : filter === "stopped" ? s.status === "stopped"
        : (s.startMode === "auto" && s.status === "stopped"))) &&
      (!needle || [s.name, s.displayName, s.description, s.path, s.account].some((v) => v?.toLowerCase().includes(needle))));
  }, [snap, q, filter]);

  const st = <LiveState resp={resp} error={error} what="Lista serviciilor" />;
  if (!snap) return st;

  const byName = new Map(snap.services.map((s) => [s.name.toLowerCase(), s]));
  const running = snap.services.filter((s) => s.status === "running").length;
  const problems = snap.services.filter((s) => s.startMode === "auto" && s.status === "stopped").length;

  const act = async (s: ServiceInfo, op: string, value?: string) => {
    if (op === "stop" || op === "restart") {
      const deps = s.dependents.map((d) => byName.get(d.toLowerCase())).filter((d) => d && d.status !== "stopped").map((d) => d!.displayName);
      const verb = op === "stop" ? "Oprești" : "Repornești";
      if (!confirm(`${verb} serviciul „${s.displayName}” (${s.name})?` +
        (deps.length > 0 ? `\n\nVor fi oprite${op === "restart" ? " și repornite" : ""} și serviciile care depind de el:\n• ${deps.join("\n• ")}` : ""))) return;
    }
    if (op === "startup" && value === "disabled" && !confirm(`Dezactivezi serviciul „${s.displayName}”? Nu va mai putea porni până nu schimbi tipul de pornire.`)) return;
    if (await send({ kind: "service", op, name: s.name, value })) setTimeout(reload, 4000);
  };

  return (
    <div>
      <div className="toolbar">
        <div className="search-box"><Search size={14} /><input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Caută serviciu, descriere, cale, cont…" /></div>
        <div className="seg">
          <button className={filter === "all" ? "active" : ""} onClick={() => setFilter("all")}>Toate ({snap.services.length})</button>
          <button className={filter === "running" ? "active" : ""} onClick={() => setFilter("running")}>Rulează ({running})</button>
          <button className={filter === "stopped" ? "active" : ""} onClick={() => setFilter("stopped")}>Oprite ({snap.services.length - running})</button>
          <button className={filter === "problem" ? "active" : ""} onClick={() => setFilter("problem")} title="Servicii cu pornire automată care nu rulează">Automate oprite ({problems})</button>
        </div>
        <Freshness at={snap.at} online={resp!.online} paused={paused} onPause={() => setPaused(!paused)} />
      </div>
      {msg && <div className="small" style={{ margin: "6px 0" }}>{msg.ok ? <span className="good-text">{msg.text}</span> : <ErrorBox error={msg.text} />}</div>}

      <div className="table-wrap">
        <Table noSearch className="task-table">
          <thead><tr><th>Serviciu</th><th>Descriere</th><th>Stare</th><th>Tip pornire</th><th>Cont</th><th className="num">PID</th><th>Acțiuni</th></tr></thead>
          <tbody>
            {list.length === 0 && <tr><td colSpan={7} className="muted">Niciun serviciu pentru filtrul ales.</td></tr>}
            {list.map((s) => {
              const status = SVC_STATUS[s.status] ?? { label: s.status, cls: "" };
              const busy = inFlight.has(s.name);
              const locked = !!s.protected;
              return (
                <Fragment key={s.name}>
                  <tr className={open === s.name ? "selected" : ""} onClick={() => setOpen(open === s.name ? null : s.name)}>
                    <td className="svc-name"><b>{s.displayName}</b>{locked && <span className="muted" title={`Protejat: ${s.protected}`} style={{ marginLeft: 6 }}><Lock size={12} /></span>}
                      <div className="muted small mono">{s.name}</div></td>
                    <td className="small svc-desc" title={s.description ?? undefined}>{s.description ?? <span className="muted">–</span>}</td>
                    <td className="nowrap"><span className={`badge ${status.cls}`}>{status.label}</span>
                      {s.startMode === "auto" && s.status === "stopped" && <span className="badge warn" style={{ marginLeft: 4 }} title="Pornire automată, dar nu rulează">!</span>}
                      {busy && <span className="badge warn" style={{ marginLeft: 4 }}>se execută…</span>}</td>
                    <td onClick={(e) => e.stopPropagation()}>
                      {canOperate && !locked && START_MODES.some((m) => m.value === s.startMode) ? (
                        <select value={s.startMode} disabled={busy} onChange={(e) => act(s, "startup", e.target.value)}>
                          {START_MODES.map((m) => <option key={m.value} value={m.value}>{m.label}</option>)}
                        </select>
                      ) : <span className="small">{startModeLabel(s.startMode)}</span>}
                    </td>
                    <td className="small svc-account">{s.account ?? "–"}</td>
                    <td className="num mono small">{s.pid || "–"}</td>
                    <td className="nowrap" onClick={(e) => e.stopPropagation()}>
                      {canOperate && (
                        <>
                          <button className="btn-icon" title="Pornește" disabled={busy || s.status !== "stopped" || s.startMode === "disabled"} onClick={() => act(s, "start")}><Play size={14} /></button>
                          <button className="btn-icon danger" title={locked ? `Protejat: ${s.protected}` : "Oprește"} disabled={busy || locked || s.status !== "running" || !s.canStop} onClick={() => act(s, "stop")}><Square size={14} /></button>
                          <button className="btn-icon" title={locked ? `Protejat: ${s.protected}` : "Repornește"} disabled={busy || locked || s.status !== "running" || !s.canStop} onClick={() => act(s, "restart")}><RotateCw size={14} /></button>
                          {s.canPause && (s.status === "paused"
                            ? <button className="btn-icon" title="Continuă" disabled={busy || locked} onClick={() => act(s, "continue")}><Play size={14} /></button>
                            : <button className="btn-icon" title="Pauză" disabled={busy || locked || s.status !== "running"} onClick={() => act(s, "pause")}><Pause size={14} /></button>)}
                        </>
                      )}
                    </td>
                  </tr>
                  {open === s.name && (
                    <tr className="details-row"><td colSpan={7}>
                      <dl className="proc-details">
                        <dt>Descriere</dt><dd>{s.description ?? "–"}</dd>
                        <dt>Executabil</dt><dd className="mono">{s.path ?? "–"}</dd>
                        <dt>Depinde de</dt><dd>{s.dependsOn.length > 0 ? s.dependsOn.map((d) => byName.get(d.toLowerCase())?.displayName ?? d).join(", ") : "–"}</dd>
                        <dt>Servicii dependente</dt><dd>{s.dependents.length > 0 ? s.dependents.map((d) => byName.get(d.toLowerCase())?.displayName ?? d).join(", ") : "–"}</dd>
                        {s.perUser && <><dt>Tip</dt><dd>Serviciu per utilizator (instanță a sesiunii)</dd></>}
                        {locked && <><dt>Protecție</dt><dd><Lock size={12} /> {s.protected}: nu poate fi oprit, repornit sau dezactivat de aici.</dd></>}
                      </dl>
                    </td></tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </Table>
      </div>
      <p className="muted small">
        Oprirea unui serviciu oprește întâi serviciile pornite care depind de el; repornirea le pornește la loc. Serviciile de bază Windows,
        Microsoft Defender, paravanul de protecție, jurnalele de evenimente și agentul NetGuard sunt protejate (<Lock size={11} />).
        Fiecare acțiune e semnată, executată de agent și trecută în jurnalul de audit.
      </p>
      <ActionLog actions={actions} />
    </div>
  );
}

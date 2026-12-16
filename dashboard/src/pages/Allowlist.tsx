import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, ListChecks, Search, ShieldBan, Trash2 } from "lucide-react";
import { ago, api, fmtDateTime } from "../api";
import { useMe } from "../auth";
import { Empty, ErrorBox, ScopeSelect, scopeBody, useAgents, useAsync, useGroups } from "../components";
import { subscribe } from "../live";
import { Table } from "../table";

type Mode = "off" | "audit" | "enforce";
interface Approval { entryId: number; path: string; exact: boolean; scope: "agent" | "group" | "global"; group?: string | null }
interface AppRow {
  target: string; kind: "installed" | "other"; name: string; publisher?: string | null; version?: string | null; signature?: string | null;
  starts: number; last?: string | null; wouldBlock: number; blocked: number; exes: string[]; approval: Approval | null;
}
interface Entry { id: number; path: string; name: string; createdBy: string; createdAt: string; scope: "agent" | "group" | "global"; group?: string | null }
interface AllowlistData {
  mode: Mode; ownMode: Mode | null; defaultMode: Mode; supported: boolean; agentVersion: string;
  essential: { count: number; starts: number }; entries: Entry[]; apps: AppRow[];
}

const MODE_INFO: Record<Mode, { label: string; text: string }> = {
  off: { label: "Dezactivat", text: "Toate aplicațiile pot porni (în afara celor interzise explicit)." },
  audit: { label: "Doar raportare", text: "Nimic nu e blocat: aplicațiile neaprobate sunt doar marcate „ar fi blocată”. Folosește acest mod câteva zile ca să completezi lista." },
  enforce: { label: "Blocare", text: "Doar aplicațiile aprobate pornesc. Orice altă aplicație e oprită imediat, iar utilizatorul vede un mesaj." },
};

const scopeLabel = (a: { scope: string; group?: string | null }) =>
  a.scope === "agent" ? "această stație" : a.scope === "group" ? `grupul ${a.group ?? ""}` : "toate stațiile";

/** Lista albă de aplicații a unei stații: modul, aplicațiile detectate și aprobările. */
export function AllowlistTab({ agentId }: { agentId: string }) {
  const { isAdmin } = useMe();
  const { agents } = useAgents();
  const { groups } = useGroups();
  const { data, error, reload } = useAsync(() => api<AllowlistData>(`/api/agents/${agentId}/allowlist`), [agentId]);
  const [filter, setFilter] = useState<"all" | "pending" | "approved">("all");
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [scope, setScope] = useState(`a:${agentId}`);
  const [manual, setManual] = useState("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => subscribe({ rules: reload }), [reload]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <div className="muted">Se încarcă…</div>;

  const run = async (fn: () => Promise<string | void>) => {
    setBusy(true); setMsg(null);
    try { const t = await fn(); if (t) setMsg({ ok: true, text: t }); }
    catch (e) { setMsg({ ok: false, text: (e as Error).message }); }
    setBusy(false); reload();
  };
  const pendingApps = data.apps.filter((a) => !a.approval);
  const usedPending = pendingApps.filter((a) => a.starts > 0 || a.wouldBlock > 0);

  const setMode = (mode: Mode | "inherit") => {
    if (mode === "enforce" && usedPending.length > 0 &&
      !confirm(`Atenție: ${usedPending.length} aplicații folosite pe această stație NU sunt aprobate și vor fi blocate la pornire:\n\n` +
        usedPending.slice(0, 15).map((a) => "• " + a.name).join("\n") + (usedPending.length > 15 ? "\n…" : "") +
        "\n\nActivezi totuși blocarea?")) return;
    if (mode === "enforce" && usedPending.length === 0 && !confirm("Activezi blocarea? Doar aplicațiile aprobate vor mai putea porni pe această stație.")) return;
    run(async () => { await api(`/api/agents/${agentId}/allowlist/mode`, "PUT", { mode }); });
  };
  const approve = (items: { path: string; name: string }[]) => run(async () => {
    const r = await api<{ added: number }>("/api/allowlist", "POST", { ...scopeBody(scope), items });
    setSelected(new Set());
    return `${r.added} aplicații aprobate.`;
  });
  const approveSeen = () => {
    if (!confirm("Aprobi toate aplicațiile pornite de utilizatori pe această stație în ultimele 30 de zile?\n\nVerifică lista înainte: o aplicație nedorită folosită deja ar deveni și ea aprobată.")) return;
    run(async () => { const r = await api<{ added: number }>(`/api/agents/${agentId}/allowlist/approve-seen`, "POST", { days: 30 }); return `${r.added} aplicații aprobate.`; });
  };
  const revoke = (id: number, name: string) => {
    if (!confirm(`Retragi aprobarea pentru „${name}”?` + (data.mode === "enforce" ? "\n\nAplicația va fi blocată la următoarea pornire." : ""))) return;
    run(async () => { await api(`/api/allowlist/${id}`, "DELETE"); });
  };

  const t = q.trim().toLowerCase();
  const rows = data.apps
    .filter((a) => filter === "all" || (filter === "approved" ? !!a.approval : !a.approval))
    .filter((a) => !t || `${a.name} ${a.publisher ?? ""} ${a.target}`.toLowerCase().includes(t))
    .sort((a, b) => Number(!!a.approval) - Number(!!b.approval) || (b.wouldBlock + b.blocked) - (a.wouldBlock + a.blocked) || b.starts - a.starts);
  const covered = new Set(data.apps.map((a) => a.approval?.entryId).filter(Boolean));
  const otherEntries = data.entries.filter((e) => !covered.has(e.id));
  const toggle = (target: string) => setSelected((s) => { const n = new Set(s); if (n.has(target)) n.delete(target); else n.add(target); return n; });
  const own = data.ownMode;

  return (
    <div>
      <div className="card">
        <h3><ListChecks size={17} /> Lista albă de aplicații – doar aplicațiile aprobate pornesc</h3>
        {!data.supported && (
          <div className="cat-note"><AlertTriangle size={16} />
            <span>Agentul de pe această stație are versiunea {data.agentVersion}: lista albă funcționează de la 0.7.0. Poți pregăti lista acum.</span>
          </div>
        )}
        <div className="allow-modes">
          {(["off", "audit", "enforce"] as Mode[]).map((m) => (
            <button key={m} className={`allow-mode m-${m} ${data.mode === m ? "active" : ""}`} disabled={!isAdmin || busy} onClick={() => setMode(m)}>
              <b>{m === "enforce" ? <ShieldBan size={14} /> : m === "audit" ? <AlertTriangle size={14} /> : null} {MODE_INFO[m].label}</b>
              <span className="small">{MODE_INFO[m].text}</span>
            </button>
          ))}
        </div>
        <p className="small muted">
          {own ? <>Mod setat pentru această stație. {isAdmin && <button className="link small" onClick={() => setMode("inherit")}>Folosește modul implicit ({MODE_INFO[data.defaultMode].label})</button>}</>
            : <>Moștenit din modul implicit pentru toate stațiile ({MODE_INFO[data.defaultMode].label}).</>}
          {" "}Mereu permise: componentele Windows ({data.essential.count} programe din <span className="mono">C:\Windows</span> folosite recent), Microsoft Defender, agentul NetGuard și
          orice pornire făcută de sistem (servicii, actualizări, instalări). Aplicațiile deja deschise nu sunt închise la activarea blocării.
        </p>
      </div>

      <div className="toolbar" style={{ marginTop: 12 }}>
        <div className="search-box"><Search size={14} />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Caută aplicație, producător sau dosar…" />
        </div>
        <div className="seg">
          <button className={filter === "all" ? "active" : ""} onClick={() => setFilter("all")}>Toate ({data.apps.length})</button>
          <button className={filter === "pending" ? "active" : ""} onClick={() => setFilter("pending")}>Neaprobate ({pendingApps.length})</button>
          <button className={filter === "approved" ? "active" : ""} onClick={() => setFilter("approved")}>Aprobate ({data.apps.length - pendingApps.length})</button>
        </div>
        {isAdmin && (
          <>
            <span className="small muted">Aprobă pentru</span>
            <ScopeSelect value={scope} onChange={setScope} agents={agents.filter((a) => a.id === agentId)} groups={groups} />
            <button className="primary" disabled={busy || selected.size === 0}
              onClick={() => approve(data.apps.filter((a) => selected.has(a.target)).map((a) => ({ path: a.target, name: a.name })))}>
              <CheckCircle2 size={14} /> Aprobă selectate ({selected.size})
            </button>
            <button disabled={busy} onClick={approveSeen} title="Referința de pornire: tot ce au folosit utilizatorii în ultimele 30 de zile">Aprobă tot ce s-a folosit (30 zile)</button>
          </>
        )}
      </div>
      {msg && <div className={`small ${msg.ok ? "good-text" : ""}`} style={{ margin: "6px 0" }}>{msg.ok ? msg.text : <ErrorBox error={msg.text} />}</div>}

      {rows.length === 0 ? <Empty>Nicio aplicație pentru filtrul ales. Aplicațiile apar aici după ce sunt pornite pe stație (agent 0.5+) sau din inventarul programelor instalate.</Empty> : (
        <div className="table-wrap">
          <Table noSearch className="apps-table">
            <thead><tr>
              <th className="check-col">{isAdmin && <input type="checkbox" style={{ width: "auto" }} checked={rows.filter((r) => !r.approval).length > 0 && rows.filter((r) => !r.approval).every((r) => selected.has(r.target))}
                onChange={(e) => setSelected(e.target.checked ? new Set(rows.filter((r) => !r.approval).map((r) => r.target)) : new Set())} />}</th>
              <th>Aplicație</th><th>Aprobare pentru</th><th>Porniri (30 zile)</th><th>Stare</th><th />
            </tr></thead>
            <tbody>
              {rows.map((a) => (
                <tr key={a.target} className={!a.approval && (a.wouldBlock > 0 || a.blocked > 0) ? "app-suspicious" : undefined}>
                  <td className="check-col">{isAdmin && !a.approval && <input type="checkbox" style={{ width: "auto" }} checked={selected.has(a.target)} onChange={() => toggle(a.target)} />}</td>
                  <td>
                    <b>{a.name}</b>{a.version && <span className="muted small"> {a.version}</span>}
                    <div className="muted small">{a.publisher ?? "producător necunoscut"}{a.kind === "installed" ? " · program instalat" : " · executabil"}
                      {(a.signature === "Unsigned" || a.signature === "Invalid") && <span className="badge bad" style={{ marginLeft: 6 }}>{a.signature === "Invalid" ? "semnătură invalidă" : "nesemnat"}</span>}
                    </div>
                  </td>
                  <td className="mono small break">{a.target}{a.exes.length > 0 && a.kind === "installed" && <div className="muted">{a.exes.join(", ")}</div>}</td>
                  <td className="small">{a.starts > 0 ? <span title={a.last ? fmtDateTime(a.last) : undefined}>{a.starts} · {a.last ? ago(a.last) : ""}</span> : <span className="muted">–</span>}</td>
                  <td className="small">
                    {a.approval
                      ? <span className="badge good">✓ aprobată ({scopeLabel(a.approval)})</span>
                      : data.mode === "enforce"
                        ? <span className="badge bad">⛔ blocată{a.blocked > 0 ? ` ${a.blocked}×` : ""}</span>
                        : data.mode === "audit"
                          ? <span className="badge warn">⚠ ar fi blocată{a.wouldBlock > 0 ? ` (${a.wouldBlock} porniri)` : ""}</span>
                          : <span className="muted">neaprobată</span>}
                  </td>
                  <td className="nowrap">
                    {isAdmin && !a.approval && <button className="small" disabled={busy} onClick={() => approve([{ path: a.target, name: a.name }])}>Aprobă</button>}
                    {isAdmin && a.approval && a.approval.scope === "agent" && (
                      <button className="btn-icon danger" title="Retrage aprobarea" onClick={() => revoke(a.approval!.entryId, a.name)}><Trash2 size={14} /></button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      )}

      <div className="card" style={{ marginTop: 16 }}>
        <h3>Alte aprobări ({otherEntries.length})</h3>
        <p className="muted small">Aprobări care nu corespund (încă) unei aplicații văzute pe stație – de exemplu adăugate manual, înainte de instalare.</p>
        {otherEntries.length > 0 && (
          <ul className="allow-entries">
            {otherEntries.map((e) => (
              <li key={e.id}>
                <span className="mono small">{e.path}</span> <span className="muted small">· {e.name} · {scopeLabel(e)} · {e.createdBy}</span>
                {isAdmin && <button className="btn-icon danger" title="Retrage aprobarea" onClick={() => revoke(e.id, e.name)}><Trash2 size={13} /></button>}
              </li>
            ))}
          </ul>
        )}
        {isAdmin && (
          <form className="toolbar" onSubmit={(e) => { e.preventDefault(); if (manual.trim()) { approve([{ path: manual.trim(), name: "" }]); setManual(""); } }}>
            <input value={manual} onChange={(e) => setManual(e.target.value)} placeholder="cale completă: C:\Program Files\Aplicație\ sau …\app.exe" style={{ minWidth: 380 }} />
            <button type="submit" disabled={busy}>Aprobă manual</button>
          </form>
        )}
      </div>
    </div>
  );
}

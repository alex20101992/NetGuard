import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, FolderX, ShieldBan, Trash2, Usb } from "lucide-react";
import { ago, api, fmtDateTime } from "../api";
import { useMe } from "../auth";
import { Empty, ErrorBox, ScopeSelect, scopeBody, useAgents, useAsync, useGroups } from "../components";
import { subscribe } from "../live";
import { Table } from "../table";

interface ImpactRow { file: string; name: string; starts: number; last: string; users: string[] }
interface Preset { value: string; label: string; hint: string; recommended: boolean; impact: ImpactRow[] }
interface FolderRule {
  id: number; value: string; label: string; enabled: boolean; description?: string | null; createdBy: string; createdAt: string;
  scope: "agent" | "group" | "global"; group?: string | null; impact: ImpactRow[];
}
interface Blocked { timestamp: string; name: string; blockedFile: string; blockedFolder?: string | null; user?: string | null; parentName?: string | null }
interface ExecData { supported: boolean; agentVersion?: string | null; presets: Preset[]; rules: FolderRule[]; blocked: Blocked[] }

const scopeLabel = (r: { scope: string; group?: string | null }) =>
  r.scope === "agent" ? "această stație" : r.scope === "group" ? `grupul ${r.group ?? ""}` : "toate stațiile";
const folderLabel = (v: string) => v === "removable" ? "Unități amovibile (USB, CD/DVD, ISO)" : v === "network" ? "Partajări de rețea" : v;

function Impact({ rows, active }: { rows: ImpactRow[]; active: boolean }) {
  const [open, setOpen] = useState(false);
  if (rows.length === 0)
    return <span className="small good-text"><CheckCircle2 size={12} /> Nimic nu a rulat de aici în ultimele 30 de zile{active ? "" : " – sigur de activat"}</span>;
  return (
    <span className="small">
      <button className="link small warn-text" onClick={() => setOpen(!open)}>
        <AlertTriangle size={12} /> {rows.length} {rows.length === 1 ? "program a rulat" : "programe au rulat"} de aici în 30 de zile{active ? " (acum blocate)" : " – vor fi blocate"}
      </button>
      {!open && <span className="muted"> · {rows.slice(0, 3).map((r) => r.name).join(", ")}{rows.length > 3 ? "…" : ""}</span>}
      {open && (
        <ul className="impact-list">
          {rows.map((r) => (
            <li key={r.file}><span className="mono">{r.file}</span> <span className="muted">· {r.starts}× · {ago(r.last)}{r.users.length > 0 && ` · ${r.users.join(", ")}`}</span></li>
          ))}
        </ul>
      )}
    </span>
  );
}

/** Dosarele în care execuția e interzisă pe o stație (exe, msi, scripturi…), cu propuneri și impact. */
export function ExecFoldersTab({ agentId }: { agentId: string }) {
  const { canOperate } = useMe();
  const { agents } = useAgents();
  const { groups } = useGroups();
  const { data, error, reload } = useAsync(() => api<ExecData>(`/api/agents/${agentId}/exec-folders`), [agentId]);
  const [scope, setScope] = useState(`a:${agentId}`);
  const [custom, setCustom] = useState("");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => subscribe({ rules: reload }), [reload]);

  if (error) return <ErrorBox error={error} />;
  if (!data) return <div className="muted">Se încarcă…</div>;

  const active = new Set(data.rules.filter((r) => r.enabled).map((r) => r.value.toLowerCase()));
  const add = async (value: string, label?: string, impact?: ImpactRow[]) => {
    if (impact && impact.length > 0 && !confirm(`În ultimele 30 de zile au rulat din „${label ?? value}” ${impact.length} programe, care vor fi blocate:\n\n` +
      impact.slice(0, 12).map((r) => "• " + r.name).join("\n") + (impact.length > 12 ? "\n…" : "") + "\n\nInterzici totuși execuția din acest dosar?")) return;
    setBusy(true); setMsg(null);
    try {
      await api("/api/rules", "POST", {
        type: "BlockExecFolder", value, direction: "Both", protocol: "Any", ...scopeBody(scope),
        description: `Execuție interzisă: ${label ?? folderLabel(value)}`,
      });
      setMsg({ ok: true, text: `Execuția din ${label ?? folderLabel(value)} e interzisă. Stațiile aplică politica în câteva secunde.` });
      setCustom("");
    } catch (e) { setMsg({ ok: false, text: (e as Error).message }); }
    setBusy(false); reload();
  };
  const remove = async (r: FolderRule) => {
    if (!confirm(`Permiți din nou execuția din „${folderLabel(r.value)}”?` + (r.scope !== "agent" ? `\n\nRegula se aplică pentru ${scopeLabel(r)} – va fi ștearsă pentru toate.` : ""))) return;
    setBusy(true); setMsg(null);
    try { await api(`/api/rules/${r.id}`, "DELETE"); } catch (e) { setMsg({ ok: false, text: (e as Error).message }); }
    setBusy(false); reload();
  };

  return (
    <div>
      <div className="card">
        <h3><FolderX size={16} /> Dosare în care execuția e interzisă</h3>
        <p className="small muted">
          Din dosarele de mai jos nu poate rula nimic: programe (.exe, .scr, .com), instalatoare (.msi) și scripturi de orice tip
          (.ps1, .bat, .cmd, .vbs, .js, .hta, .py, .jar, biblioteci prin rundll32…). Windows refuză pornirea (Software Restriction Policies),
          iar agentul oprește imediat și ce ajunge totuși să pornească – inclusiv de pe stick-uri USB și partajări de rețea. Utilizatorul
          vede un mesaj, iar fiecare încercare devine alertă. Programele instalate în Program Files nu sunt afectate.
        </p>
        {!data.supported && (
          <div className="warn-box small"><AlertTriangle size={14} /> Agentul stației are versiunea {data.agentVersion ?? "?"}: regulile se aplică după actualizarea la 0.9.0.</div>
        )}
        {msg && <div className="small" style={{ margin: "6px 0" }}>{msg.ok ? <span className="good-text">{msg.text}</span> : <ErrorBox error={msg.text} />}</div>}

        {data.rules.length === 0 ? <Empty>Nu e interzisă execuția din niciun dosar pe această stație. Alege din propunerile de mai jos.</Empty> : (
          <div className="table-wrap">
            <Table className="apps-table">
              <thead><tr><th>Dosar</th><th>Se aplică pentru</th><th>Impact</th><th /></tr></thead>
              <tbody>
                {data.rules.map((r) => (
                  <tr key={r.id} className={r.enabled ? undefined : "muted"}>
                    <td className="break">
                      {r.value === "removable" ? <Usb size={13} /> : <ShieldBan size={13} />}{" "}
                      <b>{r.description?.replace(/^Execuție interzisă: /, "") ?? folderLabel(r.value)}</b>
                      <div className="mono small muted">{r.value}</div>
                      {!r.enabled && <span className="badge">dezactivată</span>}
                    </td>
                    <td className="small">{scopeLabel(r)}<div className="muted">{r.createdBy} · {fmtDateTime(r.createdAt)}</div></td>
                    <td className="wrap"><Impact rows={r.impact} active /></td>
                    <td>{canOperate && <button className="btn-icon danger" disabled={busy} title="Permite din nou execuția" onClick={() => remove(r)}><Trash2 size={14} /></button>}</td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </div>
        )}
      </div>

      {canOperate && (
        <div className="card" style={{ marginTop: 16 }}>
          <div className="toolbar">
            <h3 style={{ margin: 0 }}>Adaugă</h3>
            <span className="small muted">Interzice pentru</span>
            <ScopeSelect value={scope} onChange={setScope} agents={agents.filter((a) => a.id === agentId)} groups={groups} />
          </div>
          <div className="exec-presets">
            {data.presets.map((p) => {
              const on = active.has(p.value.toLowerCase());
              return (
                <div key={p.value} className={`exec-preset ${on ? "on" : ""}`}>
                  <div className="exec-preset-head">
                    <b>{p.label}</b>
                    {p.recommended && <span className="badge good">recomandat</span>}
                    <span className="mono small muted">{p.value}</span>
                    <span style={{ marginLeft: "auto" }}>
                      {on ? <span className="badge bad">⛔ interzis</span>
                        : <button className="small primary" disabled={busy} onClick={() => add(p.value, p.label, p.impact)}>Interzice execuția</button>}
                    </span>
                  </div>
                  <div className="small muted">{p.hint}</div>
                  <Impact rows={p.impact} active={on} />
                </div>
              );
            })}
          </div>
          <form className="toolbar" style={{ marginTop: 12 }} onSubmit={(e) => { e.preventDefault(); if (custom.trim()) add(custom.trim()); }}>
            <input value={custom} onChange={(e) => setCustom(e.target.value)} style={{ minWidth: 420 }}
              placeholder="alt dosar: D:\Primite\, \\server\share\, %USERPROFILE%\Documents\Scanări\" />
            <button type="submit" disabled={busy || !custom.trim()}>Interzice execuția</button>
            <span className="small muted">Variabile: %USERPROFILE%, %TEMP%, %APPDATA%, %LOCALAPPDATA%, %PUBLIC% (pentru fiecare utilizator al stației).</span>
          </form>
        </div>
      )}

      <div className="card" style={{ marginTop: 16 }}>
        <h3>Încercări blocate (30 de zile)</h3>
        {data.blocked.length === 0 ? <p className="muted small">Nicio încercare blocată.</p> : (
          <div className="table-wrap">
            <Table className="apps-table">
              <thead><tr><th>Când</th><th>Fișier</th><th>Prin</th><th>Utilizator</th><th>Regula</th></tr></thead>
              <tbody>
                {data.blocked.map((b, i) => (
                  <tr key={i}>
                    <td className="small" title={fmtDateTime(b.timestamp)}>{ago(b.timestamp)}</td>
                    <td className="mono small break">{b.blockedFile}</td>
                    <td className="small">{b.name}{b.parentName && <span className="muted"> ← {b.parentName}</span>}</td>
                    <td className="small">{b.user ?? "–"}</td>
                    <td className="small">{b.blockedFolder ? folderLabel(b.blockedFolder) : "–"}</td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </div>
        )}
      </div>
    </div>
  );
}

import { useEffect, useState } from "react";
import { Boxes, Pencil, Plus, ShieldBan, ShieldCheck, Trash2, Users } from "lucide-react";
import {
  api, countryName, fmtSchedule, RULE_LABELS,
  type CategoryStatus, type Group, type Rule, type RuleType,
} from "../api";
import { useMe } from "../auth";
import {
  DEFAULT_GROUP_COLOR, Empty, ErrorBox, GroupChip, OnlineDot, useAgents, useAsync, useGroups,
} from "../components";
import { subscribe } from "../live";
import { Table } from "../table";

const COLORS = ["#6366f1", "#0ea5e9", "#10b981", "#f59e0b", "#ef4444", "#ec4899", "#8b5cf6", "#14b8a6", "#64748b"];

/** Tipurile de reguli oferite în formularul rapid al grupului (cele mai folosite pentru site-uri). */
const QUICK_TYPES: { type: RuleType; label: string; placeholder: string }[] = [
  { type: "BlockDomain", label: "Blochează site", placeholder: "ex. facebook.com" },
  { type: "BlockCategory", label: "Blochează categorie", placeholder: "" },
  { type: "AllowDomain", label: "Excepție (permite site)", placeholder: "ex. linkedin.com" },
  { type: "BlockApp", label: "Blochează aplicație", placeholder: "ex. C:\\Program Files\\App\\app.exe" },
  { type: "BlockCountry", label: "Blochează țară", placeholder: "ex. RU" },
];

export default function Groups() {
  const { canOperate } = useMe();
  const { agents } = useAgents();
  const { groups, reload } = useGroups();
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [editing, setEditing] = useState<Group | "new" | null>(null);

  const selected = groups.find((g) => g.id === selectedId) ?? groups[0] ?? null;
  const grouped = new Set(groups.flatMap((g) => g.agentIds));
  const ungrouped = agents.filter((a) => !grouped.has(a.id));

  return (
    <div>
      <div className="detail-head">
        <div>
          <h2>Grupuri de stații</h2>
          <p className="muted small">
            Regulile pot ținti toate stațiile, un grup sau o singură stație. O stație primește regulile globale,
            ale tuturor grupurilor din care face parte și pe cele individuale. Excepțiile (site permis) au prioritate.
          </p>
        </div>
        {canOperate && (
          <div className="actions">
            <button className="primary" onClick={() => setEditing("new")}><Plus size={15} /> Grup nou</button>
          </div>
        )}
      </div>

      {groups.length === 0 ? (
        <Empty>
          Niciun grup. Creează grupuri (ex. „Contabilitate”, „Laborator”, „Conducere”) ca să aplici reguli
          diferite pe categorii de calculatoare.
        </Empty>
      ) : (
        <div className="groups-layout">
          <div className="group-list">
            {groups.map((g) => (
              <button key={g.id} className={`group-item ${selected?.id === g.id ? "active" : ""}`} onClick={() => setSelectedId(g.id)}>
                <span className="group-swatch" style={{ background: g.color || DEFAULT_GROUP_COLOR }}><Boxes size={15} /></span>
                <span className="group-item-text">
                  <b>{g.name}</b>
                  <span className="muted small">{g.agentIds.length} stații · {g.ruleCount} reguli</span>
                </span>
              </button>
            ))}
            {ungrouped.length > 0 && (
              <div className="muted small ungrouped">
                Fără grup: {ungrouped.map((a) => a.hostname).join(", ")}
              </div>
            )}
          </div>
          {selected && (
            <GroupDetail key={selected.id} group={selected} canOperate={canOperate}
              onEdit={() => setEditing(selected)} onDeleted={() => { setSelectedId(null); reload(); }} />
          )}
        </div>
      )}

      {editing && (
        <GroupDialog group={editing === "new" ? null : editing}
          onClose={(id) => { setEditing(null); if (id) { reload(); setSelectedId(id); } }} />
      )}
    </div>
  );
}

function GroupDetail({ group, canOperate, onEdit, onDeleted }: {
  group: Group; canOperate: boolean; onEdit: () => void; onDeleted: () => void;
}) {
  const { agents } = useAgents();
  const rules = useAsync(() => api<Rule[]>("/api/rules"), [group.id]);
  const { data: categories } = useAsync(() => api<CategoryStatus[]>("/api/categories"), []);
  const [membersOpen, setMembersOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => subscribe({ rules: rules.reload }), [rules.reload]);

  const groupRules = (rules.data ?? []).filter((r) => r.groupId === group.id);
  const members = agents.filter((a) => group.agentIds.includes(a.id));
  const catName = (id: string) => categories?.find((c) => c.id === id)?.name ?? id;

  const remove = async () => {
    if (!confirm(`Ștergi grupul „${group.name}”? Cele ${group.ruleCount} reguli ale grupului se șterg și ele; stațiile rămân.`)) return;
    try {
      await api(`/api/groups/${group.id}`, "DELETE");
      onDeleted();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const toggle = async (r: Rule) => {
    await api(`/api/rules/${r.id}/enabled`, "PUT", { enabled: !r.enabled }).catch((e) => setError(e.message));
    rules.reload();
  };

  const removeRule = async (r: Rule) => {
    if (!confirm(`Ștergi regula #${r.id} (${RULE_LABELS[r.type]} ${r.value}) a grupului ${group.name}?`)) return;
    await api(`/api/rules/${r.id}`, "DELETE").catch((e) => setError(e.message));
    rules.reload();
  };

  return (
    <div className="group-detail">
      <div className="card">
        <div className="detail-head">
          <div>
            <h3 style={{ margin: 0 }}><GroupChip group={group} /></h3>
            {group.description && <p className="muted small">{group.description}</p>}
          </div>
          {canOperate && (
            <div className="actions">
              <button onClick={onEdit}><Pencil size={14} /> Editează</button>
              <button className="danger" onClick={remove}><Trash2 size={14} /> Șterge</button>
            </div>
          )}
        </div>
        <ErrorBox error={error} />

        <div className="section-title">
          <Users size={15} /> Stații în grup ({members.length})
          {canOperate && <button className="link" onClick={() => setMembersOpen(true)}>gestionează membrii</button>}
        </div>
        {members.length === 0 ? (
          <p className="muted small">Grupul nu are stații. Regulile lui nu se aplică încă nicăieri.</p>
        ) : (
          <div className="member-chips">
            {members.map((a) => (
              <a key={a.id} className="member-chip" href={`#/endpoints/${a.id}`} title={`${a.loggedUser ?? ""} ${a.lastIp ?? ""}`}>
                <OnlineDot online={a.online} /> {a.hostname}
              </a>
            ))}
          </div>
        )}
      </div>

      <div className="card">
        <div className="section-title"><ShieldBan size={15} /> Reguli ale grupului ({groupRules.length})</div>
        {canOperate && <QuickRuleForm target={{ groupId: group.id }} categories={categories ?? []} onCreated={rules.reload}
          hint={`Se aplică pe toate cele ${members.length} stații din grup.`} />}
        {groupRules.length === 0 ? (
          <p className="muted small">Nicio regulă pe acest grup.</p>
        ) : (
          <div className="table-wrap"><Table>
            <thead><tr><th>#</th><th>Tip</th><th>Valoare</th><th>Descriere</th><th>Stare</th><th /></tr></thead>
            <tbody>
              {groupRules.map((r) => (
                <tr key={r.id} className={[r.enabled ? "" : "closed", r.type === "AllowDomain" ? "allow-row" : ""].join(" ").trim() || undefined}>
                  <td>{r.id}</td>
                  <td>{r.type === "AllowDomain" ? <span className="allow-label"><ShieldCheck size={13} /> {RULE_LABELS[r.type]}</span> : RULE_LABELS[r.type]}</td>
                  <td className="mono">
                    {r.type === "BlockCategory" ? catName(r.value) : r.type === "BlockCountry" ? `${r.value} – ${countryName(r.value)}` : r.value}
                    {fmtSchedule(r) && <div className="badge sched">🕘 {fmtSchedule(r)}</div>}
                  </td>
                  <td className="small">{r.description}</td>
                  <td>
                    <button className={r.enabled ? "badge good" : "badge"} onClick={() => toggle(r)} disabled={!canOperate}>
                      {r.enabled ? "activă" : "inactivă"}
                    </button>
                  </td>
                  <td>{canOperate && <button className="btn-icon" onClick={() => removeRule(r)} title="Șterge">🗑</button>}</td>
                </tr>
              ))}
            </tbody>
          </Table></div>
        )}
        <p className="muted small">Reguli avansate (porturi, IP-uri, program orar) se adaugă din <a href="#/rules">Politici</a>, alegând grupul la „Se aplică pe”.</p>
      </div>

      {membersOpen && <MembersDialog group={group} onClose={() => setMembersOpen(false)} />}
    </div>
  );
}

/** Formular rapid: blochează un site / o categorie sau adaugă o excepție pentru un grup sau o stație. */
export function QuickRuleForm({ target, categories, onCreated, hint }: {
  target: { groupId?: number; agentId?: string };
  categories: CategoryStatus[];
  onCreated: () => void;
  hint?: string;
}) {
  const [type, setType] = useState<RuleType>("BlockDomain");
  const [value, setValue] = useState("");
  const [description, setDescription] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const quick = QUICK_TYPES.find((q) => q.type === type)!;

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api("/api/rules", "POST", {
        type, value: value.trim(), agentId: target.agentId ?? null, groupId: target.groupId ?? null,
        direction: type === "BlockApp" || type === "BlockCountry" ? "Both" : "Outbound",
        description: description || undefined,
      });
      setValue("");
      setDescription("");
      onCreated();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="quick-rule" onSubmit={submit}>
      <div className="form-grid">
        <label className="field">
          <span>Acțiune</span>
          <select value={type} onChange={(e) => { setType(e.target.value as RuleType); setValue(""); }}>
            {QUICK_TYPES.map((q) => <option key={q.type} value={q.type}>{q.label}</option>)}
          </select>
        </label>
        {type === "BlockCategory" ? (
          <label className="field grow">
            <span>Categorie</span>
            <select required value={value} onChange={(e) => setValue(e.target.value)}>
              <option value="">— alege categoria —</option>
              {categories.map((c) => (
                <option key={c.id} value={c.id} disabled={c.count === 0}>
                  {c.name}{c.count > 0 ? ` (${c.count.toLocaleString("ro-RO")} domenii)` : " (indisponibilă)"}
                </option>
              ))}
            </select>
          </label>
        ) : (
          <label className="field grow">
            <span>{type === "BlockApp" ? "Calea aplicației" : type === "BlockCountry" ? "Cod țară" : "Site / domeniu"}</span>
            <input required value={value} onChange={(e) => setValue(e.target.value)} placeholder={quick.placeholder}
              maxLength={type === "BlockCountry" ? 2 : undefined} />
          </label>
        )}
        <label className="field grow">
          <span>Motiv (opțional)</span>
          <input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={500} />
        </label>
        <div className="field">
          <span>&nbsp;</span>
          <button type="submit" disabled={busy} className={type === "AllowDomain" ? "primary" : "primary danger"}>
            {type === "AllowDomain" ? "Permite" : "Blochează"}
          </button>
        </div>
      </div>
      {hint && <p className="muted small">{hint}</p>}
      <ErrorBox error={error} />
    </form>
  );
}

function GroupDialog({ group, onClose }: { group: Group | null; onClose: (id?: number) => void }) {
  const [name, setName] = useState(group?.name ?? "");
  const [description, setDescription] = useState(group?.description ?? "");
  const [color, setColor] = useState(group?.color ?? COLORS[0]);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const body = { name, description: description || null, color };
      const saved = group
        ? await api<Group>(`/api/groups/${group.id}`, "PUT", body)
        : await api<Group>("/api/groups", "POST", body);
      onClose(saved.id);
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div className="modal-backdrop" onClick={() => onClose()}>
      <form className="modal" onClick={(e) => e.stopPropagation()} onSubmit={submit}>
        <h3>{group ? "Editează grupul" : "Grup nou"}</h3>
        <label className="field">
          <span>Nume</span>
          <input required autoFocus value={name} onChange={(e) => setName(e.target.value)} maxLength={64} placeholder="ex. Contabilitate" />
        </label>
        <label className="field">
          <span>Descriere (opțional)</span>
          <input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={500} />
        </label>
        <div className="field">
          <span>Culoare</span>
          <div className="color-row">
            {COLORS.map((c) => (
              <button type="button" key={c} className={`color-dot ${color === c ? "active" : ""}`} style={{ background: c }}
                onClick={() => setColor(c)} aria-label={c} />
            ))}
          </div>
        </div>
        <ErrorBox error={error} />
        <div className="modal-actions">
          <button type="button" onClick={() => onClose()}>Anulează</button>
          <button type="submit" className="primary">{group ? "Salvează" : "Creează"}</button>
        </div>
      </form>
    </div>
  );
}

function MembersDialog({ group, onClose }: { group: Group; onClose: () => void }) {
  const { agents } = useAgents();
  const [selected, setSelected] = useState<Set<string>>(new Set(group.agentIds));
  const [q, setQ] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const shown = agents.filter((a) => !q || a.hostname.toLowerCase().includes(q.toLowerCase())
    || (a.loggedUser ?? "").toLowerCase().includes(q.toLowerCase()) || (a.lastIp ?? "").includes(q));

  const flip = (id: string) => setSelected((s) => {
    const n = new Set(s);
    if (n.has(id)) n.delete(id); else n.add(id);
    return n;
  });

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await api(`/api/groups/${group.id}/members`, "PUT", { agentIds: [...selected] });
      onClose();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <h3>Stațiile grupului <GroupChip group={group} small /></h3>
        <input placeholder="Caută stație, utilizator sau IP…" value={q} onChange={(e) => setQ(e.target.value)} style={{ width: "100%" }} />
        <div className="member-picker">
          {shown.map((a) => (
            <label key={a.id} className={`option ${selected.has(a.id) ? "selected" : ""}`}>
              <input type="checkbox" checked={selected.has(a.id)} onChange={() => flip(a.id)} />
              <OnlineDot online={a.online} /> <b>{a.hostname}</b>
              <span className="muted small"> {a.loggedUser ?? ""} {a.lastIp ?? ""}</span>
            </label>
          ))}
          {shown.length === 0 && <p className="muted small">Nicio stație.</p>}
        </div>
        <p className="muted small">{selected.size} stații selectate. Politica se actualizează pe stații în câteva secunde.</p>
        <ErrorBox error={error} />
        <div className="modal-actions">
          <button onClick={onClose}>Anulează</button>
          <button className="primary" disabled={busy} onClick={save}>{busy ? "Se salvează…" : "Salvează"}</button>
        </div>
      </div>
    </div>
  );
}

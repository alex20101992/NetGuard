import { useEffect, useRef, useState } from "react";
import {
  api, countryName, DAY_LABELS, DIR_LABELS, fmtDateTime, fmtSchedule, RULE_LABELS,
  type CategoryStatus, type Direction, type LaunchTool, type Protocol, type Rule, type RuleType,
} from "../api";
import { useMe } from "../auth";
import {
  Empty, ErrorBox, RULE_TYPES, RuleScope, ScopeSelect, scopeBody, useAgents, useAsync, useGroups, type Scope,
} from "../components";
import { subscribe } from "../live";
import { FileUp, Pencil, Trash2 } from "lucide-react";
import { Table } from "../table";

/** Adresele din fișierele hosts („0.0.0.0 site.com”), care nu sunt site-uri. */
const HOSTS_TOKENS = new Set(["0.0.0.0", "127.0.0.1", "::", "::1", "localhost", "localhost.localdomain", "broadcasthost"]);

/** Site-urile dintr-un text: separate prin virgulă, punct și virgulă, spații sau rânduri noi; comentariile (#, !) sunt ignorate. */
function parseSites(text: string): string[] {
  const out: string[] = [];
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/[#!].*$/, "").trim();
    if (line) out.push(...line.split(/[\s,;]+/).filter((t) => t && !HOSTS_TOKENS.has(t.toLowerCase())));
  }
  return out;
}

interface BulkResult { created: number; skipped: { value: string; reason: string }[] }

const PLACEHOLDERS: Record<RuleType, string> = {
  BlockDomain: "ex. facebook.com",
  BlockIp: "ex. 203.0.113.7, 198.51.100.0/24 sau 10.0.0.1-10.0.0.50",
  BlockPort: "ex. 3389 sau 6881-6889",
  BlockApp: "ex. C:\\Program Files\\App\\app.exe",
  Isolate: "",
  BlockCountry: "ex. RU (cod ISO de 2 litere)",
  BlockCategory: "",
  AllowDomain: "ex. linkedin.com",
  BlockLaunch: "alege din listă sau scrie ex. anydesk.exe",
  BlockAppRun: "ex. C:\\Program Files\\App\\ sau C:\\Users\\Public\\joc.exe",
  BlockExecFolder: "ex. %USERPROFILE%\\Downloads\\, %TEMP%\\, D:\\Primite\\, removable sau network",
};

const HELP: Record<RuleType, string> = {
  BlockDomain: "Blochează site-ul și subdomeniile lui (prin hosts + DNS). DoH/DoT sunt blocate automat în browsere.",
  BlockIp: "Blochează traficul cu un IP, o rețea CIDR sau un interval.",
  BlockPort: "Ieșire = port de destinație (ex. 25 SMTP). Intrare = port local deschis pe stație (ex. 3389 RDP).",
  BlockApp: "Aplicația nu mai poate accesa rețeaua deloc (calea completă a executabilului).",
  Isolate: "Stația pierde accesul la rețea, cu excepția serverului NetGuard, DNS și DHCP. Folosit la incidente.",
  BlockCountry: "Blochează toate rețelele IP ale țării (din baza GeoIP a serverului), IPv4 și IPv6. Se actualizează lunar.",
  BlockCategory: "Blochează o categorie întreagă de site-uri (liste publice actualizate zilnic) prin filtrul DNS local al agentului, inclusiv subdomeniile.",
  BlockExecFolder: "Nimic nu poate rula din dosar: programe (.exe, .scr, .com), instalatoare (.msi) și scripturi (.ps1, .bat, .cmd, .vbs, .js, .hta, .py, .jar…). Windows refuză pornirea (Software Restriction Policies), iar agentul oprește și ce ajunge totuși să pornească. „removable” = stick-uri USB, CD/DVD, ISO; „network” = partajări de rețea. Necesită agentul 0.9.0.",
  BlockAppRun: "Aplicația (executabilul sau toate programele din dosar) e oprită imediat ce pornește, iar utilizatorul primește un mesaj. Spre deosebire de blocarea după nume, nu afectează alte programe cu același nume de fișier. Necesită agentul 0.6.0.",
  BlockLaunch: "Programul nu mai poate fi pornit de utilizatori (mesaj de blocare, încercarea apare în Procese). Serviciile Windows și instalările rulate de sistem nu sunt afectate. Necesită agentul 0.5.0.",
  AllowDomain: "Excepție: site-ul (și subdomeniile lui) rămâne accesibil chiar dacă e blocat de o regulă globală, de grup sau de o categorie. Ex. grupul are „Rețele sociale” blocat, dar o stație are voie pe linkedin.com.",
};

export default function Rules() {
  const { agents } = useAgents();
  const { data: rules, error, reload } = useAsync(() => api<Rule[]>("/api/rules"), []);
  const { data: launchTools } = useAsync(() => api<LaunchTool[]>("/api/launch-control/catalog"), []);
  const { data: categories } = useAsync(() => api<CategoryStatus[]>("/api/categories"), []);
  const catName = (id: string) => categories?.find((c) => c.id === id)?.name ?? id;
  const [type, setType] = useState<RuleType>("BlockDomain");
  const [value, setValue] = useState("");
  const { groups } = useGroups();
  const [scope, setScope] = useState<Scope>("all");
  const [filter, setFilter] = useState<Scope | "">("");
  const [direction, setDirection] = useState<Direction>("Outbound");
  const [protocol, setProtocol] = useState<Protocol>("Any");
  const [description, setDescription] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [scheduled, setScheduled] = useState(false);
  const [days, setDays] = useState<number[]>([1, 2, 3, 4, 5]);
  const [start, setStart] = useState("09:00");
  const [end, setEnd] = useState("18:00");
  const [blockResources, setBlockResources] = useState(false);
  const { canOperate } = useMe();
  /** Regula editată (null = formularul creează o regulă nouă). */
  const [editing, setEditing] = useState<Rule | null>(null);
  const formRef = useRef<HTMLFormElement>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const [bulkResult, setBulkResult] = useState<BulkResult | null>(null);
  const [busy, setBusy] = useState(false);
  /** Lista de site-uri (mai multe deodată) e disponibilă la blocarea site-urilor și la excepții, nu la editare. */
  const multi = !editing && (type === "BlockDomain" || type === "AllowDomain");
  const sites = multi ? parseSites(value) : [];

  const importFile = (f: File | undefined) => {
    if (!f) return;
    if (f.size > 5_000_000) { setFormError("Fișierul e prea mare (max. 5 MB)."); return; }
    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result ?? "");
      setValue((v) => (v.trim() ? v.trimEnd() + "\n" : "") + text.trim());
      setFormError(null);
    };
    reader.readAsText(f);
  };

  useEffect(() => subscribe({ rules: reload }), [reload]);

  const resetForm = () => {
    setEditing(null);
    setType("BlockDomain");
    setValue("");
    setScope("all");
    setDirection("Outbound");
    setProtocol("Any");
    setDescription("");
    setScheduled(false);
    setDays([1, 2, 3, 4, 5]);
    setStart("09:00");
    setEnd("18:00");
    setBlockResources(false);
    setFormError(null);
  };

  /** Încarcă regula în formular pentru editare. */
  const edit = (r: Rule) => {
    setEditing(r);
    setType(r.type);
    setValue(r.type === "Isolate" ? "" : r.value);
    setScope(r.agentId ? `a:${r.agentId}` : r.groupId != null ? `g:${r.groupId}` : "all");
    setDirection(r.direction);
    setProtocol(r.protocol);
    setDescription(r.description ?? "");
    setScheduled(!!r.scheduleDays);
    setDays(r.scheduleDays ? r.scheduleDays.split(",").map(Number) : [1, 2, 3, 4, 5]);
    setStart(r.scheduleStart ?? "09:00");
    setEnd(r.scheduleEnd ?? "18:00");
    setBlockResources(!!r.blockResources);
    setFormError(null);
    formRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  const create = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError(null);
    setBulkResult(null);
    const schedule = scheduled && type !== "Isolate" && type !== "AllowDomain" ? { days, start, end } : null;
    if (multi && sites.length > 1) {
      setBusy(true);
      try {
        const r = await api<BulkResult>("/api/rules/bulk", "POST", {
          type, values: sites, ...scopeBody(scope), description: description || undefined, schedule,
          blockResources: type === "BlockDomain" && blockResources,
        });
        setBulkResult(r);
        if (r.created > 0) { setValue(""); setDescription(""); }
        reload();
      } catch (err) {
        setFormError((err as Error).message);
      } finally {
        setBusy(false);
      }
      return;
    }
    try {
      await api(editing ? `/api/rules/${editing.id}` : "/api/rules", editing ? "PUT" : "POST", {
        type, value: type === "Isolate" ? "isolate" : multi ? (sites[0] ?? "") : value,
        ...scopeBody(scope), direction, protocol, description: description || undefined,
        blockResources: type === "BlockDomain" && blockResources,
        schedule: scheduled && type !== "Isolate" && type !== "AllowDomain" ? { days, start, end } : null,
      });
      if (editing) resetForm();
      else {
        setValue("");
        setDescription("");
      }
      reload();
    } catch (err) {
      setFormError((err as Error).message);
    }
  };

  const toggle = async (r: Rule) => {
    await api(`/api/rules/${r.id}/enabled`, "PUT", { enabled: !r.enabled }).catch((e) => alert(e.message));
    reload();
  };

  const remove = async (r: Rule) => {
    if (!confirm(`Ștergi regula #${r.id} (${RULE_LABELS[r.type]} ${r.value})?`)) return;
    await api(`/api/rules/${r.id}`, "DELETE").catch((e) => alert(e.message));
    if (editing?.id === r.id) resetForm();
    reload();
  };

  const showDirection = type === "BlockIp" || type === "BlockPort" || type === "BlockApp" || type === "BlockCountry";

  return (
    <div>
      <h2>Politici de blocare</h2>
      {!canOperate && <p className="muted small">Rolul tău permite doar vizualizarea politicilor.</p>}
      {canOperate && <form ref={formRef} className={`card form ${editing ? "editing" : ""}`} onSubmit={create}>
        <h3>{editing ? <>Editezi regula #{editing.id} <span className="muted small">– creată de {editing.createdBy}, {fmtDateTime(editing.createdAt)}</span></> : "Regulă nouă"}</h3>
        <div className="form-grid">
          <label className="field">
            <span>Tip</span>
            <select value={type} onChange={(e) => { setType(e.target.value as RuleType); setValue(""); }}>
              {RULE_TYPES.map((t) => <option key={t} value={t}>{RULE_LABELS[t]}</option>)}
            </select>
          </label>
          {type === "BlockCategory" && (
            <label className="field grow">
              <span>Categorie</span>
              <select required value={value} onChange={(e) => setValue(e.target.value)}>
                <option value="">— alege categoria —</option>
                {(categories ?? []).map((c) => (
                  <option key={c.id} value={c.id} disabled={c.count === 0}>
                    {c.name} ({c.count > 0 ? `${c.count.toLocaleString("ro-RO")} domenii` : "listă indisponibilă"})
                  </option>
                ))}
              </select>
            </label>
          )}
          {multi && (
            <div className="field grow sites-field">
              <span>
                Site-uri – unul sau mai multe, separate prin virgulă sau pe rânduri noi
                {sites.length > 1 && <b className="sites-count"> · {sites.length} site-uri</b>}
              </span>
              <textarea required rows={sites.length > 1 || value.includes("\n") ? 6 : 2} value={value}
                onChange={(e) => setValue(e.target.value)}
                placeholder={type === "AllowDomain" ? "ex. linkedin.com, office.com" : "ex. facebook.com, tiktok.com, instagram.com"} />
              <div className="sites-tools">
                <button type="button" onClick={() => fileRef.current?.click()}><FileUp size={14} /> Importă din fișier .txt</button>
                <span className="muted small">un site pe rând; sunt acceptate și fișierele hosts („0.0.0.0 site.com”) și comentariile cu #</span>
                {value && <button type="button" className="link" onClick={() => { setValue(""); setBulkResult(null); }}>golește lista</button>}
                <input ref={fileRef} type="file" accept=".txt,.csv,.list,text/plain" hidden
                  onChange={(e) => { importFile(e.target.files?.[0]); e.target.value = ""; }} />
              </div>
            </div>
          )}
          {!multi && type !== "Isolate" && type !== "BlockCategory" && (
            <label className="field grow">
              <span>Valoare{type === "BlockCountry" && value.length === 2 ? ` – ${countryName(value)}` : ""}</span>
              <input required value={value} onChange={(e) => setValue(e.target.value)} placeholder={PLACEHOLDERS[type]}
                maxLength={type === "BlockCountry" ? 2 : undefined} list={type === "BlockLaunch" ? "launch-tools" : undefined} />
              {type === "BlockLaunch" && (
                <datalist id="launch-tools">
                  {(launchTools ?? []).map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
                </datalist>
              )}
            </label>
          )}
          <label className="field">
            <span>Se aplică pe</span>
            <ScopeSelect value={type === "Isolate" && scope === "all" ? "" : scope} onChange={setScope}
              agents={agents} groups={groups} allowAll={type !== "Isolate"} />
          </label>
          {showDirection && (
            <label className="field">
              <span>Direcție</span>
              <select value={direction} onChange={(e) => setDirection(e.target.value as Direction)}>
                <option value="Outbound">Ieșire</option>
                <option value="Inbound">Intrare</option>
                <option value="Both">Ambele</option>
              </select>
            </label>
          )}
          {type === "BlockPort" && (
            <label className="field">
              <span>Protocol</span>
              <select value={protocol} onChange={(e) => setProtocol(e.target.value as Protocol)}>
                <option value="Any">TCP + UDP</option>
                <option value="Tcp">TCP</option>
                <option value="Udp">UDP</option>
              </select>
            </label>
          )}
          <label className="field grow">
            <span>Motiv / descriere</span>
            <input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={500} />
          </label>
        </div>
        {type === "BlockDomain" && (
          <div className="block-mode">
            <label className={`option ${!blockResources ? "selected-ok" : ""}`}>
              <input type="radio" name="bmode" checked={!blockResources} onChange={() => setBlockResources(false)} />
              <span><b>Doar pagina</b> (recomandat) – utilizatorul nu poate deschide site-ul, dar resursele lui folosite de
                alte site-uri (scripturi, imagini, butoane „Like”, hărți, plăți, API-uri) funcționează în continuare.</span>
            </label>
            <label className={`option ${blockResources ? "selected" : ""}`}>
              <input type="radio" name="bmode" checked={blockResources} onChange={() => setBlockResources(true)} />
              <span><b>Blocare totală</b> – și resursele încărcate de alte site-uri (pentru domenii de tracking sau periculoase).
                Pot apărea elemente lipsă pe alte site-uri.</span>
            </label>
          </div>
        )}
        {type !== "Isolate" && type !== "AllowDomain" && (
          <div className="schedule">
            <label className="check">
              <input type="checkbox" checked={scheduled} onChange={(e) => setScheduled(e.target.checked)} />
              Activă doar într-un interval orar (ex. social media blocată în programul de lucru)
            </label>
            {scheduled && (
              <div className="form-grid" style={{ marginTop: 8 }}>
                <div className="field">
                  <span>Zile</span>
                  <div className="seg">
                    {DAY_LABELS.map((d, i) => (
                      <button type="button" key={d} className={days.includes(i + 1) ? "active" : ""}
                        onClick={() => setDays(days.includes(i + 1) ? days.filter((x) => x !== i + 1) : [...days, i + 1].sort())}>
                        {d}
                      </button>
                    ))}
                  </div>
                </div>
                <label className="field"><span>De la</span>
                  <input type="time" value={start} onChange={(e) => setStart(e.target.value)} required /></label>
                <label className="field"><span>Până la</span>
                  <input type="time" value={end} onChange={(e) => setEnd(e.target.value)} required /></label>
              </div>
            )}
            {scheduled && <p className="muted small">Ora locală a stației. Intervalul poate trece de miezul nopții (ex. 22:00–06:00).</p>}
          </div>
        )}
        <p className="muted small">{HELP[type]}</p>
        <ErrorBox error={formError} />
        {bulkResult && (
          <div className={bulkResult.created > 0 ? "banner-ok" : "error"}>
            {bulkResult.created > 0 ? `Adăugate ${bulkResult.created} reguli.` : "Nicio regulă nouă."}
            {bulkResult.skipped.length > 0 && <> {bulkResult.skipped.length} ignorate:
              <ul className="skipped">
                {bulkResult.skipped.slice(0, 15).map((x, i) => <li key={i}><span className="mono">{x.value}</span> – {x.reason}</li>)}
                {bulkResult.skipped.length > 15 && <li>… și încă {bulkResult.skipped.length - 15}</li>}
              </ul>
            </>}
          </div>
        )}
        <div className="actions">
          <button type="submit" disabled={busy} className={editing || type === "AllowDomain" ? "primary" : "primary danger"}>
            {busy ? "Se adaugă…" : editing ? "Salvează modificările"
              : multi && sites.length > 1 ? (type === "AllowDomain" ? `Adaugă ${sites.length} excepții` : `Blochează ${sites.length} site-uri`)
              : type === "AllowDomain" ? "Adaugă excepția" : "Adaugă regula"}
          </button>
          {editing && <button type="button" onClick={resetForm}>Anulează editarea</button>}
        </div>
      </form>}

      <ErrorBox error={error} />
      {rules && rules.length > 0 && (
        <div className="toolbar">
          <label className="field inline">
            <span>Afișează</span>
            <select value={filter} onChange={(e) => setFilter(e.target.value)}>
              <option value="">Toate regulile ({rules.length})</option>
              <option value="all">🌐 Doar regulile globale</option>
              {groups.length > 0 && (
                <optgroup label="Grup">
                  {groups.map((g) => <option key={g.id} value={`g:${g.id}`}>▣ {g.name}</option>)}
                </optgroup>
              )}
              {agents.length > 0 && (
                <optgroup label="Stație (doar regulile ei individuale)">
                  {agents.map((a) => <option key={a.id} value={`a:${a.id}`}>🖥 {a.hostname}</option>)}
                </optgroup>
              )}
            </select>
          </label>
        </div>
      )}
      {rules && rules.length === 0 && <Empty>Nicio regulă definită. Tot traficul este permis (și monitorizat).</Empty>}
      {rules && rules.length > 0 && (
        <div className="table-wrap">
          <Table>
            <thead>
              <tr><th>#</th><th>Tip</th><th>Valoare</th><th>Direcție</th><th>Se aplică pe</th><th>Descriere</th><th>Creată</th><th>Stare</th><th /></tr>
            </thead>
            <tbody>
              {rules.filter((r) => matchesFilter(r, filter)).map((r) => (
                <tr key={r.id} className={[r.enabled ? "" : "closed", r.type === "AllowDomain" ? "allow-row" : "", editing?.id === r.id ? "editing-row" : ""].join(" ").trim() || undefined}>
                  <td>{r.id}</td>
                  <td>{RULE_LABELS[r.type]}</td>
                  <td className="mono">
                    {r.type === "BlockLaunch" ? (launchTools?.find((t) => t.id === r.value)?.name ?? r.value) : r.type === "BlockCategory" ? catName(r.value) : r.type === "BlockCountry" ? `${r.value} – ${countryName(r.value)}` : r.value}
                    {r.type === "BlockPort" && r.protocol !== "Any" ? ` /${r.protocol.toUpperCase()}` : ""}
                    {fmtSchedule(r) && <div className="badge sched" title="Activă doar în acest interval">🕘 {fmtSchedule(r)}</div>}
                    {r.type === "BlockDomain" && (r.blockResources
                      ? <div className="badge mode-full" title="Blocate și resursele folosite de alte site-uri">blocare totală</div>
                      : <div className="badge mode-page" title="Resursele folosite de alte site-uri funcționează">doar pagina</div>)}
                  </td>
                  <td>{DIR_LABELS[r.direction]}</td>
                  <td><RuleScope rule={r} agents={agents} groups={groups} /></td>
                  <td className="small">{r.description}</td>
                  <td className="small">{r.createdBy}<br /><span className="muted">{fmtDateTime(r.createdAt)}</span></td>
                  <td>
                    <button className={r.enabled ? "badge good" : "badge"} onClick={() => toggle(r)} title="Comută" disabled={!canOperate}>
                      {r.enabled ? "activă" : "inactivă"}
                    </button>
                  </td>
                  <td className="row-actions">
                    {canOperate && <>
                      <button className="btn-icon" onClick={() => edit(r)} title="Editează"><Pencil size={14} /></button>
                      <button className="btn-icon" onClick={() => remove(r)} title="Șterge"><Trash2 size={14} /></button>
                    </>}
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      )}
    </div>
  );
}

function matchesFilter(r: Rule, filter: string) {
  if (!filter) return true;
  if (filter === "all") return !r.agentId && r.groupId == null;
  if (filter.startsWith("g:")) return r.groupId === Number(filter.slice(2));
  return r.agentId === filter.slice(2);
}

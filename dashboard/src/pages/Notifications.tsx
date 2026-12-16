import { useEffect, useState } from "react";
import { BellRing, Pencil, Plus, Send, Trash2 } from "lucide-react";
import {
  ago, ALERT_TYPE_LABELS, api, fmtDateTime, SEVERITY_LABELS,
  type Alert, type NotificationLogEntry, type NotificationRule, type NotificationRulesInfo, type NotifyChannel, type Severity,
} from "../api";
import { useMe } from "../auth";
import { Empty, ErrorBox, ScopeSelect, SeverityBadge, useAgents, useAsync, useGroups } from "../components";
import { Table } from "../table";

const SEVERITIES: Severity[] = ["Low", "Medium", "High", "Critical"];
const CHANNEL_ICONS: Record<NotifyChannel, string> = {
  telegram: "✈", email: "✉", teams: "💬", slack: "💬", webhook: "🔗", syslog: "🛰",
};

export const typeLabel = (t: string | null) => (t ? ALERT_TYPE_LABELS[t] ?? t : "Orice tip de alertă");

/** Valorile din formularul regulii; o regulă nouă din alertă pornește cu tipul, stația și severitatea ei. */
export type RuleDraft = {
  id?: number; name: string; enabled: boolean; alertType: string; minSeverity: Severity; scope: string;
  contains: string; channels: NotifyChannel[]; onRepeat: boolean; cooldownMinutes: number; sourceAlertId?: number;
  /** Notificare la pornirea unui program (din „Procese și terminale”). */
  launchTool?: string | null;
};

export function draftFromAlert(a: Alert): RuleDraft {
  return {
    name: `${typeLabel(a.type)}${a.hostname ? " – " + a.hostname : ""}`.slice(0, 100),
    enabled: true, alertType: a.type, minSeverity: "Low", scope: a.agentId ? `a:${a.agentId}` : "all",
    contains: "", channels: ["telegram"], onRepeat: true, cooldownMinutes: 60, sourceAlertId: a.id,
  };
}

const emptyDraft = (): RuleDraft => ({
  name: "", enabled: true, alertType: "", minSeverity: "Low", scope: "all", contains: "",
  channels: ["telegram"], onRepeat: true, cooldownMinutes: 60,
});

function draftFromRule(r: NotificationRule): RuleDraft {
  return {
    id: r.id, name: r.name, enabled: r.enabled, alertType: r.alertType ?? "", minSeverity: r.minSeverity,
    scope: r.agentId ? `a:${r.agentId}` : r.groupId ? `g:${r.groupId}` : "all",
    contains: r.contains ?? "", channels: r.channels, onRepeat: r.onRepeat, cooldownMinutes: r.cooldownMinutes, launchTool: r.launchTool,
  };
}

function body(d: RuleDraft) {
  return {
    name: d.name, enabled: d.enabled, alertType: d.alertType || null, minSeverity: d.minSeverity,
    agentId: d.scope.startsWith("a:") ? d.scope.slice(2) : null,
    groupId: d.scope.startsWith("g:") ? Number(d.scope.slice(2)) : null,
    contains: d.contains || null, channels: d.channels, onRepeat: d.onRepeat, cooldownMinutes: d.cooldownMinutes,
    sourceAlertId: d.sourceAlertId ?? null, launchTool: d.launchTool ?? null,
  };
}

const cooldownLabel = (m: number) => m === 0 ? "fără pauză" : m < 60 ? `${m} min` : m < 1440 ? `${m / 60} h` : `${m / 1440} zile`;

export default function Notifications() {
  const { isAdmin } = useMe();
  const { data, error, reload } = useAsync(() => api<NotificationRulesInfo>("/api/notification-rules"), []);
  const history = useAsync(() => api<NotificationLogEntry[]>("/api/notifications/history"), []);
  const [edit, setEdit] = useState<RuleDraft | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [tests, setTests] = useState<Record<number, string>>({});

  if (!isAdmin) return <div><h2>Notificări active</h2><p className="muted">Doar administratorii pot administra notificările.</p></div>;

  const toggle = async (r: NotificationRule, enabled: boolean) => {
    setErr(null);
    try { await api(`/api/notification-rules/${r.id}`, "PUT", body({ ...draftFromRule(r), enabled })); reload(); }
    catch (e) { setErr((e as Error).message); }
  };
  const remove = async (r: NotificationRule) => {
    if (!confirm(`Ștergi notificarea „${r.name}”?`)) return;
    setErr(null);
    try { await api(`/api/notification-rules/${r.id}`, "DELETE"); reload(); }
    catch (e) { setErr((e as Error).message); }
  };
  const test = async (r: NotificationRule) => {
    setTests({ ...tests, [r.id]: "se trimite…" });
    try {
      const res = await api<{ sample: string | null; results: { channel: string; ok: boolean; error: string | null }[] }>(`/api/notification-rules/${r.id}/test`, "POST");
      const txt = res.results.map((x) => `${x.channel}: ${x.ok ? "trimis ✓" : x.error}`).join(" · ");
      setTests((t) => ({ ...t, [r.id]: (res.sample ? `ultima alertă potrivită – ` : "exemplu – ") + txt }));
      history.reload();
    } catch (e) { setTests((t) => ({ ...t, [r.id]: (e as Error).message })); }
  };

  const channels = data?.channels ?? [];
  const chanOn = (c: NotifyChannel) => channels.find((x) => x.id === c)?.enabled ?? false;

  return (
    <div>
      <div className="page-head">
        <h2><BellRing size={20} /> Notificări active</h2>
        <button className="primary" onClick={() => setEdit(emptyDraft())}><Plus size={15} /> Notificare nouă</button>
      </div>
      <p className="muted small">
        Primești un mesaj (Telegram, e-mail, Teams…) când apare o alertă care se potrivește – și, dacă vrei, de fiecare dată când
        aceeași alertă se repetă. Poți crea o notificare direct dintr-o alertă: <a href="#/alerts">Alerte</a> → deschide alerta → „🔔 Anunță-mă”.
      </p>

      <div className="card">
        <h3>Canale</h3>
        <div className="chip-filter">
          {channels.map((c) => (
            <a key={c.id} href="#/integrations" className={`chan-chip ${c.enabled ? "on" : "off"}`}
              title={c.enabled ? (c.rulesOnly ? "Primește doar notificările de mai jos" : `Primește toate alertele ≥ ${SEVERITY_LABELS[c.minSeverity]} + notificările de mai jos`) : "Neconfigurat – configurează în Integrări"}>
              {CHANNEL_ICONS[c.id]} {c.label} · {c.enabled ? (c.rulesOnly ? "doar notificări active" : `toate ≥ ${SEVERITY_LABELS[c.minSeverity]}`) : "neconfigurat"}
            </a>
          ))}
        </div>
      </div>

      <ErrorBox error={error ?? err} />
      {data && data.rules.length === 0 && (
        <Empty>Nicio notificare activă. Creează una aici sau dintr-o alertă din pagina Alerte.</Empty>
      )}
      {data && data.rules.length > 0 && (
        <div className="table-wrap">
          <Table className="notif-table">
            <thead>
              <tr><th>Activă</th><th>Notificare</th><th>Când</th><th>Unde</th><th>Canale</th><th>Repetări</th><th>Trimise</th><th /></tr>
            </thead>
            <tbody>
              {data.rules.map((r) => (
                <tr key={r.id} className={r.enabled ? "" : "closed"}>
                  <td>
                    <label className={`switch ${r.enabled ? "on" : "off"}`}>
                      <input type="checkbox" checked={r.enabled} onChange={(e) => toggle(r, e.target.checked)} />
                      <span className="track"><span className="thumb" /></span>
                    </label>
                  </td>
                  <td className="wrap">
                    <b>{r.name}</b>
                    {tests[r.id] && <div className="small muted">{tests[r.id]}</div>}
                  </td>
                  <td className="small wrap">
                    {r.launchTool ? <>Pornire: <b>{r.launchToolName ?? r.launchTool}</b> (și încercările blocate)</> : typeLabel(r.alertType)}
                    {r.minSeverity !== "Low" && <> · ≥ {SEVERITY_LABELS[r.minSeverity]}</>}
                    {r.contains && <> · conține „<span className="mono">{r.contains}</span>”</>}
                  </td>
                  <td className="small">{r.hostname ? `🖥 ${r.hostname}` : r.groupName ? `▣ ${r.groupName}` : "🌐 Toate stațiile"}</td>
                  <td className="small">
                    {r.channels.map((c) => (
                      <span key={c} className={`badge ${chanOn(c) ? "" : "bad"}`} title={chanOn(c) ? "" : "Canal neconfigurat în Integrări – nu se trimite"}>
                        {CHANNEL_ICONS[c]} {channels.find((x) => x.id === c)?.label ?? c}
                      </span>
                    ))}
                  </td>
                  <td className="small">{r.onRepeat ? `da, la ${cooldownLabel(r.cooldownMinutes)}` : "doar prima dată"}</td>
                  <td className="small" title={r.lastFiredAt ? fmtDateTime(r.lastFiredAt) : undefined}>
                    {r.fireCount > 0 ? <>{r.fireCount} · {ago(r.lastFiredAt!)}</> : <span className="muted">încă niciuna</span>}
                  </td>
                  <td className="nowrap">
                    <button className="btn-icon" title="Trimite un test acum" onClick={() => test(r)}><Send size={14} /></button>
                    <button className="btn-icon" title="Editează" onClick={() => setEdit(draftFromRule(r))}><Pencil size={14} /></button>
                    <button className="btn-icon danger" title="Șterge" onClick={() => remove(r)}><Trash2 size={14} /></button>
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      )}

      <div className="card" style={{ marginTop: 16 }}>
        <h3>Istoric trimiteri <button className="small" onClick={history.reload}>↻</button></h3>
        <ErrorBox error={history.error} />
        {history.data && history.data.length === 0 && <p className="muted small">Nicio notificare trimisă de la pornirea serverului.</p>}
        {history.data && history.data.length > 0 && (
          <div className="table-wrap">
            <Table className="notif-table">
              <thead><tr><th>Ora</th><th>Canal</th><th>Stație</th><th>Alertă</th><th>Notificare</th><th>Rezultat</th></tr></thead>
              <tbody>
                {history.data.slice(0, 100).map((h, i) => (
                  <tr key={i}>
                    <td className="small" title={fmtDateTime(h.time)}>{ago(h.time)}</td>
                    <td className="small">{CHANNEL_ICONS[h.channel]} {channels.find((x) => x.id === h.channel)?.label ?? h.channel}</td>
                    <td className="small">{h.hostname}</td>
                    <td className="wrap small">{h.title}</td>
                    <td className="small">{h.rule ?? <span className="muted">generală</span>}{h.repeat && " · repetare"}</td>
                    <td className="small">{h.ok ? <span className="badge good">trimis</span> : <span className="badge bad" title={h.error ?? ""}>{h.error}</span>}</td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </div>
        )}
        <p className="muted small">
          Ultimele 300 de trimiteri, păstrate în memorie până la repornirea serverului. Fiecare notificare trimite cel mult {data?.maxPerHour ?? 30} mesaje pe oră.
        </p>
      </div>

      {edit && <RuleDialog draft={edit} channels={channels} onClose={(saved) => { setEdit(null); if (saved) reload(); }} />}
    </div>
  );
}

/** Formularul unei notificări (nouă sau existentă), cu numărul de alerte din ultimele 30 de zile care s-ar fi potrivit. */
export function RuleDialog({ draft, channels, onClose, alert }: {
  draft: RuleDraft; channels?: NotificationRulesInfo["channels"]; onClose: (saved: boolean) => void; alert?: Alert;
}) {
  const { agents } = useAgents();
  const { groups } = useGroups();
  const [d, setD] = useState<RuleDraft>(draft);
  const [error, setError] = useState<string | null>(null);
  const [preview, setPreview] = useState<{ total: number; recent: { id: number; hostname: string; title: string; severity: Severity; lastSeen: string }[] } | null>(null);
  const types = useAsync(() => api<{ type: string; count: number }[]>("/api/alert-types"), []);
  const info = useAsync(() => channels ? Promise.resolve({ channels } as NotificationRulesInfo) : api<NotificationRulesInfo>("/api/notification-rules"), []);
  const chans = info.data?.channels ?? [];
  const set = <K extends keyof RuleDraft>(k: K, v: RuleDraft[K]) => setD((x) => ({ ...x, [k]: v }));

  const key = JSON.stringify(body({ ...d, name: "x", channels: [] }));
  useEffect(() => {
    const t = setTimeout(() => {
      api<typeof preview>("/api/notification-rules/preview", "POST", { ...body(d), name: "preview", channels: ["telegram"] })
        .then(setPreview).catch(() => setPreview(null));
    }, 300);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      if (d.id) await api(`/api/notification-rules/${d.id}`, "PUT", body(d));
      else await api("/api/notification-rules", "POST", body(d));
      onClose(true);
    } catch (err) { setError((err as Error).message); }
  };

  const knownTypes = new Set([...Object.keys(ALERT_TYPE_LABELS), ...(types.data ?? []).map((t) => t.type)]);
  knownTypes.delete("test");
  const counts = Object.fromEntries((types.data ?? []).map((t) => [t.type, t.count]));
  const toggleChan = (c: NotifyChannel) => set("channels", d.channels.includes(c) ? d.channels.filter((x) => x !== c) : [...d.channels, c]);

  return (
    <div className="modal-backdrop" onClick={() => onClose(false)}>
      <form className="modal wide" onClick={(e) => e.stopPropagation()} onSubmit={save}>
        <h3><BellRing size={16} /> {d.id ? "Editează notificarea" : "Notificare nouă"}</h3>
        {alert && (
          <p className="small">
            Din alerta <SeverityBadge s={alert.severity} /> <b>{alert.title}</b> ({alert.hostname}).
            Vei fi anunțat când apare din nou o alertă de acest tip.
          </p>
        )}
        <div className="form-grid">
          <label className="field grow"><span>Nume</span>
            <input required maxLength={100} value={d.name} onChange={(e) => set("name", e.target.value)} placeholder="ex. Site periculos pe orice stație" /></label>
          <label className="field"><span>Tipul alertei</span>
            <select value={d.alertType} onChange={(e) => set("alertType", e.target.value)} disabled={!!d.launchTool}
              title={d.launchTool ? "Notificare la pornirea unui program (din Procese și terminale)" : undefined}>
              <option value="">Orice tip de alertă</option>
              {[...knownTypes].sort((a, b) => typeLabel(a).localeCompare(typeLabel(b))).map((t) => (
                <option key={t} value={t}>{typeLabel(t)}{counts[t] ? ` (${counts[t]})` : ""}</option>
              ))}
            </select></label>
          <label className="field"><span>Severitate minimă</span>
            <select value={d.minSeverity} onChange={(e) => set("minSeverity", e.target.value as Severity)}>
              {SEVERITIES.map((s) => <option key={s} value={s}>{s === "Low" ? "Oricare" : SEVERITY_LABELS[s] + " sau mai mare"}</option>)}
            </select></label>
          <label className="field"><span>Stații</span>
            <ScopeSelect value={d.scope} onChange={(v) => set("scope", v)} agents={agents} groups={groups} /></label>
          <label className="field grow"><span>Conține textul (opțional)</span>
            <input maxLength={200} value={d.contains} onChange={(e) => set("contains", e.target.value)}
              placeholder="ex. un domeniu, un IP sau chrome.exe – caută în titlu, detalii, proces, IP" /></label>
        </div>

        <div className="field"><span>Trimite pe</span>
          <div className="chip-filter">
            {chans.map((c) => (
              <button type="button" key={c.id} className={d.channels.includes(c.id) ? "active" : ""} onClick={() => toggleChan(c.id)}
                title={c.enabled ? "" : "Canal neconfigurat – configurează-l în Integrări"}>
                {CHANNEL_ICONS[c.id]} {c.label}{!c.enabled && <span className="muted"> (neconfigurat)</span>}
              </button>
            ))}
          </div>
        </div>

        <div className="form-grid">
          <label className="check" style={{ alignSelf: "end" }}>
            <input type="checkbox" checked={d.onRepeat} onChange={(e) => set("onRepeat", e.target.checked)} />
            anunță și când aceeași alertă se repetă
          </label>
          {d.onRepeat && (
            <label className="field"><span>Cel mult o dată la</span>
              <select value={d.cooldownMinutes} onChange={(e) => set("cooldownMinutes", Number(e.target.value))}>
                {[0, 5, 15, 60, 240, 1440].map((m) => <option key={m} value={m}>{cooldownLabel(m)}</option>)}
              </select></label>
          )}
          <label className="check" style={{ alignSelf: "end" }}>
            <input type="checkbox" checked={d.enabled} onChange={(e) => set("enabled", e.target.checked)} /> activă
          </label>
        </div>

        {preview && (
          <div className="small preview-box">
            {preview.total === 0
              ? <span className="muted">Nicio alertă din ultimele 30 de zile nu se potrivește (regula va funcționa pentru alertele viitoare).</span>
              : <>
                  <b>{preview.total}</b> alerte din ultimele 30 de zile s-ar fi potrivit. Cele mai recente:
                  <ul>{preview.recent.map((a) => <li key={a.id}><SeverityBadge s={a.severity} /> {a.hostname} · {a.title} <span className="muted">· {ago(a.lastSeen)}</span></li>)}</ul>
                </>}
          </div>
        )}
        <ErrorBox error={error} />
        <div className="modal-actions">
          <button type="button" onClick={() => onClose(false)}>Anulează</button>
          <button type="submit" className="primary">{d.id ? "Salvează" : "Creează notificarea"}</button>
        </div>
      </form>
    </div>
  );
}

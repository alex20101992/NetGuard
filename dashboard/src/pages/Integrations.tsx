import { useEffect, useState } from "react";
import {
  api, countryName, fmtBytes, fmtDateTime, SEVERITY_LABELS,
  type ChannelBase, type GeoInfo, type NotificationSettings, type Severity, type TlsInfo,
} from "../api";
import { useMe } from "../auth";
import { ErrorBox, useAsync } from "../components";
import { Table } from "../table";

const SEVERITIES: Severity[] = ["Low", "Medium", "High", "Critical"];
const MASK = "********";

// ───────────────────────── Notificări & SIEM ─────────────────────────

function SeveritySelect({ value, onChange }: { value: Severity; onChange: (s: Severity) => void }) {
  return (
    <label className="field">
      <span>Severitate minimă</span>
      <select value={value} onChange={(e) => onChange(e.target.value as Severity)}>
        {SEVERITIES.map((s) => <option key={s} value={s}>{SEVERITY_LABELS[s]}</option>)}
      </select>
    </label>
  );
}

function Channel<T extends ChannelBase>({ title, name, value, onChange, children, canTest, onSave }: {
  title: string; name: string; value: T; onChange: (v: T) => void; children: React.ReactNode; canTest: boolean;
  /** Salvează setările (modificări nesalvate); întoarce eroarea sau null. */
  onSave: () => Promise<string | null>;
}) {
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null);
  const test = async () => {
    if (!canTest) {
      setResult({ ok: true, text: "se salvează…" });
      const err = await onSave();
      if (err) { setResult({ ok: false, text: "nesalvat: " + err }); return; }
    }
    setResult({ ok: true, text: "se trimite…" });
    try {
      const r = await api<{ ok: boolean; error?: string }>(`/api/notifications/test/${name}`, "POST");
      setResult({ ok: r.ok, text: r.ok ? "trimis ✓" : r.error ?? "eroare" });
    } catch (e) {
      setResult({ ok: false, text: (e as Error).message });
    }
  };
  return (
    <div className={`channel ${value.enabled ? "on" : ""}`}>
      <h4>
        <label className="check">
          <input type="checkbox" checked={value.enabled} onChange={(e) => onChange({ ...value, enabled: e.target.checked })} />
          {title}
        </label>
        {value.enabled && <button type="button" className={`small ${canTest ? "" : "primary"}`} onClick={test}>{canTest ? "Trimite un test" : "Salvează și trimite un test"}</button>}
        {result && <span className={`result ${result.ok ? "good" : "bad"}`}>{result.text}</span>}
      </h4>
      {value.enabled && (
        <div className="form-grid">
          {children}
          {!value.rulesOnly && <SeveritySelect value={value.minSeverity} onChange={(s) => onChange({ ...value, minSeverity: s })} />}
          <label className="check" style={{ alignSelf: "end" }} title="Canalul nu mai primește automat toate alertele de la severitatea minimă, ci doar pe cele alese în pagina Notificări active">
            <input type="checkbox" checked={value.rulesOnly} onChange={(e) => onChange({ ...value, rulesOnly: e.target.checked })} />
            doar alertele din <a href="#/notifications">Notificări active</a>
          </label>
        </div>
      )}
    </div>
  );
}

/** Telegram: găsește chat-urile care au scris botului (după /start sau după ce botul a fost adăugat într-un grup). */
function TelegramChats({ token, onPick }: { token: string; onPick: (id: string) => void }) {
  const [chats, setChats] = useState<{ id: string; type: string; name: string }[] | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const detect = async () => {
    setBusy(true); setErr(null); setChats(null);
    try { setChats(await api("/api/notifications/telegram/chats", "POST", { botToken: token })); }
    catch (e) { setErr((e as Error).message); setChats(null); }
    setBusy(false);
  };
  const typeLabel = (t: string) => t === "private" ? "persoană" : t === "channel" ? "canal" : t === "group" || t === "supergroup" ? "grup" : t;
  return (
    <div className="tg-help grow">
      <ol className="small muted">
        <li>În Telegram, deschide <b>@BotFather</b>, trimite <code>/newbot</code> și copiază tokenul primit mai sus.</li>
        <li>Deschide botul tău și apasă <b>Start</b> (sau adaugă botul în grupul echipei și scrie un mesaj acolo).</li>
        <li>Apasă butonul de mai jos și alege chat-ul. Apoi salvează și trimite un test.</li>
      </ol>
      <button type="button" className="small" onClick={detect} disabled={busy || !token}>{busy ? "Se caută…" : "Detectează chat-urile"}</button>
      {err && <span className="result bad">{err}</span>}
      {chats && chats.length === 0 && (
        <span className="muted small"> Tokenul e valid, dar botul nu a primit mesaje recente. Deschide în Telegram <b>botul tău</b> (nu @BotFather),
          apasă Start sau scrie-i orice, apoi încearcă din nou. Dacă știi deja id-ul chat-ului (ex. de la @userinfobot), îl poți scrie direct în câmp.</span>
      )}
      {chats && chats.length > 0 && (
        <div className="chip-filter">
          {chats.map((c) => (
            <button type="button" key={c.id} onClick={() => onPick(c.id)} title="Adaugă la destinatari">
              ＋ {c.name || c.id} <span className="muted">· {typeLabel(c.type)} · {c.id}</span>
            </button>
          ))}
        </div>
      )}
    </div>
  );
}

function Notifications() {
  const { data, error, reload } = useAsync(() => api<NotificationSettings>("/api/notifications"), []);
  const [s, setS] = useState<NotificationSettings | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  useEffect(() => { if (data) setS(data); }, [data]);

  if (error) return <ErrorBox error={error} />;
  if (!s) return <div className="muted">Se încarcă…</div>;

  /** Salvează; întoarce eroarea (afișată și sub formular) sau null. */
  const saveNow = async (): Promise<string | null> => {
    setSaveError(null);
    setSaved(false);
    try {
      setS(await api<NotificationSettings>("/api/notifications", "PUT", s));
      setSaved(true);
      reload();
      return null;
    } catch (err) {
      const msg = (err as Error).message;
      setSaveError(msg);
      return msg;
    }
  };
  const save = async (e: React.FormEvent) => { e.preventDefault(); await saveNow(); };
  const dirty = JSON.stringify(s) !== JSON.stringify(data);
  const set = <K extends keyof NotificationSettings>(k: K) => (v: NotificationSettings[K]) => setS({ ...s, [k]: v });
  const text = (label: string, value: string, onChange: (v: string) => void, opts: { type?: string; placeholder?: string; grow?: boolean } = {}) => (
    <label className={`field ${opts.grow ? "grow" : ""}`}>
      <span>{label}</span>
      <input type={opts.type ?? "text"} value={value} placeholder={opts.placeholder}
        onFocus={(e) => { if (e.target.value === MASK) onChange(""); }}
        onChange={(e) => onChange(e.target.value)} />
    </label>
  );

  return (
    <form onSubmit={save}>
      <Channel title="✈ Telegram" name="telegram" value={s.telegram} onChange={set("telegram")} canTest={!dirty} onSave={saveNow}>
        {text("Token bot (de la @BotFather)", s.telegram.botToken, (v) => set("telegram")({ ...s.telegram, botToken: v }), { type: "password", grow: true, placeholder: "123456789:AAH…" })}
        {text("Chat-uri destinatare", s.telegram.chatIds, (v) => set("telegram")({ ...s.telegram, chatIds: v }), { grow: true, placeholder: "123456789, -1001234567890" })}
        <TelegramChats token={s.telegram.botToken} onPick={(id) => {
          const cur = s.telegram.chatIds.split(/[,;]/).map((x) => x.trim()).filter(Boolean);
          if (!cur.includes(id)) set("telegram")({ ...s.telegram, chatIds: [...cur, id].join(", ") });
        }} />
      </Channel>

      <Channel title="✉ E-mail (SMTP)" name="email" value={s.email} onChange={set("email")} canTest={!dirty} onSave={saveNow}>
        {text("Server SMTP", s.email.host, (v) => set("email")({ ...s.email, host: v }), { placeholder: "smtp.firma.ro" })}
        <label className="field"><span>Port</span>
          <input type="number" value={s.email.port} onChange={(e) => set("email")({ ...s.email, port: Number(e.target.value) })} /></label>
        <label className="field"><span>Securitate</span>
          <select value={s.email.security} onChange={(e) => set("email")({ ...s.email, security: e.target.value as "StartTls" })}>
            <option value="StartTls">STARTTLS (587)</option>
            <option value="SslOnConnect">TLS direct (465)</option>
            <option value="None">Fără (doar rețea internă)</option>
          </select></label>
        {text("Utilizator", s.email.username, (v) => set("email")({ ...s.email, username: v }))}
        {text("Parolă", s.email.password, (v) => set("email")({ ...s.email, password: v }), { type: "password" })}
        {text("Expeditor", s.email.from, (v) => set("email")({ ...s.email, from: v }), { placeholder: "netguard@firma.ro" })}
        {text("Destinatari", s.email.to, (v) => set("email")({ ...s.email, to: v }), { placeholder: "secops@firma.ro, it@firma.ro", grow: true })}
      </Channel>

      <Channel title="💬 Microsoft Teams" name="teams" value={s.teams} onChange={set("teams")} canTest={!dirty} onSave={saveNow}>
        {text("URL webhook (Workflows)", s.teams.url, (v) => set("teams")({ ...s.teams, url: v }), { grow: true, placeholder: "https://…/workflows/…" })}
      </Channel>

      <Channel title="💬 Slack" name="slack" value={s.slack} onChange={set("slack")} canTest={!dirty} onSave={saveNow}>
        {text("URL Incoming Webhook", s.slack.url, (v) => set("slack")({ ...s.slack, url: v }), { grow: true, placeholder: "https://hooks.slack.com/services/…" })}
      </Channel>

      <Channel title="🔗 Webhook generic (JSON)" name="webhook" value={s.webhook} onChange={set("webhook")} canTest={!dirty} onSave={saveNow}>
        {text("URL", s.webhook.url, (v) => set("webhook")({ ...s.webhook, url: v }), { grow: true, placeholder: "https://soar.firma.ro/hooks/netguard" })}
        {text("Cheie HMAC (opțional)", s.webhook.secret, (v) => set("webhook")({ ...s.webhook, secret: v }), { type: "password" })}
      </Channel>

      <Channel title="🛰 SIEM (syslog)" name="syslog" value={s.syslog} onChange={set("syslog")} canTest={!dirty} onSave={saveNow}>
        {text("Server SIEM", s.syslog.host, (v) => set("syslog")({ ...s.syslog, host: v }), { placeholder: "siem.firma.ro" })}
        <label className="field"><span>Port</span>
          <input type="number" value={s.syslog.port} onChange={(e) => set("syslog")({ ...s.syslog, port: Number(e.target.value) })} /></label>
        <label className="field"><span>Protocol</span>
          <select value={s.syslog.protocol} onChange={(e) => set("syslog")({ ...s.syslog, protocol: e.target.value as "udp" })}>
            <option value="udp">UDP</option><option value="tcp">TCP</option>
          </select></label>
        <label className="field"><span>Format</span>
          <select value={s.syslog.format} onChange={(e) => set("syslog")({ ...s.syslog, format: e.target.value as "cef" })}>
            <option value="cef">CEF (ArcSight, QRadar, Sentinel, Splunk)</option><option value="json">JSON</option>
          </select></label>
        <label className="check" style={{ alignSelf: "end" }}>
          <input type="checkbox" checked={s.syslog.includeAudit} onChange={(e) => set("syslog")({ ...s.syslog, includeAudit: e.target.checked })} />
          trimite și jurnalul de audit
        </label>
      </Channel>

      <ErrorBox error={saveError} />
      <button type="submit" className="primary" disabled={!dirty}>Salvează</button>
      {saved && !dirty && <span className="muted small" style={{ marginLeft: 10 }}>Salvat.</span>}
      {dirty && <span className="muted small" style={{ marginLeft: 10 }}>Salvează înainte de a trimite un test.</span>}
      <p className="muted small">
        Secretele (tokenul Telegram, parola SMTP, URL-urile Teams/Slack, cheia HMAC) sunt criptate pe server și nu mai sunt afișate după salvare.
        Webhook-ul generic trimite antetul <code>X-NetGuard-Signature: sha256=…</code> (HMAC-SHA256 al corpului).
      </p>
    </form>
  );
}

// ───────────────────────── GeoIP ─────────────────────────

function GeoIp() {
  const { isAdmin } = useMe();
  const { data, error, reload } = useAsync(() => api<GeoInfo>("/api/geoip"), []);
  const [watched, setWatched] = useState("");
  const [msg, setMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (data) setWatched(data.watched); }, [data]);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <div className="muted">Se încarcă…</div>;

  const saveWatch = async () => {
    setMsg(null);
    try { await api("/api/geoip/watch", "PUT", { countries: watched }); setMsg("Salvat."); reload(); }
    catch (e) { setMsg((e as Error).message); }
  };
  const refresh = async () => {
    setBusy(true);
    try { await api("/api/geoip/refresh", "POST"); reload(); }
    catch (e) { setMsg((e as Error).message); }
    setBusy(false);
  };

  return (
    <>
      <p>
        Bază: <b>{data.status.source}</b>{" "}
        {data.status.enabled
          ? <span className="badge good">activă</span>
          : <span className="badge bad">indisponibilă</span>}
        {data.status.updatedAt && <span className="muted small"> · actualizată {fmtDateTime(data.status.updatedAt)}</span>}
        {isAdmin && <button className="small" style={{ marginLeft: 10 }} onClick={refresh} disabled={busy}>{busy ? "Se descarcă…" : "Actualizează acum"}</button>}
      </p>
      {data.status.error && <ErrorBox error={data.status.error} />}
      <div className="form-grid">
        <label className="field grow">
          <span>Țări monitorizate (orice conexiune generează o alertă)</span>
          <input value={watched} onChange={(e) => setWatched(e.target.value.toUpperCase())} placeholder="ex. RU, CN, KP, IR" disabled={!isAdmin} />
        </label>
        {isAdmin && <button type="button" onClick={saveWatch} style={{ alignSelf: "end" }}>Salvează</button>}
      </div>
      {watched && <p className="muted small">{watched.split(/[,\s;]+/).filter(Boolean).map((c) => `${c} = ${countryName(c)}`).join(" · ")}</p>}
      {msg && <p className="small">{msg}</p>}
      {data.topCountries.length > 0 && (
        <Table>
          <thead><tr><th>Țară</th><th>Conexiuni (24h)</th><th>Date transferate</th></tr></thead>
          <tbody>
            {data.topCountries.map((c) => (
              <tr key={c.country}><td><span className="cc">{c.country}</span> {countryName(c.country)}</td><td>{c.connections}</td><td>{fmtBytes(c.bytes)}</td></tr>
            ))}
          </tbody>
        </Table>
      )}
      <p className="muted small">
        Pentru blocare pe țară: Politici → „Blocare țară”. Căutarea GeoIP se face local, pe server – nicio adresă nu e trimisă
        unui serviciu extern. {data.status.attribution}
      </p>
    </>
  );
}

// ───────────────────────── mTLS ─────────────────────────

function Tls() {
  const { data, error } = useAsync(() => api<TlsInfo>("/api/tls"), []);
  if (error) return <ErrorBox error={error} />;
  if (!data) return <div className="muted">Se încarcă…</div>;
  const url = data.agentUrl || "https://<server>:5443";
  return (
    <>
      <p>
        Endpoint agenți: <span className="mono">{data.agentUrl || "neconfigurat (NetGuard:Tls:AgentUrl)"}</span>{" "}
        {data.requireAgentCertificate
          ? <span className="badge good">certificat de client obligatoriu</span>
          : <span className="badge warnb">certificat opțional (NetGuard:Tls:RequireAgentCertificate = false)</span>}
      </p>
      <p>Stații cu certificat: <b>{data.agentsWithCertificate}</b> din {data.agents}</p>
      <p className="small">Amprenta SHA-256 a CA interne (se configurează pe agenți ca <code>ServerCaSha256</code>):</p>
      <div className="fingerprint">{data.caSha256}</div>
      <p className="muted small">{data.caSubject} · valabilă până la {fmtDateTime(data.caNotAfter)}</p>
      <p className="small">Instalare silențioasă (GPO / Intune):</p>
      <pre className="snippet">{`msiexec /i NetGuardAgent.msi /qn SERVERURL=${url} ENROLLMENTTOKEN=<token din Setări> SERVERCASHA256=${data.caSha256}`}</pre>
    </>
  );
}

export default function Integrations() {
  const { isAdmin } = useMe();
  return (
    <div>
      <h2>Integrări</h2>
      <div className="card">
        <h3>Notificări și SIEM</h3>
        {isAdmin ? <Notifications /> : <p className="muted">Doar administratorii pot vedea și modifica destinațiile notificărilor.</p>}
      </div>
      <div className="card"><h3>GeoIP – țări</h3><GeoIp /></div>
      <div className="card"><h3>Categorii de site-uri (filtru DNS)</h3>
        <p className="small">Sursele, licențele, conținutul listelor și statisticile de blocare sunt în pagina <a href="#/categories">Categorii de site-uri</a>.</p></div>
      <div className="card"><h3>mTLS – certificate pentru agenți</h3><Tls /></div>
    </div>
  );
}

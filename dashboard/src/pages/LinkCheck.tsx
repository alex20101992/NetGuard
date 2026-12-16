import { useEffect, useState } from "react";
import { Globe as Chrome, Download, ExternalLink, KeyRound, Link2, ShieldAlert, ShieldCheck, ThumbsDown, ThumbsUp, Trash2 } from "lucide-react";
import { ago, api, fmtDateTime } from "../api";
import { useMe } from "../auth";
import { Empty, ErrorBox, useAsync } from "../components";
import { Table } from "../table";

interface VtSettings {
  enabled: boolean;
  apiKey: string;
  blockBeforeOpen: boolean;
  minDetections: number;
  perMinute: number;
  perDay: number;
  timeoutMs: number;
  urlCheck: boolean;
  submitUnknownUrls: boolean;
  urlWaitSeconds: number;
  urlFailClosed: boolean;
  forceInstallExtension: boolean;
  extensionId: string;
  extensionUpdateUrl: string;
  defaultExtensionId?: string;
  blockDownloads: boolean;
  removeDownloads: boolean;
  downloadWatchDays: number;
  urlSourceMode: "all" | "listed";
  urlSourceSites: string[];
  urlCheckLaunch: boolean;
  sourceAliases?: Record<string, string[]>;
}
interface DownloadRow {
  id: number; hostname: string; action: string; fileName: string; path?: string | null; url?: string | null; referrer?: string | null;
  host?: string | null; sha256?: string | null; size: number; user?: string | null; reason?: string | null; quarantinePath?: string | null;
  downloadedAt: string; at: string;
}
const DL_ACTION: Record<string, { label: string; cls: string; hint: string }> = {
  cancelled: { label: "oprită în browser", cls: "warnb", hint: "Extensia NetGuard a oprit descărcarea înainte de terminare" },
  quarantined: { label: "în carantină", cls: "bad", hint: "Fișierul descărcat a fost mutat imediat în carantină de agent" },
  removed: { label: "eliminat ulterior", cls: "bad", hint: "Descărcat înainte de detectare; mutat în carantină când sursa sau fișierul au fost detectate ca periculoase" },
};
const fmtSize = (n: number) => n <= 0 ? "–" : n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(0)} KB` : `${(n / 1048576).toFixed(1)} MB`;
interface UrlRow {
  id: number; url: string; host: string; verdict: string; malicious: number; total: number; source: string; engines?: string | null;
  checkedAt: string; lastSeenAt: string; hits: number; lastUser?: string | null; lastSource?: string | null; blockedOnce: boolean;
  lastAgent?: string | null; permalink: string;
}
interface VtStatus { settings: VtSettings; active: boolean; usedToday: number; queue: number; verdicts30d: { verdict: string; count: number }[] }
interface ScanResult {
  url: string; status: string; malicious: number; suspicious: number; harmless: number; undetected: number; total: number;
  permalink: string; title?: string | null; finalUrl?: string | null; engines: string[];
}
interface DomainRow {
  domain: string; verdict: string; malicious: number; suspicious: number; total: number; reputation: number;
  categories?: string | null; checkedAt: string; firstSeen: string; firstHost?: string | null;
}

const VERDICT: Record<string, { label: string; cls: string }> = {
  malicious: { label: "periculos", cls: "bad" },
  suspicious: { label: "suspect", cls: "warnb" },
  clean: { label: "curat", cls: "good" },
  unknown: { label: "necunoscut", cls: "" },
  pending: { label: "se scanează", cls: "warnb" },
};

export default function LinkCheck() {
  const { isAdmin, canOperate } = useMe();
  const status = useAsync(() => api<VtStatus>("/api/virustotal"), []);
  const [verdict, setVerdict] = useState("malicious");
  const domains = useAsync(() => api<DomainRow[]>(`/api/virustotal/domains?verdict=${verdict}&limit=200`), [verdict]);

  return (
    <div>
      <h2>Verificare linkuri (VirusTotal)</h2>
      <p className="muted small">
        Utilizatorii primesc pe e-mail linkuri spre site-uri de phishing sau malware. Cu verificarea activă, înainte ca un site
        necunoscut să se deschidă pe o stație, agentul întreabă serverul, care consultă <b>VirusTotal</b> (peste 90 de motoare
        antivirus și de reputație). Dacă site-ul e periculos, utilizatorul vede pagina de blocare în locul lui. Verdictul e păstrat
        pentru toată organizația, deci fiecare site e verificat o singură dată.
      </p>

      {canOperate && <ScanCard active={!!status.data?.settings.apiKey} />}
      {status.data && <SettingsCard status={status.data} isAdmin={isAdmin} onSaved={status.reload} />}
      <UrlChecksCard canOperate={canOperate} />
      <DownloadsCard />

      <div className="card">
        <div className="detail-head" style={{ marginBottom: 8 }}>
          <h3 style={{ margin: 0 }}>Site-uri verificate</h3>
          <div className="seg">
            {Object.entries(VERDICT).filter(([k]) => k !== "pending").map(([k, v]) => (
              <button key={k} className={verdict === k ? "active" : ""} onClick={() => setVerdict(k)}>{v.label}</button>
            ))}
          </div>
        </div>
        <ErrorBox error={domains.error} />
        {domains.data && domains.data.length === 0 && <Empty>Niciun site în această categorie.</Empty>}
        {domains.data && domains.data.length > 0 && (
          <div className="table-wrap">
            <Table>
              <thead><tr><th>Site</th><th>Verdict</th><th>Detecții</th><th>Categorii (VirusTotal)</th><th>Prima accesare</th><th>Verificat</th><th /></tr></thead>
              <tbody>
                {domains.data.map((d) => (
                  <tr key={d.domain}>
                    <td className="mono"><a href={`https://www.virustotal.com/gui/domain/${d.domain}`} target="_blank" rel="noreferrer noopener">{d.domain} <ExternalLink size={11} /></a></td>
                    <td><span className={`badge ${VERDICT[d.verdict]?.cls ?? ""}`}>{VERDICT[d.verdict]?.label ?? d.verdict}</span></td>
                    <td>{d.total > 0 ? `${d.malicious}/${d.total}` : "–"}{d.suspicious > 0 && <span className="muted small"> (+{d.suspicious} suspecte)</span>}</td>
                    <td className="small">{d.categories ?? <span className="muted">–</span>}</td>
                    <td className="small">{d.firstHost ?? "–"}<br /><span className="muted">{fmtDateTime(d.firstSeen)}</span></td>
                    <td className="small" title={fmtDateTime(d.checkedAt)}>{ago(d.checkedAt)}</td>
                    <td>{canOperate && d.verdict !== "clean" && (
                      <button className="btn-icon" title="Fals pozitiv: șterge verdictul (site-ul va fi re-verificat). Pentru deblocare permanentă adaugă o excepție în Politici."
                        onClick={async () => {
                          if (!confirm(`Ștergi verdictul pentru ${d.domain}? Site-ul se deblochează și va fi verificat din nou la următoarea accesare.`)) return;
                          await api(`/api/virustotal/domains/${encodeURIComponent(d.domain)}`, "DELETE").catch((e) => alert(e.message));
                          domains.reload();
                        }}><Trash2 size={14} /></button>
                    )}</td>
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

function ScanCard({ active }: { active: boolean }) {
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const scan = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setResult(null);
    try { setResult(await api<ScanResult>("/api/virustotal/scan-url", "POST", { url })); }
    catch (err) { setError((err as Error).message); }
    finally { setBusy(false); }
  };

  const danger = result && result.malicious > 0;
  return (
    <form className="card" onSubmit={scan}>
      <h3><Link2 size={16} /> Verifică un link</h3>
      <p className="muted small">Lipește un link suspect (de exemplu dintr-un e-mail raportat de un utilizator). Linkul nu e deschis de server, ci trimis la VirusTotal pentru analiză.</p>
      <div className="lookup-row">
        <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://exemplu-suspect.com/login?cont=..." disabled={!active} />
        <button type="submit" className="primary" disabled={!active || busy || !url.trim()}>{busy ? "Se analizează… (până la 40 s)" : "Verifică"}</button>
      </div>
      {!active && <p className="muted small">Configurează mai întâi cheia API VirusTotal (mai jos).</p>}
      <ErrorBox error={error} />
      {result && (
        <div className={`scan-result ${danger ? "danger" : result.total > 0 ? "safe" : ""}`}>
          <div className="scan-head">
            {danger ? <ShieldAlert size={28} /> : <ShieldCheck size={28} />}
            <div>
              <b>{danger ? "PERICULOS – nu deschide linkul" : result.total > 0 ? "Nicio detecție" : "Fără rezultat încă"}</b>
              <div className="small">{result.total > 0 ? `${result.malicious} din ${result.total} motoare îl marchează periculos, ${result.suspicious} suspect` : result.status}</div>
            </div>
          </div>
          <div className="small muted break">{result.url}{result.finalUrl && result.finalUrl !== result.url && <> → redirecționează la <span className="mono">{result.finalUrl}</span></>}</div>
          {result.title && <div className="small">Titlul paginii: „{result.title}”</div>}
          {result.engines.length > 0 && <ul className="engines">{result.engines.slice(0, 12).map((e) => <li key={e}>{e}</li>)}</ul>}
          <div className="small"><span className="muted">{result.status} · </span>
            <a href={result.permalink} target="_blank" rel="noreferrer noopener">raportul complet pe VirusTotal <ExternalLink size={11} /></a></div>
        </div>
      )}
    </form>
  );
}

function SettingsCard({ status, isAdmin, onSaved }: { status: VtStatus; isAdmin: boolean; onSaved: () => void }) {
  const [s, setS] = useState<VtSettings>(status.settings);
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => setS(status.settings), [status.settings]);
  const set = <K extends keyof VtSettings>(k: K, v: VtSettings[K]) => setS({ ...s, [k]: v });
  const count = (v: string) => status.verdicts30d.find((x) => x.verdict === v)?.count ?? 0;

  const save = async () => {
    setBusy(true);
    setMsg(null);
    try {
      await api("/api/virustotal", "PUT", s);
      setMsg({ ok: true, text: "Salvat. Stațiile preiau setarea în câteva secunde." });
      onSaved();
    } catch (e) { setMsg({ ok: false, text: (e as Error).message }); }
    finally { setBusy(false); }
  };
  const test = async () => {
    setMsg(null);
    const r = await api<{ ok: boolean; error?: string }>("/api/virustotal/test", "POST", { url: s.apiKey });
    setMsg(r.ok ? { ok: true, text: "Cheia funcționează." } : { ok: false, text: r.error ?? "Eroare" });
  };

  return (
    <div className="card">
      <h3><KeyRound size={16} /> Configurare</h3>
      <div className="vt-stats">
        <div><span className="muted small">Stare</span><b className={status.active ? "good-text" : ""}>{status.active ? (status.settings.blockBeforeOpen ? "activă – blocare" : "activă – doar alertă") : "dezactivată"}</b></div>
        <div><span className="muted small">Cereri VirusTotal azi</span><b>{status.usedToday} / {status.settings.perDay}</b></div>
        <div><span className="muted small">În așteptare (cotă)</span><b>{status.queue}</b></div>
        <div><span className="muted small">Ultimele 30 de zile</span><b>{count("malicious")} periculoase · {count("clean")} curate</b></div>
      </div>
      <label className="check"><input type="checkbox" checked={s.enabled} disabled={!isAdmin} onChange={(e) => set("enabled", e.target.checked)} /> <b>Verifică site-urile cu VirusTotal</b></label>
      <div className="form-grid" style={{ marginTop: 8 }}>
        <label className="field grow"><span>Cheie API VirusTotal (gratuită: cont pe virustotal.com → API key)</span>
          <input value={s.apiKey} onChange={(e) => set("apiKey", e.target.value)} disabled={!isAdmin} placeholder="64 de caractere" autoComplete="off" /></label>
        <label className="field"><span>Prag (motoare care îl marchează)</span>
          <input type="number" min={1} max={20} value={s.minDetections} disabled={!isAdmin} onChange={(e) => set("minDetections", Number(e.target.value))} /></label>
        <label className="field"><span>Așteptare max. (ms)</span>
          <input type="number" min={500} max={10000} step={500} value={s.timeoutMs} disabled={!isAdmin} onChange={(e) => set("timeoutMs", Number(e.target.value))} /></label>
        <label className="field"><span>Cereri / minut</span>
          <input type="number" min={1} value={s.perMinute} disabled={!isAdmin} onChange={(e) => set("perMinute", Number(e.target.value))} /></label>
        <label className="field"><span>Cereri / zi</span>
          <input type="number" min={1} value={s.perDay} disabled={!isAdmin} onChange={(e) => set("perDay", Number(e.target.value))} /></label>
      </div>
      <div className="block-mode">
        <label className={`option ${s.blockBeforeOpen ? "selected-ok" : ""}`}>
          <input type="radio" checked={s.blockBeforeOpen} disabled={!isAdmin} onChange={() => set("blockBeforeOpen", true)} />
          <span><b>Verificare înainte de deschidere + blocare</b> (recomandat) – site-urile necunoscute sunt verificate înainte să se deschidă
            (prima accesare poate dura ~1 s), cele periculoase sunt blocate pe toate stațiile.</span>
        </label>
        <label className={`option ${!s.blockBeforeOpen ? "selected" : ""}`}>
          <input type="radio" checked={!s.blockBeforeOpen} disabled={!isAdmin} onChange={() => set("blockBeforeOpen", false)} />
          <span><b>Doar alertă</b> – site-urile accesate sunt verificate în fundal; cele periculoase generează o alertă, dar nu sunt blocate.</span>
        </label>
      </div>
      <h4 style={{ marginTop: 16 }}><Chrome size={15} /> Verificarea linkului complet</h4>
      <p className="muted small">
        Pe lângă domeniu, NetGuard verifică <b>linkul întreg</b> (ex. o singură pagină de phishing pe un site altfel curat):
        la clic pe un link într-un program (Outlook, Word, PDF, Telegram…) și, prin <b>extensia NetGuard</b>, la orice link deschis în
        Chrome sau Edge (inclusiv în Gmail / Outlook web). Ordinea: baza NetGuard → raportul existent la VirusTotal (căutat după hash,
        linkul nu pleacă) → scanare nouă la VirusTotal (~15–60 s), timp în care utilizatorul vede „Se verifică linkul…”. Necesită agentul 0.10.0.
      </p>
      <label className="check"><input type="checkbox" checked={s.urlCheck} disabled={!isAdmin} onChange={(e) => set("urlCheck", e.target.checked)} /> <b>Verifică linkurile complete înainte de deschidere</b></label>
      <SourceSites s={s} set={set} disabled={!isAdmin || !s.urlCheck} />
      <label className="check"><input type="checkbox" checked={s.submitUnknownUrls} disabled={!isAdmin || !s.urlCheck} onChange={(e) => set("submitUnknownUrls", e.target.checked)} /> Trimite linkurile noi la scanare VirusTotal (altfel doar căutare după hash: linkul nu pleacă din organizație, dar linkurile noi rămân neverificate)</label>
      <label className="check"><input type="checkbox" checked={s.urlFailClosed} disabled={!isAdmin || !s.urlCheck} onChange={(e) => set("urlFailClosed", e.target.checked)} /> Blochează linkurile care nu pot fi verificate la timp (implicit: se deschid)</label>
      <div className="form-grid" style={{ marginTop: 8 }}>
        <label className="field"><span>Așteptare scanare (secunde)</span>
          <input type="number" min={5} max={120} value={s.urlWaitSeconds} disabled={!isAdmin || !s.urlCheck} onChange={(e) => set("urlWaitSeconds", Number(e.target.value))} /></label>
        <label className="field" style={{ minWidth: 300 }}><span>ID extensie</span>
          <input value={s.extensionId} disabled={!isAdmin} onChange={(e) => set("extensionId", e.target.value)} className="mono" /></label>
        <label className="field grow"><span>Adresa de actualizare a extensiei</span>
          <input value={s.extensionUpdateUrl} disabled={!isAdmin} onChange={(e) => set("extensionUpdateUrl", e.target.value)} className="mono" /></label>
      </div>
      <label className="check"><input type="checkbox" checked={s.forceInstallExtension} disabled={!isAdmin || !s.urlCheck} onChange={(e) => set("forceInstallExtension", e.target.checked)} /> Instalează forțat extensia în Chrome și Edge pe toate stațiile</label>
      <h4 style={{ marginTop: 16 }}><Download size={15} /> Fișiere descărcate</h4>
      <p className="muted small">
        Fișierele descărcate de pe internet (orice browser – Windows le marchează cu linkul de descărcare și pagina sursă) sunt verificate:
        linkul fișierului, pagina de pe care a fost descărcat și amprenta fișierului (SHA-256) la VirusTotal. Fișierele periculoase sunt
        mutate în <b>carantină</b> pe stație (<span className="mono">ProgramData\NetGuard\quarantine</span>), nu șterse definitiv, iar administratorul
        primește alertă. Necesită agentul 0.11.0 și verificarea linkurilor complete activă.
      </p>
      <label className="check"><input type="checkbox" checked={s.blockDownloads} disabled={!isAdmin || !s.urlCheck} onChange={(e) => set("blockDownloads", e.target.checked)} /> <span><b>Blochează descărcările de pe linkuri și site-uri periculoase</b> (extensia oprește descărcarea; agentul pune imediat în carantină fișierul descărcat cu alt browser)</span></label>
      <label className="check"><input type="checkbox" checked={s.removeDownloads} disabled={!isAdmin || !s.urlCheck} onChange={(e) => set("removeDownloads", e.target.checked)} /> <span><b>Elimină fișierele descărcate dacă sursa sau fișierul sunt detectate ulterior ca periculoase</b> (scanare VirusTotal terminată mai târziu, marcaj manual „periculos”, site devenit periculos)</span></label>
      <div className="form-grid" style={{ marginTop: 8 }}>
        <label className="field"><span>Urmărește fișierele descărcate (zile)</span>
          <input type="number" min={1} max={30} value={s.downloadWatchDays} disabled={!isAdmin || !s.urlCheck || !s.removeDownloads} onChange={(e) => set("downloadWatchDays", Number(e.target.value))} /></label>
      </div>
      <div className="cat-note">
        <Chrome size={16} />
        <span>
          <b>Instalarea extensiei.</b> Chrome și Edge instalează forțat o extensie din afara magazinului doar pe calculatoarele din domeniu
          (Active Directory / Entra ID) sau gestionate prin MDM. Variante: (1) publică <span className="mono">publish\extension\netguard-extension.zip</span>
          în Chrome Web Store / Edge Add-ons (poate fi „nelistată”), apoi pune aici ID-ul primit și adresa
          <span className="mono"> https://clients2.google.com/service/update2/crx</span> (Chrome) – merge pe orice stație;
          (2) stații în domeniu: ID-ul implicit <span className="mono">{s.defaultExtensionId ?? ""}</span> și adresa
          <span className="mono"> {location.origin}/ext/update.xml</span> (extensia e găzduită de acest server);
          (3) test: <span className="mono">chrome://extensions</span> → Mod dezvoltator → „Încarcă extensia neîmpachetată” → dosarul <span className="mono">extension</span>.
          Agentul configurează extensia automat (adresa locală și tokenul) prin politica browserului.
        </span>
      </div>
      <div className="cat-note">
        <ShieldAlert size={16} />
        <span>
          Contul gratuit VirusTotal permite 4 cereri pe minut și 500 pe zi și, conform condițiilor VirusTotal, e destinat utilizării
          necomerciale; pentru o firmă e recomandat un abonament VirusTotal. Când cota e depășită, site-urile se deschid normal și sunt
          verificate mai târziu. Pentru domenii sunt trimise doar numele; pentru linkuri, căutarea se face după hash, iar linkul complet e
          trimis doar la scanarea unui link nou (dacă e permisă mai sus). Site-urile foarte cunoscute și rețeaua internă nu sunt trimise.
        </span>
      </div>
      {msg && <div className={msg.ok ? "banner-ok" : "error"}>{msg.text}</div>}
      {isAdmin && (
        <div className="actions">
          <button className="primary" onClick={save} disabled={busy}>Salvează</button>
          <button onClick={test} disabled={!s.apiKey}>Testează cheia</button>
        </div>
      )}
    </div>
  );
}

function UrlChecksCard({ canOperate }: { canOperate: boolean }) {
  const [filter, setFilter] = useState("all");
  const [q, setQ] = useState("");
  const rows = useAsync(() => api<UrlRow[]>(`/api/url-checks?filter=${filter}&limit=300${q.trim() ? "&q=" + encodeURIComponent(q.trim()) : ""}`), [filter, q]);
  const [mark, setMark] = useState("");
  const act = async (fn: () => Promise<unknown>) => { try { await fn(); } catch (e) { alert((e as Error).message); } rows.reload(); };
  return (
    <div className="card">
      <div className="detail-head" style={{ marginBottom: 8 }}>
        <h3 style={{ margin: 0 }}>Linkuri verificate înainte de deschidere</h3>
        <div className="seg">
          {[["all", "toate"], ["blocked", "blocate"], ["malicious", "periculoase / suspecte"], ["pending", "se scanează"], ["manual", "marcate manual"]].map(([k, l]) => (
            <button key={k} className={filter === k ? "active" : ""} onClick={() => setFilter(k)}>{l}</button>
          ))}
        </div>
      </div>
      <div className="toolbar">
        <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Caută în linkuri…" />
        {canOperate && (
          <>
            <input value={mark} onChange={(e) => setMark(e.target.value)} placeholder="https://… link de marcat manual" style={{ minWidth: 320 }} />
            <button className="danger" disabled={!mark.trim()} onClick={() => act(async () => { await api("/api/url-checks/mark", "POST", { url: mark.trim(), verdict: "malicious" }); setMark(""); })}><ThumbsDown size={13} /> Periculos</button>
            <button disabled={!mark.trim()} onClick={() => act(async () => { await api("/api/url-checks/mark", "POST", { url: mark.trim(), verdict: "clean" }); setMark(""); })}><ThumbsUp size={13} /> Sigur</button>
          </>
        )}
      </div>
      <ErrorBox error={rows.error} />
      {rows.data && rows.data.length === 0 && <Empty>Niciun link verificat încă. Linkurile apar aici când sunt deschise pe stații (agent 0.10.0, extensia NetGuard sau linkuri din programe).</Empty>}
      {rows.data && rows.data.length > 0 && (
        <div className="table-wrap">
          <Table noSearch>
            <thead><tr><th>Link</th><th>Verdict</th><th>Detecții</th><th>Ultima deschidere</th><th>Deschideri</th><th /></tr></thead>
            <tbody>
              {rows.data.map((r) => (
                <tr key={r.id}>
                  <td className="mono small break" style={{ maxWidth: 520 }}>
                    <a href={r.permalink} target="_blank" rel="noreferrer noopener" title="Raportul VirusTotal">{r.url} <ExternalLink size={11} /></a>
                    {r.engines && <div className="muted" style={{ whiteSpace: "normal" }}>{r.engines}</div>}
                  </td>
                  <td className="nowrap">
                    <span className={`badge ${VERDICT[r.verdict]?.cls ?? ""}`}>{VERDICT[r.verdict]?.label ?? r.verdict}</span>
                    {r.blockedOnce && <span className="badge bad" style={{ marginLeft: 4 }}>blocat</span>}
                    <div className="muted small">{r.source === "manual" ? "marcaj manual" : r.source === "domeniu" ? "site periculos cunoscut" : "VirusTotal"}</div>
                  </td>
                  <td>{r.total > 0 ? `${r.malicious}/${r.total}` : "–"}</td>
                  <td className="small">{r.lastAgent ?? "–"}{r.lastUser && <> · {r.lastUser}</>}<br />
                    <span className="muted" title={fmtDateTime(r.lastSeenAt)}>{ago(r.lastSeenAt)} · {r.lastSource === "launch" ? "din program" : r.lastSource === "download" ? "descărcare" : "browser (extensie)"}</span></td>
                  <td>{r.hits}</td>
                  <td className="nowrap">
                    {canOperate && r.verdict !== "clean" && <button className="btn-icon" title="Marchează sigur (fals pozitiv)" onClick={() => act(() => api("/api/url-checks/mark", "POST", { url: r.url, verdict: "clean" }))}><ThumbsUp size={14} /></button>}
                    {canOperate && r.verdict !== "malicious" && <button className="btn-icon danger" title="Marchează periculos" onClick={() => act(() => api("/api/url-checks/mark", "POST", { url: r.url, verdict: "malicious" }))}><ThumbsDown size={14} /></button>}
                    {canOperate && <button className="btn-icon" title="Șterge verdictul (re-verificare la următoarea deschidere)" onClick={() => act(() => api(`/api/url-checks/${r.id}`, "DELETE"))}><Trash2 size={14} /></button>}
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

function DownloadsCard() {
  const rows = useAsync(() => api<DownloadRow[]>("/api/download-events?limit=200"), []);
  return (
    <div className="card">
      <div className="detail-head" style={{ marginBottom: 8 }}>
        <h3 style={{ margin: 0 }}><Download size={16} /> Descărcări periculoase oprite și eliminate</h3>
        <button onClick={rows.reload}>Reîncarcă</button>
      </div>
      <ErrorBox error={rows.error} />
      {rows.data && rows.data.length === 0 && <Empty>Nicio descărcare periculoasă. Aici apar fișierele oprite în browser sau mutate în carantină pe stații.</Empty>}
      {rows.data && rows.data.length > 0 && (
        <div className="table-wrap">
          <Table className="dl-table">
            <thead><tr><th>Fișier</th><th>Acțiune</th><th>Sursa</th><th>Motiv</th><th>Stație / utilizator</th><th>Când</th></tr></thead>
            <tbody>
              {rows.data.map((r) => (
                <tr key={r.id}>
                  <td className="small break" style={{ maxWidth: 260 }}>
                    <b>{r.fileName}</b> <span className="muted">{fmtSize(r.size)}</span>
                    {r.path && <div className="muted mono" title="Locul inițial">{r.path}</div>}
                    {r.quarantinePath && <div className="muted mono" title="Carantină">→ {r.quarantinePath}</div>}
                  </td>
                  <td className="nowrap"><span className={`badge ${DL_ACTION[r.action]?.cls ?? ""}`} title={DL_ACTION[r.action]?.hint}>{DL_ACTION[r.action]?.label ?? r.action}</span></td>
                  <td className="mono small break" style={{ maxWidth: 320 }}>
                    {r.url ?? "–"}
                    {r.referrer && r.referrer !== r.url && <div className="muted">pagina: {r.referrer}</div>}
                    {r.sha256 && <div><a href={`https://www.virustotal.com/gui/file/${r.sha256}`} target="_blank" rel="noreferrer noopener" title="Fișierul la VirusTotal">SHA-256 <ExternalLink size={11} /></a></div>}
                  </td>
                  <td className="small" style={{ maxWidth: 280 }}>{r.reason ?? "–"}</td>
                  <td className="small">{r.hostname}{r.user && <><br /><span className="muted">{r.user}</span></>}</td>
                  <td className="small nowrap" title={`Descărcat: ${fmtDateTime(r.downloadedAt)}`}>{ago(r.at)}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      )}
    </div>
  );
}

const SOURCE_PRESETS = ["gmail.com", "outlook.office.com", "outlook.live.com", "mail.ru", "mail.yahoo.com", "mail.yandex.ru"];

/** Ce linkuri verifică extensia: toate sau doar cele deschise din site-urile indicate (ex. e-mail web). */
function SourceSites({ s, set, disabled }: {
  s: VtSettings; set: <K extends keyof VtSettings>(k: K, v: VtSettings[K]) => void; disabled: boolean;
}) {
  const [text, setText] = useState((s.urlSourceSites ?? []).join("\n"));
  const sites = (s.urlSourceSites ?? []);
  const update = (t: string) => {
    setText(t);
    set("urlSourceSites", t.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean));
  };
  const add = (site: string) => { if (!sites.includes(site)) update([...sites, site].join("\n")); };
  const aliases = sites.flatMap((x) => (s.sourceAliases?.[x] ?? []).map((a) => `${x} → ${a}`));
  return (
    <div className="source-sites">
      <div className="options" style={{ marginTop: 8 }}>
        <label className={`option ${s.urlSourceMode !== "listed" ? "selected" : ""}`}>
          <input type="radio" checked={s.urlSourceMode !== "listed"} disabled={disabled} onChange={() => set("urlSourceMode", "all")} />
          <span><b>Toate linkurile</b> – orice link spre un site nou, deschis în browser, e verificat.</span>
        </label>
        <label className={`option ${s.urlSourceMode === "listed" ? "selected" : ""}`}>
          <input type="radio" checked={s.urlSourceMode === "listed"} disabled={disabled} onChange={() => set("urlSourceMode", "listed")} />
          <span><b>Doar linkurile deschise din aceste site-uri</b> (ex. e-mail web) – restul navigării nu e întârziată, iar cota VirusTotal
            e folosită doar pentru linkurile primite pe e-mail. Se verifică și redirecționările care urmează imediat după clic.</span>
        </label>
      </div>
      {s.urlSourceMode === "listed" && (
        <div style={{ marginLeft: 26 }}>
          <label className="field"><span>Site-uri sursă (câte unul pe rând; subdomeniile sunt incluse)</span>
            <textarea rows={4} value={text} disabled={disabled} onChange={(e) => update(e.target.value)}
              placeholder={"gmail.com\nmail.exemplu.md\nmail.ru"} className="mono" style={{ maxWidth: 420 }} /></label>
          <div className="chip-row" style={{ marginTop: 4 }}>
            <span className="muted small">Adaugă:</span>
            {SOURCE_PRESETS.filter((p) => !sites.includes(p)).map((p) => (
              <button key={p} type="button" className="small" disabled={disabled} onClick={() => add(p)}>+ {p}</button>
            ))}
          </div>
          {aliases.length > 0 && <div className="muted small" style={{ marginTop: 4 }}>Incluse automat (adresa reală a serviciului): {aliases.join(", ")}</div>}
        </div>
      )}
      <label className="check" style={{ marginTop: 8 }}><input type="checkbox" checked={s.urlCheckLaunch} disabled={disabled} onChange={(e) => set("urlCheckLaunch", e.target.checked)} /> <span>Verifică și linkurile deschise din programe (Outlook, Word, PDF, Telegram…), în orice browser</span></label>
    </div>
  );
}

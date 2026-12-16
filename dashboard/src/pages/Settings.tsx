import { useEffect, useState } from "react";
import QRCode from "qrcode";
import { api, fmtDateTime, type FeedStatus } from "../api";
import { useMe } from "../auth";
import { ErrorBox, useAsync } from "../components";
import { Table } from "../table";

interface SettingsData {
  enrollmentToken: string | null;
  policyRevision: number;
  retentionDays: number;
  policySigningKey: string;
}

interface ThreatIntelData {
  feeds: FeedStatus[];
  autoBlock: boolean;
  blockListSize: number;
}

/** Amprentă scurtă (SHA-256) a cheii publice – pentru verificare vizuală. */
function useFingerprint(key?: string) {
  const [fp, setFp] = useState("");
  useEffect(() => {
    if (!key) return;
    const bytes = Uint8Array.from(atob(key), (c) => c.charCodeAt(0));
    crypto.subtle?.digest("SHA-256", bytes).then((h) =>
      setFp(Array.from(new Uint8Array(h)).slice(0, 16).map((b) => b.toString(16).padStart(2, "0")).join(":").toUpperCase()),
    );
  }, [key]);
  return fp;
}

function MfaSection({ onChange }: { onChange: () => void }) {
  const { me } = useMe();
  const [setup, setSetup] = useState<{ secret: string; uri: string; qr: string } | null>(null);
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const start = async () => {
    setErr(null);
    try {
      const r = await api<{ secret: string; uri: string }>("/api/auth/mfa/setup", "POST");
      setSetup({ ...r, qr: await QRCode.toDataURL(r.uri, { margin: 1, width: 200 }) });
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  const enable = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      await api("/api/auth/mfa/enable", "POST", { code });
      setSetup(null);
      setCode("");
      setMsg("MFA activat. De acum, la autentificare vei introduce și codul din aplicație.");
      onChange();
    } catch (e2) {
      setErr((e2 as Error).message);
    }
  };

  const disable = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      await api("/api/auth/mfa/disable", "POST", { password, code });
      setPassword("");
      setCode("");
      setMsg("MFA dezactivat.");
      onChange();
    } catch (e2) {
      setErr((e2 as Error).message);
    }
  };

  return (
    <div className="card">
      <h3>Autentificare în doi pași (MFA) {me?.mfaEnabled ? <span className="badge good">activ</span> : <span className="badge warnb">inactiv</span>}</h3>
      {!me?.mfaEnabled && !setup && (
        <>
          <p className="small muted">
            Recomandat pentru toate conturile: chiar dacă parola e compromisă, contul rămâne protejat. Funcționează cu
            Google/Microsoft Authenticator, Authy, Bitwarden etc.
          </p>
          <button className="primary" onClick={start}>Configurează MFA</button>
        </>
      )}
      {setup && (
        <form onSubmit={enable} className="mfa-setup">
          <img src={setup.qr} alt="Cod QR pentru aplicația de autentificare" width={200} height={200} />
          <div>
            <p className="small">1. Scanează codul QR cu aplicația de autentificare.</p>
            <p className="small muted">Sau introdu manual cheia: <span className="mono">{setup.secret}</span></p>
            <p className="small">2. Introdu codul de 6 cifre afișat:</p>
            <input value={code} onChange={(e) => setCode(e.target.value)} inputMode="numeric" pattern="[0-9 ]{6,7}"
              autoComplete="one-time-code" required placeholder="123456" />
            <div style={{ marginTop: 8 }}><button className="primary" type="submit">Activează</button></div>
          </div>
        </form>
      )}
      {me?.mfaEnabled && (
        <form onSubmit={disable} className="form-grid">
          <label className="field"><span>Parola</span>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} required autoComplete="current-password" /></label>
          <label className="field"><span>Cod MFA curent</span>
            <input value={code} onChange={(e) => setCode(e.target.value)} required inputMode="numeric" autoComplete="one-time-code" /></label>
          <div className="field"><span>&nbsp;</span><button className="danger" type="submit">Dezactivează MFA</button></div>
        </form>
      )}
      <ErrorBox error={err} />
      {msg && <div className="ok-msg">{msg}</div>}
    </div>
  );
}

function ThreatIntelSection() {
  const { isAdmin } = useMe();
  const { data, error, reload } = useAsync(() => api<ThreatIntelData>("/api/threatintel"), []);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const refresh = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api("/api/threatintel/refresh", "POST");
      reload();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const toggle = async () => {
    if (!data) return;
    if (!data.autoBlock && !confirm(`Activezi blocarea automată a ${data.blockListSize} IP-uri/rețele malițioase pe TOATE stațiile?`)) return;
    try {
      await api("/api/threatintel/autoblock", "PUT", { enabled: !data.autoBlock });
      reload();
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  return (
    <div className="card">
      <h3>Threat intelligence</h3>
      <p className="small muted">
        Liste publice de IP-uri malițioase, descărcate de server la fiecare 12h. Orice conexiune cu ele generează o alertă.
        Opțional, pot fi blocate automat pe toate stațiile.{" "}
        <a href="#/threatintel">Detalii: IP-uri, țări, organizații, malware și contactele din rețea →</a>
      </p>
      <ErrorBox error={error ?? err} />
      {data && (
        <>
          <Table>
            <thead><tr><th>Sursă</th><th>Categorie</th><th>Intrări</th><th>Actualizat</th><th>Blocare automată</th></tr></thead>
            <tbody>
              {data.feeds.map((f) => (
                <tr key={f.name}>
                  <td>{f.name}</td>
                  <td className="small">{f.category}</td>
                  <td>{f.entries.toLocaleString("ro-RO")}</td>
                  <td className="small">
                    {f.updatedAt ? fmtDateTime(f.updatedAt) : <span className="muted">niciodată</span>}
                    {f.error && <div className="risky" title={f.error}>⚠ eroare la ultima descărcare</div>}
                  </td>
                  <td className="small">{f.block ? "da" : "doar alertă"}</td>
                </tr>
              ))}
            </tbody>
          </Table>
          <div className="toolbar" style={{ marginTop: 12 }}>
            <span>Blocare automată: {data.autoBlock ? <span className="badge good">ACTIVĂ</span> : <span className="badge">inactivă</span>}</span>
            {isAdmin && (
              <>
                <button className={data.autoBlock ? "" : "primary danger"} onClick={toggle}>
                  {data.autoBlock ? "Dezactivează" : `Activează (${data.blockListSize} intrări)`}
                </button>
                <button onClick={refresh} disabled={busy}>{busy ? "Se descarcă…" : "Actualizează acum"}</button>
              </>
            )}
          </div>
        </>
      )}
    </div>
  );
}

export default function Settings({ onMeChange }: { onMeChange: () => void }) {
  const { isAdmin } = useMe();
  const { data, error, reload } = useAsync(() => api<SettingsData>("/api/settings"), []);
  const fingerprint = useFingerprint(data?.policySigningKey);
  const [show, setShow] = useState(false);
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [pwMsg, setPwMsg] = useState<string | null>(null);
  const [pwErr, setPwErr] = useState<string | null>(null);

  const rotate = async () => {
    if (!confirm("Generezi un token nou? Agenții deja înrolați nu sunt afectați, dar instalările noi vor avea nevoie de noul token.")) return;
    await api("/api/settings/enrollment-token/rotate", "POST");
    reload();
  };

  const changePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setPwMsg(null);
    setPwErr(null);
    try {
      await api("/api/auth/password", "POST", { currentPassword: cur, newPassword: next });
      setPwMsg("Parola a fost schimbată.");
      setCur("");
      setNext("");
    } catch (err) {
      setPwErr((err as Error).message);
    }
  };

  const snippet = data?.enrollmentToken
    ? `{
  "NetGuard": {
    "ServerUrl": "${location.origin}",
    "EnrollmentToken": "${show ? data.enrollmentToken : "••••••••"}",
    "ServerCertSha256": ""
  }
}`
    : "";

  return (
    <div>
      <h2>Setări</h2>
      <ErrorBox error={error} />
      <MfaSection onChange={onMeChange} />

      {data && isAdmin && data.enrollmentToken && (
        <div className="card">
          <h3>Înrolarea stațiilor</h3>
          <p className="small muted">
            Tokenul se pune în <span className="mono">appsettings.json</span> al agentului la instalare. Este folosit o singură dată:
            la înrolare, fiecare agent primește propria cheie secretă și cheia publică de verificare a politicilor.
          </p>
          <div className="token-row">
            <input readOnly className="mono" value={show ? data.enrollmentToken : "•".repeat(32)} />
            <button onClick={() => setShow(!show)}>{show ? "Ascunde" : "Arată"}</button>
            <button onClick={() => navigator.clipboard.writeText(data.enrollmentToken!)}>Copiază</button>
            <button className="danger" onClick={rotate}>Regenerează</button>
          </div>
          <h4>Configurare agent (appsettings.json)</h4>
          <pre className="code">{snippet}</pre>
        </div>
      )}

      {data && (
        <div className="card">
          <h3>Integritatea politicilor</h3>
          <p className="small muted">
            Politicile trimise agenților sunt semnate digital (ECDSA P-256). Un agent respinge orice politică nesemnată,
            modificată, destinată altei stații sau mai veche decât cea aplicată (protecție la rollback).
          </p>
          <div className="small">Amprenta cheii publice: <span className="mono">{fingerprint || "…"}</span></div>
          <div className="small muted">Revizia curentă a politicii: {data.policyRevision} · Retenția datelor: {data.retentionDays} zile</div>
        </div>
      )}

      <ThreatIntelSection />

      <form className="card form" onSubmit={changePassword}>
        <h3>Schimbă parola</h3>
        <div className="form-grid">
          <label className="field"><span>Parola curentă</span>
            <input type="password" value={cur} onChange={(e) => setCur(e.target.value)} required autoComplete="current-password" /></label>
          <label className="field"><span>Parola nouă (min. 12 caractere)</span>
            <input type="password" value={next} onChange={(e) => setNext(e.target.value)} required minLength={12} autoComplete="new-password" /></label>
        </div>
        <ErrorBox error={pwErr} />
        {pwMsg && <div className="ok-msg">{pwMsg}</div>}
        <button type="submit" className="primary">Schimbă parola</button>
      </form>
    </div>
  );
}

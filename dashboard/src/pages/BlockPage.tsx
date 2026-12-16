import { useEffect, useRef, useState } from "react";
import { ImagePlus, RotateCcw, Save, X } from "lucide-react";
import { api } from "../api";
import { useMe } from "../auth";
import { ErrorBox } from "../components";

export interface BlockPageTemplate {
  enabled: boolean;
  title: string;
  message: string;
  secondaryMessage?: string | null;
  organization?: string | null;
  contactEmail?: string | null;
  contactPhone?: string | null;
  accentColor: string;
  logoDataUri?: string | null;
  showDetails: boolean;
  allowUnblockRequest: boolean;
  footer?: string | null;
}

/** Textele implicite (identice cu cele din server), pentru butonul „Revino la textul implicit”. */
const DEFAULTS: Pick<BlockPageTemplate, "title" | "message" | "secondaryMessage"> = {
  title: "Acces blocat",
  message:
    "Accesul la acest site a fost restricționat de administratorul rețelei, în conformitate cu politica de " +
    "securitate și de utilizare a resurselor IT a organizației.",
  secondaryMessage:
    "Dacă accesul la acest site este necesar pentru activitatea dumneavoastră profesională, puteți solicita " +
    "deblocarea. Cererea va fi analizată de administrator.",
};

export default function BlockPage() {
  const { isAdmin } = useMe();
  const [t, setT] = useState<BlockPageTemplate | null>(null);
  const [saved, setSaved] = useState<string>("");
  const [error, setError] = useState<string | null>(null);
  const [previewError, setPreviewError] = useState<string | null>(null);
  const [html, setHtml] = useState("");
  const [busy, setBusy] = useState(false);
  const [ok, setOk] = useState(false);
  const fileRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    api<BlockPageTemplate>("/api/blockpage").then((x) => { setT(x); setSaved(JSON.stringify(x)); }).catch((e) => setError(e.message));
  }, []);

  // Previzualizare: serverul randează exact pagina pe care o vor afișa agenții
  useEffect(() => {
    if (!t) return;
    const timer = setTimeout(async () => {
      try {
        const res = await fetch("/api/blockpage/preview", {
          method: "POST", credentials: "same-origin",
          headers: { "Content-Type": "application/json", "X-NetGuard-Csrf": "1" },
          body: JSON.stringify(t),
        });
        const text = await res.text();
        if (res.ok) { setHtml(text); setPreviewError(null); }
        else setPreviewError(text.replace(/^"|"$/g, ""));
      } catch (e) {
        setPreviewError((e as Error).message);
      }
    }, 300);
    return () => clearTimeout(timer);
  }, [t]);

  if (!t) return <div><h2>Pagina de blocare</h2><ErrorBox error={error} /></div>;

  const set = <K extends keyof BlockPageTemplate>(k: K, v: BlockPageTemplate[K]) => { setOk(false); setT({ ...t, [k]: v }); };
  const dirty = JSON.stringify(t) !== saved;

  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await api<BlockPageTemplate>("/api/blockpage", "PUT", t);
      setT(r);
      setSaved(JSON.stringify(r));
      setOk(true);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const onLogo = (f: File | undefined) => {
    if (!f) return;
    if (f.size > 140_000) { setError("Logo-ul trebuie să aibă cel mult 140 KB (recomandat: PNG sau SVG, max. 400 px lățime)."); return; }
    if (!/^image\/(png|jpeg|webp|svg\+xml)$/.test(f.type)) { setError("Format acceptat: PNG, JPEG, WebP sau SVG."); return; }
    const reader = new FileReader();
    reader.onload = () => set("logoDataUri", String(reader.result));
    reader.readAsDataURL(f);
  };

  const field = (k: "organization" | "contactEmail" | "contactPhone" | "footer", label: string, placeholder: string, max: number) => (
    <label className="field">
      <span>{label}</span>
      <input value={t[k] ?? ""} onChange={(e) => set(k, e.target.value)} placeholder={placeholder} maxLength={max} disabled={!isAdmin} />
    </label>
  );

  return (
    <div>
      <div className="detail-head">
        <div>
          <h2>Pagina de blocare</h2>
          <p className="muted small">
            Mesajul pe care îl vede utilizatorul în browser când deschide un site blocat (în loc de o eroare de conexiune).
            Se aplică pe toate stațiile, pentru site-urile blocate individual sau pe categorii.
          </p>
        </div>
        {isAdmin && (
          <div className="actions">
            <button className="primary" disabled={!dirty || busy} onClick={save}><Save size={15} /> {busy ? "Se salvează…" : "Salvează"}</button>
          </div>
        )}
      </div>
      {!isAdmin && <p className="muted small">Doar administratorii pot modifica pagina de blocare.</p>}
      {ok && !dirty && <div className="banner-ok">Salvat. Stațiile preiau noua pagină la următoarea sincronizare a politicii (câteva secunde).</div>}
      <ErrorBox error={error} />

      <div className="bp-layout">
        <div className="card bp-form">
          <label className="check">
            <input type="checkbox" checked={t.enabled} onChange={(e) => set("enabled", e.target.checked)} disabled={!isAdmin} />
            <b>Afișează pagina de blocare</b>
          </label>
          <p className="muted small" style={{ marginTop: 0 }}>
            Dezactivată: site-urile blocate pur și simplu nu se mai încarcă (browserul arată o eroare de conexiune).
          </p>

          <h4>Mesaj</h4>
          <label className="field">
            <span>Titlu</span>
            <input value={t.title} onChange={(e) => set("title", e.target.value)} maxLength={120} disabled={!isAdmin} />
          </label>
          <label className="field">
            <span>Mesaj principal</span>
            <textarea rows={4} value={t.message} onChange={(e) => set("message", e.target.value)} maxLength={2000} disabled={!isAdmin} />
          </label>
          <label className="field">
            <span>Mesaj secundar (opțional)</span>
            <textarea rows={3} value={t.secondaryMessage ?? ""} onChange={(e) => set("secondaryMessage", e.target.value)} maxLength={2000} disabled={!isAdmin} />
          </label>
          {isAdmin && (
            <button className="link small" onClick={() => setT({ ...t, ...DEFAULTS })}><RotateCcw size={12} /> Revino la textul implicit</button>
          )}

          <h4>Identitate</h4>
          {field("organization", "Numele organizației", "ex. Primăria Orașului X", 120)}
          <div className="field">
            <span>Logo (opțional)</span>
            <div className="logo-row">
              {t.logoDataUri ? <img src={t.logoDataUri} alt="logo" className="logo-preview" /> : <span className="muted small">fără logo</span>}
              {isAdmin && <>
                <button type="button" onClick={() => fileRef.current?.click()}><ImagePlus size={14} /> Încarcă</button>
                {t.logoDataUri && <button type="button" onClick={() => set("logoDataUri", null)}><X size={14} /> Elimină</button>}
                <input ref={fileRef} type="file" accept="image/png,image/jpeg,image/webp,image/svg+xml" hidden
                  onChange={(e) => { onLogo(e.target.files?.[0]); e.target.value = ""; }} />
              </>}
            </div>
          </div>
          <h4>Contact și opțiuni</h4>
          {field("contactEmail", "E-mail suport IT", "ex. it@firma.ro", 300)}
          {field("contactPhone", "Telefon suport IT", "ex. 0721 000 000 / int. 112", 40)}
          {field("footer", "Text subsol (opțional)", "implicit: „<organizația> · Protejat de NetGuard”", 500)}
          <label className="check">
            <input type="checkbox" checked={t.showDetails} onChange={(e) => set("showDetails", e.target.checked)} disabled={!isAdmin} />
            Afișează detaliile: motivul (categoria / regula), stația, ora și codul de referință
          </label>
          <label className="check">
            <input type="checkbox" checked={t.allowUnblockRequest} onChange={(e) => set("allowUnblockRequest", e.target.checked)} disabled={!isAdmin} />
            Buton „Solicită deblocarea” (un singur clic, fără text de completat; cererea apare în <a href="#/alerts">Alerte</a>, de unde o aprobi)
          </label>
        </div>

        <div className="bp-preview">
          <div className="bp-browser">
            <div className="bp-bar"><span /><span /><span /><div className="bp-url">🔒 https://facebook.com</div></div>
            {previewError ? <div className="bp-error"><ErrorBox error={previewError} /></div>
              : <iframe title="Previzualizare" sandbox="" srcDoc={html} />}
          </div>
          <p className="muted small">
            Previzualizare cu date de exemplu. Pe stație apar site-ul accesat, motivul real și numele calculatorului.
            Pagina funcționează și pe HTTPS: agentul instalează pe stație o autoritate de certificare locală, folosită doar pentru acest mesaj.
          </p>
        </div>
      </div>
    </div>
  );
}

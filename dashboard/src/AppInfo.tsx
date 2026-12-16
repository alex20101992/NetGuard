import { useEffect, useState } from "react";
import {
  Copy, Cpu, ExternalLink, FileBadge, FolderOpen, GitBranch, ShieldAlert, ShieldCheck, ShieldQuestion,
  ShieldX, Terminal, User, X,
} from "lucide-react";
import { api, fmtBytes, fmtDateTime, type ConnectionEvent } from "./api";
import { useMe } from "./auth";

// ───────────────────────── Tipuri ─────────────────────────

export type SignatureStatus = "Valid" | "Unsigned" | "Invalid" | "Untrusted" | "Unknown";

export interface AppSummary {
  agentId: string;
  path: string;
  companyName?: string | null;
  productName?: string | null;
  fileDescription?: string | null;
  fileVersion?: string | null;
  signature: SignatureStatus;
  signer?: string | null;
  signatureSource?: string | null;
}

interface AppDetail {
  app: AppSummary & {
    originalFilename?: string | null; sha256?: string | null; size: number;
    modified?: string | null; firstSeen: string; lastSeen: string;
  };
  stationsWithSameBinary: number;
  totalStations: number;
  otherVersions: { sha256?: string | null; fileVersion?: string | null; signature: string }[];
}

interface ProcessInfo {
  pid: number;
  startTime?: string | null;
  path?: string | null;
  commandLine?: string | null;
  user?: string | null;
  parentPid: number;
  parentName?: string | null;
  parentPath?: string | null;
}

export const SIGNATURE_LABELS: Record<SignatureStatus, string> = {
  Valid: "Semnat digital",
  Unsigned: "Nesemnat",
  Invalid: "Semnătură INVALIDĂ",
  Untrusted: "Semnătură neîncrezută",
  Unknown: "Semnătură necunoscută",
};

const SIGNATURE_HELP: Record<SignatureStatus, string> = {
  Valid: "Semnătura Authenticode e validă: fișierul nu a fost modificat de la semnare, iar semnatarul e de încredere pentru Windows.",
  Unsigned: "Fișierul nu are semnătură digitală. Frecvent la utilitare mici sau software intern, dar și la malware – verifică proveniența.",
  Invalid: "Fișierul pretinde o semnătură, dar conținutul a fost modificat după semnare. Semn clasic de binar infectat sau falsificat!",
  Untrusted: "Semnătura există, dar certificatul nu e de încredere (lanț necunoscut, revocat sau expirat fără marcaj de timp).",
  Unknown: "Semnătura nu a putut fi verificată (fișier inaccesibil).",
};

// ───────────────────────── Catalog (o singură încărcare pentru toate tabelele) ─────────────────────────

let catalog = new Map<string, AppSummary>();
let loadedAt = 0;
let inflight: Promise<void> | null = null;
const listeners = new Set<() => void>();

const key = (agentId: string | undefined, path: string) => `${agentId ?? ""}|${path.toLowerCase()}`;

function refresh() {
  if (inflight || Date.now() - loadedAt < 20_000) return;
  inflight = api<AppSummary[]>("/api/applications")
    .then((list) => {
      const map = new Map<string, AppSummary>();
      for (const a of list) {
        map.set(key(a.agentId, a.path), a);
        if (!map.has(key(undefined, a.path))) map.set(key(undefined, a.path), a);
      }
      catalog = map;
      loadedAt = Date.now();
      listeners.forEach((l) => l());
    })
    .catch(() => {})
    .finally(() => { inflight = null; });
}

/** Detaliile aplicațiilor (producător, semnătură), după stație + cale. Se reîmprospătează periodic. */
export function useAppCatalog() {
  const [, setVersion] = useState(0);
  useEffect(() => {
    const l = () => setVersion((v) => v + 1);
    listeners.add(l);
    refresh();
    const t = setInterval(refresh, 30_000);
    return () => { listeners.delete(l); clearInterval(t); };
  }, []);
  return (agentId: string | undefined, path: string | null | undefined) =>
    path ? catalog.get(key(agentId, path)) ?? catalog.get(key(undefined, path)) : undefined;
}

// ───────────────────────── Componente ─────────────────────────

export function SignatureIcon({ s, size = 13 }: { s: SignatureStatus; size?: number }) {
  if (s === "Valid") return <ShieldCheck size={size} className="sig-valid" />;
  if (s === "Invalid") return <ShieldX size={size} className="sig-invalid" />;
  if (s === "Untrusted") return <ShieldAlert size={size} className="sig-untrusted" />;
  return <ShieldQuestion size={size} className={s === "Unsigned" ? "sig-unsigned" : "sig-unknown"} />;
}

/** Celula „Aplicație”: nume + PID, iar dedesubt producătorul și starea semnăturii. Click → detalii. */
export function AppCell({ c, app, onOpen }: {
  c: ConnectionEvent & { agentId?: string };
  app?: AppSummary;
  onOpen: () => void;
}) {
  const vendor = app?.companyName ?? app?.signer ?? null;
  return (
    <div className="app-cell">
      <button className="app-name" onClick={onOpen} title={c.processPath ?? "Detalii aplicație"}>
        {c.processName}
      </button>{" "}
      <span className="muted small">#{c.pid}</span>
      {app && (
        <div className="app-vendor" title={`${SIGNATURE_LABELS[app.signature]}${app.signer ? ` · ${app.signer}` : ""}`}>
          <SignatureIcon s={app.signature} size={12} />
          <span className={app.signature === "Invalid" ? "sig-invalid" : undefined}>
            {vendor ?? SIGNATURE_LABELS[app.signature]}
          </span>
        </div>
      )}
    </div>
  );
}

function CopyBtn({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button className="icon-btn inline" title="Copiază" onClick={() => {
      navigator.clipboard?.writeText(text).then(() => { setDone(true); setTimeout(() => setDone(false), 1200); });
    }}>
      {done ? "✓" : <Copy size={13} />}
    </button>
  );
}

function Row({ icon, label, children }: { icon: React.ReactNode; label: string; children: React.ReactNode }) {
  return (
    <div className="kv-row">
      <div className="kv-label">{icon}{label}</div>
      <div className="kv-value">{children}</div>
    </div>
  );
}

/** Fereastra cu toate detaliile aplicației și ale procesului care a deschis conexiunea. */
export function AppDialog({ c, onClose, onBlock }: {
  c: ConnectionEvent & { agentId?: string; hostname?: string };
  onClose: () => void;
  onBlock?: () => void;
}) {
  const { canOperate } = useMe();
  const [detail, setDetail] = useState<AppDetail | null>(null);
  const [proc, setProc] = useState<ProcessInfo | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const tasks: Promise<unknown>[] = [];
    if (c.agentId && c.processPath)
      tasks.push(api<AppDetail>(`/api/applications/detail?agentId=${c.agentId}&path=${encodeURIComponent(c.processPath)}`)
        .then(setDetail).catch(() => {}));
    if (c.agentId && c.pid)
      tasks.push(api<ProcessInfo>(`/api/processes?agentId=${c.agentId}&pid=${c.pid}&at=${encodeURIComponent(c.timestamp)}`)
        .then(setProc).catch(() => {}));
    Promise.all(tasks).finally(() => setLoading(false));
  }, [c]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  const a = detail?.app;
  const title = a?.fileDescription || a?.productName || c.processName;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal app-modal" onClick={(e) => e.stopPropagation()}>
        <div className="app-head">
          <div className={`app-icon sig-bg-${(a?.signature ?? "Unknown").toLowerCase()}`}><Cpu size={22} /></div>
          <div className="app-title">
            <div className="app-title-main">{title}</div>
            <div className="muted small">
              {c.processName}{a?.fileVersion ? ` · versiunea ${a.fileVersion}` : ""}{c.hostname ? ` · ${c.hostname}` : ""}
            </div>
          </div>
          <button className="icon-btn" onClick={onClose} title="Închide (Esc)"><X size={18} /></button>
        </div>

        {loading && <div className="muted">Se încarcă…</div>}

        {!loading && !a && (
          <p className="muted small">
            Detaliile acestei aplicații nu au fost încă primite de la agent
            {c.processPath ? "" : " (procesul nu are o cale accesibilă – de ex. System sau un proces protejat)"}.
            Agentul le colectează în fundal, la prima utilizare a rețelei, începând cu versiunea 0.3.1.
          </p>
        )}

        {a && (
          <>
            <div className={`sig-banner sig-b-${a.signature.toLowerCase()}`}>
              <SignatureIcon s={a.signature} size={18} />
              <div>
                <b>{SIGNATURE_LABELS[a.signature]}</b>
                {a.signer && <> · semnat de <b>{a.signer}</b></>}
                {a.signatureSource && <span className="muted"> ({a.signatureSource === "catalog" ? "catalog Windows" : "în fișier"})</span>}
                <div className="small">{SIGNATURE_HELP[a.signature]}</div>
              </div>
            </div>

            <div className="kv">
              <Row icon={<FileBadge size={14} />} label="Producător">{a.companyName ?? <span className="muted">nedeclarat</span>}</Row>
              <Row icon={<FileBadge size={14} />} label="Produs">
                {a.productName ?? "–"}{a.originalFilename && a.originalFilename.toLowerCase() !== c.processName.toLowerCase()
                  ? <span className="risky small"> · nume original: {a.originalFilename}</span> : null}
              </Row>
              <Row icon={<FolderOpen size={14} />} label="Locație">
                <span className="mono break">{a.path}</span> <CopyBtn text={a.path} />
              </Row>
              <Row icon={<FileBadge size={14} />} label="Fișier">
                {fmtBytes(a.size)}{a.modified && <> · modificat {fmtDateTime(a.modified)}</>}
              </Row>
              {a.sha256 && (
                <Row icon={<FileBadge size={14} />} label="SHA-256">
                  <span className="mono break small">{a.sha256}</span> <CopyBtn text={a.sha256} />
                  <a className="small ext" href={`https://www.virustotal.com/gui/file/${a.sha256}`} target="_blank" rel="noreferrer noopener">
                    VirusTotal <ExternalLink size={11} />
                  </a>
                </Row>
              )}
              <Row icon={<FileBadge size={14} />} label="Prezență">
                același binar pe {detail!.stationsWithSameBinary} din {detail!.totalStations} stații
                {detail!.otherVersions.length > 0 && <span className="muted"> · {detail!.otherVersions.length} alte versiuni la aceeași cale</span>}
                <span className="muted"> · văzut prima dată {fmtDateTime(a.firstSeen)}</span>
              </Row>
            </div>
          </>
        )}

        {proc && (
          <>
            <h4>Procesul care a deschis conexiunea</h4>
            <div className="kv">
              <Row icon={<Cpu size={14} />} label="PID">{proc.pid}{proc.startTime && <span className="muted"> · pornit {fmtDateTime(proc.startTime)}</span>}</Row>
              <Row icon={<User size={14} />} label="Utilizator">{proc.user ?? <span className="muted">necunoscut</span>}</Row>
              <Row icon={<GitBranch size={14} />} label="Proces părinte">
                {proc.parentName ?? "–"}{proc.parentPid ? <span className="muted"> #{proc.parentPid}</span> : null}
                {proc.parentPath && <div className="mono small muted break">{proc.parentPath}</div>}
              </Row>
              <Row icon={<Terminal size={14} />} label="Linie de comandă">
                {proc.commandLine
                  ? <><pre className="cmdline">{proc.commandLine}</pre><CopyBtn text={proc.commandLine} /></>
                  : <span className="muted small">{canOperate ? "indisponibilă" : "vizibilă doar pentru Operator / Admin"}</span>}
              </Row>
            </div>
          </>
        )}

        <div className="modal-actions">
          {onBlock && canOperate && c.processPath && (
            <button className="primary danger" onClick={onBlock}>Blochează aplicația…</button>
          )}
          <button onClick={onClose}>Închide</button>
        </div>
      </div>
    </div>
  );
}

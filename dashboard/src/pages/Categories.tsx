import { useEffect, useState } from "react";
import { AlertTriangle, Download, ExternalLink, RefreshCw, Search, ShieldBan } from "lucide-react";
import { api, fmtDateTime } from "../api";
import { useMe } from "../auth";
import { Empty, ErrorBox, useAsync } from "../components";
import { Table } from "../table";

interface Origin { name: string; homepage: string; license: string }
interface CategoryDetail {
  id: string;
  name: string;
  description: string;
  source: string;
  url: string;
  homepage: string;
  frequency: string;
  origins: Origin[];
  note?: string | null;
  count: number;
  updatedAt?: string | null;
  error?: string | null;
  sha256?: string | null;
  rules: number;
  scopes: string[];
  blocked7d: number;
}
interface DomainPage { total: number; matches: number; items: string[] }
interface Stats {
  total: number;
  topDomains: { name: string; count: number }[];
  topStations: { agentId: string; hostname: string; count: number }[];
}
interface Lookup { domain: string; matches: { category: string; matchedDomain: string }[] }

const PAGE = 200;

export default function Categories() {
  const { isAdmin } = useMe();
  const { data, error, reload } = useAsync(() => api<CategoryDetail[]>("/api/categories/details"), []);
  const [selected, setSelected] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [lookupText, setLookupText] = useState("");
  const [lookup, setLookup] = useState<Lookup | null>(null);
  const [lookupError, setLookupError] = useState<string | null>(null);

  const current = data?.find((c) => c.id === (selected ?? data[0]?.id)) ?? null;

  const refresh = async () => {
    setRefreshing(true);
    try { await api("/api/categories/refresh", "POST"); reload(); }
    catch (e) { alert((e as Error).message); }
    finally { setRefreshing(false); }
  };

  const check = async (e: React.FormEvent) => {
    e.preventDefault();
    setLookupError(null);
    setLookup(null);
    try { setLookup(await api<Lookup>(`/api/categories/lookup?domain=${encodeURIComponent(lookupText)}`)); }
    catch (err) { setLookupError((err as Error).message); }
  };

  const name = (id: string) => data?.find((c) => c.id === id)?.name ?? id;

  return (
    <div>
      <div className="detail-head">
        <div>
          <h2>Categorii de site-uri</h2>
          <p className="muted small">
            Liste publice, întreținute de comunitatea de securitate. Serverul NetGuard le descarcă zilnic, le verifică și le
            transmite agenților (integritatea fiecărei liste e garantată prin hash-ul din politica semnată).
            O categorie se blochează din <a href="#/rules">Politici</a> → „Blocare categorie de site-uri”.
          </p>
        </div>
        {isAdmin && (
          <div className="actions">
            <button onClick={refresh} disabled={refreshing}><RefreshCw size={14} className={refreshing ? "spin" : ""} /> {refreshing ? "Se descarcă…" : "Actualizează acum"}</button>
          </div>
        )}
      </div>

      <form className="card lookup" onSubmit={check}>
        <Search size={16} />
        <input value={lookupText} onChange={(e) => setLookupText(e.target.value)} placeholder="Verifică un site: ex. bet365.com sau https://exemplu.ro/pagina" />
        <button type="submit" className="primary" disabled={!lookupText.trim()}>Verifică</button>
        {lookup && (
          <div className="lookup-result">
            {lookup.matches.length === 0
              ? <span><b className="mono">{lookup.domain}</b> nu apare în nicio categorie.</span>
              : <span><b className="mono">{lookup.domain}</b> apare în: {lookup.matches.map((m) => (
                <button type="button" key={m.category} className="cat-chip" onClick={() => setSelected(m.category)}>
                  {name(m.category)}{m.matchedDomain !== lookup.domain && <span className="muted"> (prin {m.matchedDomain})</span>}
                </button>
              ))}</span>}
          </div>
        )}
        {lookupError && <div className="lookup-result"><ErrorBox error={lookupError} /></div>}
      </form>

      <ErrorBox error={error} />
      {data && (
        <div className="cat-grid">
          {data.map((c) => (
            <button key={c.id} className={`cat-card ${current?.id === c.id ? "active" : ""}`} onClick={() => setSelected(c.id)}>
              <div className="cat-card-head">
                <b>{c.name}</b>
                {c.rules > 0 && <span className="badge bad" title="Reguli active care o blochează">blocată</span>}
              </div>
              <div className="cat-count">{c.count > 0 ? c.count.toLocaleString("ro-RO") : "–"} <span className="muted small">domenii</span></div>
              <div className="muted small">{c.source}</div>
              <div className="small">
                {c.error ? <span className="bad-text">eroare la descărcare</span>
                  : c.updatedAt ? <span className="muted">actualizată {fmtDateTime(c.updatedAt)}</span> : <span className="muted">nedescărcată</span>}
                {c.blocked7d > 0 && <span className="muted"> · {c.blocked7d.toLocaleString("ro-RO")} blocări / 7 zile</span>}
              </div>
            </button>
          ))}
        </div>
      )}

      {current && <CategoryPanel key={current.id} c={current} />}
    </div>
  );
}

function CategoryPanel({ c }: { c: CategoryDetail }) {
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(0);
  const domains = useAsync(() => api<DomainPage>(`/api/categories/${c.id}/domains?q=${encodeURIComponent(query)}&skip=${page * PAGE}&take=${PAGE}`), [c.id, query, page]);
  const stats = useAsync(() => api<Stats>(`/api/categories/${c.id}/stats?days=7`), [c.id]);

  useEffect(() => {
    const t = setTimeout(() => { setQuery(q); setPage(0); }, 300);
    return () => clearTimeout(t);
  }, [q]);

  const pages = domains.data ? Math.ceil(domains.data.matches / PAGE) : 0;

  return (
    <div className="cat-panel">
      <div className="card">
        <div className="detail-head" style={{ marginBottom: 8 }}>
          <h3 style={{ margin: 0 }}>{c.name}</h3>
          <div className="actions">
            <a className="btn" href={`/api/categories/${c.id}/download`}><Download size={14} /> Descarcă lista (.txt)</a>
            <a className="btn" href="#/rules"><ShieldBan size={14} /> Blochează din Politici</a>
          </div>
        </div>
        <p>{c.description}</p>
        {c.note && <div className="cat-note"><AlertTriangle size={16} /> <span>{c.note}</span></div>}
        {c.error && <div className="error">Ultima descărcare a eșuat: {c.error}</div>}

        <dl className="cat-facts">
          <dt>Domenii în listă</dt><dd>{c.count.toLocaleString("ro-RO")}</dd>
          <dt>Furnizor listă</dt><dd>{c.source}</dd>
          <dt>Pagina proiectului</dt><dd><a href={c.homepage} target="_blank" rel="noreferrer noopener">{c.homepage.replace(/^https?:\/\//, "")} <ExternalLink size={12} /></a></dd>
          <dt>Fișierul descărcat</dt><dd className="mono small break">{c.url}</dd>
          <dt>Actualizare la sursă</dt><dd>{c.frequency || "–"}; serverul NetGuard verifică la 24 de ore</dd>
          <dt>Ultima descărcare</dt><dd>{c.updatedAt ? fmtDateTime(c.updatedAt) : "–"}</dd>
          <dt>SHA-256</dt><dd className="mono small break">{c.sha256 ?? "–"}</dd>
          <dt>Utilizare</dt><dd>{c.rules > 0 ? `${c.rules} reguli active (${c.scopes.join(", ")})` : "nicio regulă activă"}</dd>
        </dl>

        <h4>Surse originale</h4>
        <Table className="compact">
          <thead><tr><th>Listă</th><th>Licență</th></tr></thead>
          <tbody>
            {c.origins.map((o) => (
              <tr key={o.name}>
                <td><a href={o.homepage} target="_blank" rel="noreferrer noopener">{o.name} <ExternalLink size={11} /></a></td>
                <td className={/necomercial|NC/.test(o.license) ? "warn-text" : ""}>{o.license}</td>
              </tr>
            ))}
          </tbody>
        </Table>
      </div>

      <div className="cat-cols">
        <div className="card">
          <h4 style={{ marginTop: 0 }}>Blocări în ultimele 7 zile {stats.data && <span className="muted">({stats.data.total.toLocaleString("ro-RO")})</span>}</h4>
          {stats.data && stats.data.total === 0 && <Empty>Nicio blocare înregistrată (categoria nu e blocată sau nu a fost accesată).</Empty>}
          {stats.data && stats.data.total > 0 && (
            <div className="cat-stats">
              <Table className="compact">
                <thead><tr><th>Site</th><th>Blocări</th></tr></thead>
                <tbody>{stats.data.topDomains.map((d) => <tr key={d.name}><td className="mono">{d.name}</td><td>{d.count}</td></tr>)}</tbody>
              </Table>
              <Table className="compact">
                <thead><tr><th>Stație</th><th>Blocări</th></tr></thead>
                <tbody>{stats.data.topStations.map((s) => (
                  <tr key={s.agentId}><td><a href={`#/endpoints/${s.agentId}`}>{s.hostname}</a></td><td>{s.count}</td></tr>
                ))}</tbody>
              </Table>
            </div>
          )}
        </div>

        <div className="card">
          <h4 style={{ marginTop: 0 }}>Conținutul listei</h4>
          <input className="cat-search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Caută în listă (ex. casino, bet, tiktok)…" />
          <ErrorBox error={domains.error} />
          {domains.data && (
            <>
              <div className="muted small" style={{ margin: "6px 0" }}>
                {query ? `${domains.data.matches.toLocaleString("ro-RO")} rezultate din ${domains.data.total.toLocaleString("ro-RO")}`
                  : `${domains.data.total.toLocaleString("ro-RO")} domenii`}
                {pages > 1 && ` · pagina ${page + 1} din ${pages}`}
              </div>
              <div className="domain-list mono">
                {domains.data.items.map((d) => <div key={d}>{d}</div>)}
                {domains.data.items.length === 0 && <span className="muted">Nimic găsit.</span>}
              </div>
              {pages > 1 && (
                <div className="actions" style={{ marginTop: 8 }}>
                  <button disabled={page === 0} onClick={() => setPage(page - 1)}>← Anterioare</button>
                  <button disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Următoare →</button>
                </div>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}

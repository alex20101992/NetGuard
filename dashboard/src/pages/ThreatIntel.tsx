import { useEffect, useState } from "react";
import { ExternalLink, Search } from "lucide-react";
import { ago, api, countryName, fmtDateTime } from "../api";
import { Empty, ErrorBox, useAsync } from "../components";
import { Table } from "../table";

interface Feed {
  slug: string; name: string; category: string; description: string; homepage: string; terms: string; frequency: string;
  url: string; detailsUrl?: string | null; block: boolean;
  entries: number; ips: number; networks: number; addresses: number; updatedAt?: string | null; error?: string | null;
  topCountries: { country: string; entries: number; addresses: number }[];
  topOrgs: { asn: number; org: string; entries: number; addresses: number }[];
  malware: { name: string; entries: number }[];
}
interface Entry {
  value: string; isNetwork: boolean; size: number; country?: string | null; asn?: number | null; org?: string | null;
  malware?: string | null; port?: number | null; status?: string | null; hostname?: string | null;
  firstSeen?: string | null; lastOnline?: string | null; sblId?: string | null; rir?: string | null;
}
interface Contact {
  ip: string; feed: string; category: string; country?: string | null; asn?: number | null; org?: string | null;
  connections: number; lastSeen: string; stations: string[]; processes: string[]; ports: number[]; inbound: boolean;
}
interface Lookup {
  ip: string; country?: string | null; asn?: number | null; org?: string | null;
  feeds: { feed: string; category: string; block: boolean; entry: string; malware?: string | null; sblId?: string | null; status?: string | null }[];
}

const nf = (n: number) => n.toLocaleString("ro-RO");
const PAGE = 100;

function Country({ code }: { code?: string | null }) {
  if (!code) return <span className="muted">–</span>;
  return <span title={countryName(code)}><b className="mono">{code}</b> <span className="muted small">{countryName(code)}</span></span>;
}

export default function ThreatIntel() {
  const { data, error } = useAsync(() => api<Feed[]>("/api/threatintel/feeds"), []);
  const contacts = useAsync(() => api<Contact[]>("/api/threatintel/contacts?days=30"), []);
  const [slug, setSlug] = useState<string | null>(null);
  const feed = data?.find((f) => f.slug === (slug ?? data[0]?.slug)) ?? null;

  return (
    <div>
      <h2>Threat intelligence</h2>
      <p className="muted small">
        Liste publice de IP-uri și rețele malițioase, descărcate de server la 12 ore. Orice conexiune a unei stații cu ele
        generează o alertă; opțional, sunt blocate automat pe toate stațiile (<a href="#/settings">Setări → Threat intelligence</a>).
        Țara și organizația (ASN) vin din baza GeoIP locală a serverului.
      </p>

      <LookupCard />

      <ContactsCard contacts={contacts.data} error={contacts.error ?? null} />

      <ErrorBox error={error} />
      {data && (
        <div className="cat-grid">
          {data.map((f) => (
            <button key={f.slug} className={`cat-card ${feed?.slug === f.slug ? "active" : ""}`} onClick={() => setSlug(f.slug)}>
              <div className="cat-card-head"><b>{f.name}</b>{f.block ? <span className="badge bad">blocabil</span> : <span className="badge">doar alertă</span>}</div>
              <div className="cat-count">{nf(f.entries)} <span className="muted small">{f.networks > 0 ? "rețele" : "IP-uri"}</span></div>
              <div className="muted small">{f.category}</div>
              <div className="small muted">
                {f.networks > 0 && <>{nf(f.addresses)} adrese · </>}
                {f.updatedAt ? `actualizat ${ago(f.updatedAt)}` : "nedescărcat"}
                {f.error && <span className="bad-text"> · eroare</span>}
              </div>
            </button>
          ))}
        </div>
      )}
      {feed && <FeedPanel key={feed.slug} feed={feed} />}
    </div>
  );
}

function LookupCard() {
  const [ip, setIp] = useState("");
  const [res, setRes] = useState<Lookup | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const check = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null); setRes(null);
    try { setRes(await api<Lookup>(`/api/threatintel/lookup?ip=${encodeURIComponent(ip.trim())}`)); }
    catch (x) { setErr((x as Error).message); }
  };
  return (
    <form className="card lookup" onSubmit={check}>
      <Search size={16} />
      <input value={ip} onChange={(e) => setIp(e.target.value)} placeholder="Verifică un IP: ex. 162.243.103.246" />
      <button type="submit" className="primary" disabled={!ip.trim()}>Verifică</button>
      {err && <div className="lookup-result"><ErrorBox error={err} /></div>}
      {res && (
        <div className="lookup-result">
          <b className="mono">{res.ip}</b> · <Country code={res.country} />{res.org && <> · {res.org} <span className="muted">(AS{res.asn})</span></>}
          {res.feeds.length === 0
            ? <div className="muted">Nu apare în nicio listă.</div>
            : res.feeds.map((f) => (
              <div key={f.feed} className="bad-text">
                ⚠ {f.feed}: {f.category}{f.entry !== res.ip && <> (rețeaua <span className="mono">{f.entry}</span>)</>}
                {f.malware && <> · malware <b>{f.malware}</b></>}{f.sblId && <> · dosar Spamhaus {f.sblId}</>}
                {f.block ? " · blocabil" : " · doar alertă"}
              </div>
            ))}
        </div>
      )}
    </form>
  );
}

function ContactsCard({ contacts, error }: { contacts?: Contact[] | null; error?: string | null }) {
  return (
    <div className="card">
      <h3 style={{ marginTop: 0 }}>Contactate din rețeaua voastră <span className="muted small">ultimele 30 de zile</span></h3>
      <ErrorBox error={error ?? null} />
      {contacts && contacts.length === 0 && <Empty>Nicio stație nu a comunicat cu adrese din aceste liste.</Empty>}
      {contacts && contacts.length > 0 && (
        <div className="table-wrap">
          <Table>
            <thead><tr><th>IP</th><th>Listă</th><th>Țară</th><th>Organizație</th><th>Stații</th><th>Aplicații</th><th>Conexiuni</th><th>Ultima dată</th></tr></thead>
            <tbody>
              {contacts.map((c) => (
                <tr key={c.ip}>
                  <td className="mono">{c.ip}{c.inbound && <span className="badge warnb" title="Și conexiuni de intrare">intrare</span>}</td>
                  <td className="small">{c.feed}<div className="muted">{c.category}</div></td>
                  <td><Country code={c.country} /></td>
                  <td className="small">{c.org ?? "–"}{c.asn && <span className="muted"> AS{c.asn}</span>}</td>
                  <td className="small">{c.stations.join(", ")}</td>
                  <td className="small">{c.processes.join(", ") || "–"}<div className="muted">port {c.ports.join(", ")}</div></td>
                  <td>{nf(c.connections)}</td>
                  <td className="small" title={fmtDateTime(c.lastSeen)}>{ago(c.lastSeen)}</td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      )}
    </div>
  );
}

function BarList({ title, rows, onPick, picked }: {
  title: string; rows: { key: string; label: React.ReactNode; value: number; sub?: string }[];
  onPick: (key: string) => void; picked: string;
}) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <div className="card">
      <h4 style={{ marginTop: 0 }}>{title}</h4>
      {rows.length === 0 && <div className="muted small">Fără date (baza GeoIP / ASN indisponibilă?).</div>}
      <div className="hbars">
        {rows.map((r) => (
          <button key={r.key} className={`hbar-row compact ${picked === r.key ? "active" : ""}`} onClick={() => onPick(picked === r.key ? "" : r.key)}
            title={r.sub}>
            <span className="hbar-label">{r.label}</span>
            <span className="hbar-track"><span className="hbar-fill" style={{ width: `${Math.max(1, (r.value / max) * 100)}%` }} /></span>
            <span className="hbar-value">{nf(r.value)}</span>
          </button>
        ))}
      </div>
    </div>
  );
}

function FeedPanel({ feed }: { feed: Feed }) {
  const [q, setQ] = useState("");
  const [query, setQuery] = useState("");
  const [country, setCountry] = useState("");
  const [asn, setAsn] = useState("");
  const [page, setPage] = useState(0);
  const entries = useAsync(() => api<{ matches: number; items: Entry[] }>(
    `/api/threatintel/feeds/${feed.slug}/entries?q=${encodeURIComponent(query)}&country=${country}${asn ? `&asn=${asn}` : ""}&skip=${page * PAGE}&take=${PAGE}`),
    [feed.slug, query, country, asn, page]);
  useEffect(() => { const t = setTimeout(() => { setQuery(q); setPage(0); }, 300); return () => clearTimeout(t); }, [q]);
  useEffect(() => setPage(0), [country, asn]);
  const pages = entries.data ? Math.ceil(entries.data.matches / PAGE) : 0;
  const isFeodo = feed.malware.length > 0;
  const isNet = feed.networks > 0;

  return (
    <div className="cat-panel">
      <div className="card">
        <h3 style={{ marginTop: 0 }}>{feed.name}</h3>
        <p>{feed.description}</p>
        <dl className="cat-facts">
          <dt>Ce conține</dt><dd>{nf(feed.ips)} IP-uri{feed.networks > 0 && <>, {nf(feed.networks)} rețele ({nf(feed.addresses)} adrese)</>}</dd>
          <dt>Pagina sursei</dt><dd><a href={feed.homepage} target="_blank" rel="noreferrer noopener">{feed.homepage.replace(/^https?:\/\//, "")} <ExternalLink size={12} /></a></dd>
          <dt>Fișier descărcat</dt><dd className="mono small break">{feed.url}{feed.detailsUrl && <><br />{feed.detailsUrl}</>}</dd>
          <dt>Actualizare</dt><dd>{feed.frequency}; serverul NetGuard descarcă la 12 ore · ultima: {feed.updatedAt ? fmtDateTime(feed.updatedAt) : "–"}</dd>
          <dt>Condiții de utilizare</dt><dd>{feed.terms}</dd>
          <dt>Acțiune</dt><dd>{feed.block ? "alertă + blocare (dacă blocarea automată e activă)" : "doar alertă (nu se blochează)"}</dd>
        </dl>
        {feed.error && <div className="error">Ultima descărcare a eșuat: {feed.error}</div>}
      </div>

      <div className={isFeodo ? "grid3" : "cat-cols"}>
        <BarList title={`Țări (după ${isNet ? "rețele" : "IP-uri"})`} picked={country} onPick={setCountry}
          rows={feed.topCountries.map((c) => ({ key: c.country, label: <>{c.country} · {countryName(c.country)}</>, value: c.entries,
            sub: isNet ? `${nf(c.addresses)} adrese` : undefined }))} />
        <BarList title="Organizații (ASN)" picked={asn} onPick={setAsn}
          rows={feed.topOrgs.map((o) => ({ key: String(o.asn), label: <>{o.org} <span className="muted">AS{o.asn}</span></>, value: o.entries,
            sub: isNet ? `${nf(o.addresses)} adrese` : undefined }))} />
        {isFeodo && <BarList title="Familii de malware" picked={q} onPick={(k) => setQ(k)}
          rows={feed.malware.map((m) => ({ key: m.name, label: m.name, value: m.entries }))} />}
      </div>

      <div className="card">
        <div className="toolbar">
          <div className="search-box"><Search size={14} />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder={isFeodo ? "Caută IP, organizație, malware…" : "Caută IP, organizație, dosar SBL…"} />
          </div>
          {country && <button className="badge" onClick={() => setCountry("")}>țara {country} ✕</button>}
          {asn && <button className="badge" onClick={() => setAsn("")}>AS{asn} ✕</button>}
          {entries.data && <span className="muted small">{nf(entries.data.matches)} rezultate{pages > 1 && ` · pagina ${page + 1} din ${pages}`}</span>}
        </div>
        <ErrorBox error={entries.error} />
        {entries.data && (
          <div className="table-wrap">
            <Table>
              <thead><tr>
                <th>{isNet ? "Rețea" : "IP"}</th>{isNet && <th>Adrese</th>}<th>Țară</th><th>Organizație</th>
                {isFeodo && <><th>Malware</th><th>Port</th><th>Stare</th><th>Prima apariție</th></>}
                {feed.slug === "spamhausdrop" && <><th>Dosar Spamhaus</th><th>Registru</th></>}
              </tr></thead>
              <tbody>
                {entries.data.items.map((e) => (
                  <tr key={e.value}>
                    <td className="mono">{e.value}{e.hostname && <div className="muted small">{e.hostname}</div>}</td>
                    {isNet && <td>{nf(e.size)}</td>}
                    <td><Country code={e.country} /></td>
                    <td className="small">
                      {e.org ?? (e.isNetwork
                        ? <span className="muted" title="Rețeaua nu e anunțată public (BGP) de niciun operator – tipic pentru blocurile deturnate sau „parcate” de infractori">fără ASN (neanunțată)</span>
                        : "–")}
                      {e.asn && <span className="muted"> AS{e.asn}</span>}
                    </td>
                    {isFeodo && <>
                      <td>{e.malware ? <b>{e.malware}</b> : <span className="muted">–</span>}</td>
                      <td>{e.port ?? "–"}</td>
                      <td>{e.status ? <span className={`badge ${e.status === "online" ? "bad" : ""}`}>{e.status === "online" ? "activ" : "inactiv"}</span> : "–"}</td>
                      <td className="small">{e.firstSeen ?? "–"}</td>
                    </>}
                    {feed.slug === "spamhausdrop" && <><td className="mono small">{e.sblId ?? "–"}</td><td className="small">{e.rir ?? "–"}</td></>}
                  </tr>
                ))}
              </tbody>
            </Table>
            {entries.data.items.length === 0 && <Empty>Nimic găsit.</Empty>}
          </div>
        )}
        {pages > 1 && (
          <div className="actions" style={{ marginTop: 8 }}>
            <button disabled={page === 0} onClick={() => setPage(page - 1)}>← Anterioare</button>
            <button disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Următoare →</button>
          </div>
        )}
      </div>
    </div>
  );
}

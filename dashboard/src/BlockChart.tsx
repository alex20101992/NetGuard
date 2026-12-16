import { useEffect, useMemo, useState } from "react";
import { X } from "lucide-react";
import { ago, api, fmtDateTime } from "./api";
import { ErrorBox, useAsync } from "./components";

interface BlockGroup { key: string; label: string; count: number; sites: number; stations: number }
interface BlockStats { days: number; total: number; groups: BlockGroup[] }
interface BlockDetail {
  key: string; label: string; days: number;
  items: { domain: string; agentId: string; hostname: string; count: number; lastSeen: string; process: string; reason?: string | null }[];
  byStation: { hostname: string; count: number; sites: number }[];
}

const PERIODS: [number, string][] = [[1, "24 de ore"], [7, "7 zile"], [30, "30 de zile"]];
const nf = (n: number) => n.toLocaleString("ro-RO");

/**
 * Histograma blocărilor de site-uri pe categorii, pe toate stațiile. O singură serie (o culoare), bare orizontale
 * (etichetele sunt lungi), valoarea la capătul barei; trecerea cu mouse-ul arată detaliile, clicul deschide tabelul.
 */
export default function BlockChart() {
  const [days, setDays] = useState(7);
  const { data, error, reload } = useAsync(() => api<BlockStats>(`/api/stats/blocks?days=${days}`), [days]);
  const [selected, setSelected] = useState<string | null>(null);
  const [hover, setHover] = useState<{ g: BlockGroup; x: number; y: number } | null>(null);

  useEffect(() => {
    const t = setInterval(reload, 30000);
    return () => clearInterval(t);
  }, [reload]);

  const max = Math.max(1, ...(data?.groups ?? []).map((g) => g.count));
  const sel = data?.groups.find((g) => g.key === selected) ?? null;

  return (
    <div className="card block-chart">
      <div className="chart-head">
        <div>
          <h3 style={{ margin: 0 }}>Blocări de site-uri pe categorii</h3>
          <div className="muted small">
            Toate stațiile · {data ? `${nf(data.total)} încercări de acces blocate` : "…"} · clic pe o bară pentru detalii
          </div>
        </div>
        <div className="seg">
          {PERIODS.map(([d, label]) => (
            <button key={d} className={days === d ? "active" : ""} onClick={() => setDays(d)}>{label}</button>
          ))}
        </div>
      </div>
      <ErrorBox error={error} />

      {data && (
        <div className="hbars" role="list" onMouseLeave={() => setHover(null)}>
          {data.groups.map((g) => {
            const active = selected === g.key;
            return (
              <button
                key={g.key}
                role="listitem"
                className={`hbar-row ${active ? "active" : ""} ${selected && !active ? "dim" : ""} ${g.count === 0 ? "zero" : ""}`}
                onClick={() => setSelected(active ? null : g.key)}
                onMouseMove={(e) => setHover({ g, x: e.clientX, y: e.clientY })}
                aria-pressed={active}
                aria-label={`${g.label}: ${g.count} blocări, ${g.sites} site-uri, ${g.stations} stații`}
              >
                <span className="hbar-label">{g.label}</span>
                <span className="hbar-track">
                  {g.count > 0 && <span className="hbar-fill" style={{ width: `${Math.max(0.6, (g.count / max) * 100)}%` }} />}
                </span>
                <span className="hbar-value">{nf(g.count)}</span>
              </button>
            );
          })}
        </div>
      )}

      {hover && (
        <div className="chart-tip" style={{ left: hover.x + 14, top: hover.y + 12 }}>
          <b>{hover.g.label}</b>
          <div>{nf(hover.g.count)} blocări</div>
          <div className="muted">{nf(hover.g.sites)} site-uri · {nf(hover.g.stations)} stații</div>
        </div>
      )}

      {sel && <BlockDetails key={`${sel.key}-${days}`} group={sel} days={days} onClose={() => setSelected(null)} />}
    </div>
  );
}

function BlockDetails({ group, days, onClose }: { group: BlockGroup; days: number; onClose: () => void }) {
  const { data, error } = useAsync(() => api<BlockDetail>(`/api/stats/blocks/details?key=${encodeURIComponent(group.key)}&days=${days}`), [group.key, days]);
  const [q, setQ] = useState("");
  const [station, setStation] = useState("");
  const rows = useMemo(() => (data?.items ?? []).filter((r) =>
    (!station || r.hostname === station) && (!q || `${r.domain} ${r.process}`.toLowerCase().includes(q.toLowerCase()))), [data, q, station]);

  return (
    <div className="block-details">
      <div className="chart-head">
        <div>
          <h4 style={{ margin: 0 }}>{group.label}</h4>
          <div className="muted small">{nf(group.count)} blocări · {nf(group.sites)} site-uri · {nf(group.stations)} stații · ultimele {PERIODS.find((p) => p[0] === days)?.[1]}</div>
        </div>
        <button className="btn-icon" onClick={onClose} title="Închide detaliile"><X size={16} /></button>
      </div>
      <ErrorBox error={error} />
      {data && data.items.length === 0 && <div className="muted small">Nicio blocare în această perioadă.</div>}
      {data && data.items.length > 0 && (
        <>
          <div className="toolbar">
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Caută site sau aplicație…" />
            <select value={station} onChange={(e) => setStation(e.target.value)}>
              <option value="">Toate stațiile ({data.byStation.length})</option>
              {data.byStation.map((s) => <option key={s.hostname} value={s.hostname}>{s.hostname} – {nf(s.count)} blocări</option>)}
            </select>
            <span className="muted small">{nf(rows.length)} rânduri</span>
          </div>
          <div className="table-wrap block-table">
            <table>
              <thead><tr><th>Site</th><th>Stație</th><th style={{ textAlign: "right" }}>Blocări</th><th>Ultima dată</th><th>Aplicație</th>{group.key !== "cat:ads" && <th>Detaliu</th>}</tr></thead>
              <tbody>
                {rows.slice(0, 500).map((r) => (
                  <tr key={r.domain + r.agentId}>
                    <td className="mono">{r.domain}</td>
                    <td><a href={`#/endpoints/${r.agentId}`}>{r.hostname}</a></td>
                    <td style={{ textAlign: "right" }}>{nf(r.count)}</td>
                    <td className="small" title={fmtDateTime(r.lastSeen)}>{ago(r.lastSeen)}</td>
                    <td className="small">{r.process || <span className="muted">–</span>}</td>
                    {group.key !== "cat:ads" && <td className="small muted">{r.reason ?? ""}</td>}
                  </tr>
                ))}
              </tbody>
            </table>
            {rows.length > 500 && <div className="muted small" style={{ padding: 8 }}>Se afișează primele 500 de rânduri; folosește căutarea sau filtrul de stație.</div>}
          </div>
        </>
      )}
    </div>
  );
}

import { useEffect, useMemo, useState } from "react";
import { api, fmtDateTime, fmtTime, type DnsQuery } from "../api";
import { BlockDialog, Empty, ErrorBox, useAgents, type BlockTarget } from "../components";
import { BlockedFilter, matchesBlocked, PeriodPicker, periodRange, rangeQuery, type Period } from "../Filters";
import { subscribe, type LiveDns } from "../live";
import { Table } from "../table";

const LIMIT = 1000;

export default function Dns() {
  const { agents } = useAgents();
  const [rows, setRows] = useState<LiveDns[]>([]);
  const [agentId, setAgentId] = useState("");
  const [q, setQ] = useState("");
  const [blocked, setBlocked] = useState("");
  const [period, setPeriod] = useState<Period>({ preset: "today" });
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [block, setBlock] = useState<BlockTarget | null>(null);
  const [liveCount, setLiveCount] = useState(0);
  const range = useMemo(() => periodRange(period), [period]);
  const isToday = period.preset !== "custom" || !range.to;
  const host = (id?: string) => agents.find((a) => a.id === id)?.hostname ?? "";

  // Istoric din server (filtrat pe perioadă, stație și categorie)
  useEffect(() => {
    setLoading(true);
    setError(null);
    api<DnsQuery[]>(`/api/dns?limit=${LIMIT}${agentId ? `&agentId=${agentId}` : ""}${blocked ? `&blocked=${blocked}` : ""}${rangeQuery(range)}`)
      .then((d) => setRows(d.map((x) => ({ ...x, agentId: x.agentId!, hostname: host(x.agentId), key: `h${x.id}` }))))
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, [agentId, blocked, range.from, range.to, agents.length]); // eslint-disable-line react-hooks/exhaustive-deps

  // Flux live: doar dacă perioada include momentul actual; aceleași filtre
  useEffect(() => {
    if (!isToday) return;
    return subscribe({
      dns: (items) => {
        const keep = items.filter((x) => (!agentId || x.agentId === agentId) && matchesBlocked(x.blockedBy, blocked));
        if (keep.length === 0) return;
        setRows((prev) => [...keep.slice().reverse(), ...prev].slice(0, 3000));
        if (keep.some((x) => x.blockedBy)) setLiveCount((n) => n + 1);
      },
    });
  }, [agentId, blocked, isToday]);

  const filtered = useMemo(() => {
    const term = q.trim().toLowerCase();
    return rows.filter((r) => !term || r.queryName.includes(term) || r.processName.toLowerCase().includes(term));
  }, [rows, q]);

  return (
    <div>
      <h2>Site-uri accesate (DNS)</h2>
      <div className="toolbar">
        <PeriodPicker value={period} onChange={setPeriod} />
      </div>
      <BlockedFilter agentId={agentId || undefined} range={range} value={blocked} onChange={setBlocked} refreshKey={liveCount} />
      <div className="toolbar">
        <select value={agentId} onChange={(e) => setAgentId(e.target.value)}>
          <option value="">Toate stațiile</option>
          {agents.map((a) => <option key={a.id} value={a.id}>{a.hostname}</option>)}
        </select>
        <input placeholder="Caută domeniu sau aplicație…" value={q} onChange={(e) => setQ(e.target.value)} />
        <span className="muted small">
          {loading ? "Se încarcă…" : `${filtered.length.toLocaleString("ro-RO")} interogări`}
          {rows.length >= LIMIT && ` (cele mai recente ${LIMIT.toLocaleString("ro-RO")}; restrânge perioada sau filtrul pentru mai vechi)`}
          {isToday && " · live"}
        </span>
      </div>
      <ErrorBox error={error} />
      {filtered.length === 0 ? <Empty>{loading ? "Se încarcă…" : "Nicio interogare DNS pentru filtrele alese."}</Empty> : (
        <div className="table-wrap">
          <Table noSearch>
            <thead><tr><th>Ora</th><th>Stație</th><th>Domeniu</th><th>Aplicație</th><th>Rezultat</th><th /></tr></thead>
            <tbody>
              {filtered.map((d) => (
                <tr key={d.key}>
                  <td className="mono" title={fmtDateTime(d.timestamp)}>{period.preset === "today" ? fmtTime(d.timestamp) : fmtDateTime(d.timestamp)}</td>
                  <td>{d.hostname || host(d.agentId)}</td>
                  <td><b>{d.queryName}</b></td>
                  <td>{d.processName}</td>
                  <td className="small mono">
                    {d.blockedBy
                      ? <span className="badge bad" title="Blocat de filtrul DNS NetGuard">⛔ blocat – {d.blockedBy}</span>
                      : d.results || <span className="muted">fără rezultat ({d.status})</span>}
                  </td>
                  <td>
                    <button className="btn-icon danger" title="Blochează site-ul"
                      onClick={() => setBlock({ domain: d.queryName, agentId: d.agentId, hostname: d.hostname || host(d.agentId) })}>⛔</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      )}
      {block && <BlockDialog target={block} onClose={() => setBlock(null)} />}
    </div>
  );
}

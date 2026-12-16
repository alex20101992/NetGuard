import { useEffect } from "react";
import { ago, api, countryName, fmtBytes, portLabel, type Alert, type GeoInfo, type Stats } from "../api";
import { ErrorBox, SeverityBadge, useAsync } from "../components";
import { subscribe } from "../live";
import BlockChart from "../BlockChart";
import { Table } from "../table";

function Tile({ label, value, sub, tone }: { label: string; value: number | string; sub?: string; tone?: string }) {
  return (
    <div className={`tile ${tone ?? ""}`}>
      <div className="tile-label">{label}</div>
      <div className="tile-value">{value}</div>
      {sub && <div className="tile-sub">{sub}</div>}
    </div>
  );
}

function TopList({ title, items, format }: { title: string; items: { name: string; count: number }[]; format?: (n: number) => string }) {
  const max = Math.max(1, ...items.map((i) => i.count));
  return (
    <div className="card">
      <h3>{title}</h3>
      {items.length === 0 && <div className="muted">Fără date încă.</div>}
      {items.map((i) => (
        <div className="bar-row" key={i.name}>
          <div className="bar-label" title={i.name}>{i.name}</div>
          <div className="bar-track"><div className="bar-fill" style={{ width: `${(i.count / max) * 100}%` }} /></div>
          <div className="bar-count">{format ? format(i.count) : i.count}</div>
        </div>
      ))}
    </div>
  );
}

export default function Overview() {
  const { data, error, reload } = useAsync(() => api<Stats>("/api/stats"), []);
  const alerts = useAsync(() => api<Alert[]>("/api/alerts?status=New&limit=8"), []);
  const geo = useAsync(() => api<GeoInfo>("/api/geoip"), []);
  useEffect(() => {
    const t = setInterval(reload, 10000);
    const unsub = subscribe({ alertsChanged: alerts.reload });
    return () => {
      clearInterval(t);
      unsub();
    };
  }, [reload, alerts.reload]);

  return (
    <div>
      <h2>Privire de ansamblu <span className="muted small">ultimele 24h</span></h2>
      <ErrorBox error={error} />
      {data && (
        <>
          <div className="tiles">
            <Tile label="Stații online" value={`${data.agentsOnline} / ${data.agentsTotal}`}
              tone={data.agentsOnline < data.agentsTotal ? "warn" : "ok"} />
            <Tile label="Conexiuni noi" value={data.connections24h.toLocaleString("ro-RO")} />
            <Tile label="Conexiuni de intrare" value={data.inbound24h.toLocaleString("ro-RO")}
              tone={data.inbound24h > 0 ? "warn" : undefined} />
            <Tile label="Interogări DNS" value={data.dnsQueries24h.toLocaleString("ro-RO")} />
            <Tile label="Reguli active" value={data.activeRules} />
            <Tile label="Alerte noi" value={data.openAlerts} tone={data.openAlerts > 0 ? "bad" : "ok"} />
            <Tile label="Trafic ↑ / ↓" value={fmtBytes(data.bytesSent24h)} sub={`primit: ${fmtBytes(data.bytesReceived24h)}`} />
          </div>
          {(alerts.data ?? []).length > 0 && (
            <div className="card">
              <h3>Alerte noi <a href="#/alerts" className="small">vezi toate →</a></h3>
              <Table>
                <tbody>
                  {alerts.data!.map((a) => (
                    <tr key={a.id} className="clickable" onClick={() => (window.location.hash = "/alerts")}>
                      <td style={{ width: 90 }}><SeverityBadge s={a.severity} /></td>
                      <td className="wrap">{a.title}</td>
                      <td className="small">{a.hostname}</td>
                      <td className="small muted">{ago(a.lastSeen)}</td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            </div>
          )}
          <BlockChart />
          <div className="grid3">
            <TopList title="Top aplicații (conexiuni)" items={data.topProcesses} />
            <TopList title="Top destinații" items={data.topRemote} />
            <TopList title="Top porturi destinație"
              items={data.topPorts.map((p) => ({ name: portLabel(p.port), count: p.count }))} />
            <TopList title="Top aplicații după date trimise" items={data.topUpload.filter((x) => x.count > 0)} format={fmtBytes} />
            <TopList title="Top organizații (cine deține IP-urile)"
              items={(geo.data?.topOrganizations ?? []).map((o) => ({ name: o.org, count: o.connections }))} />
            <TopList title="Top țări destinație (conexiuni)"
              items={(geo.data?.topCountries ?? []).map((c) => ({ name: `${c.country} · ${countryName(c.country)}`, count: c.connections }))} />
          </div>
        </>
      )}
    </div>
  );
}

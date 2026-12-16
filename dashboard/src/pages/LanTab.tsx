import { Fragment, useMemo, useState } from "react";
import { ArrowDownLeft, ArrowUpRight, ChevronDown, ChevronRight, Monitor, Network, Radio, ShieldAlert, ShieldOff, Unlock } from "lucide-react";
import { ago, api, fmtBytes, fmtDateTime, type ConnectionEvent } from "../api";
import { useMe } from "../auth";
import { BlockDialog, type BlockTarget, Empty, ErrorBox, useAsync } from "../components";
import { Table } from "../table";

interface Service { name: string; description: string; usefulness: string; advice: string; windowsService?: string | null; windowsServiceLabel?: string | null }
interface Flow {
  direction: string; protocol: string; port: number; peerPort: number; process: string; processPath?: string | null; count: number;
  first: string; last: string; bytesSent: number; bytesReceived: number; service: Service; localAddress: string;
}
interface Peer {
  address: string; kind: "local" | "multicast" | "broadcast"; name?: string | null; stationId?: string | null; connections: number; inbound: number; outbound: number;
  firstSeen: string; lastSeen: string; bytesSent: number; bytesReceived: number; usefulness: string; processes: string[]; flows: Flow[];
}
interface ServiceRow { port: number; protocol: string; direction: string; service: Service; connections: number; peers: number; processes: string[]; lastSeen: string }
interface LanRule { id: number; type: string; value: string; direction: string; protocol: string; description?: string | null; scope: string }
interface LanData {
  since: string; until: string; agentIp?: string | null; peers: Peer[]; services: ServiceRow[]; rules: LanRule[];
  totals: { peers: number; groups: number; connections: number; inbound: number; risky: number };
}

export const USEFULNESS: Record<string, { label: string; cls: string; hint: string }> = {
  necesar: { label: "necesar", cls: "good", hint: "Fără el stația nu funcționează normal în rețea" },
  util: { label: "util", cls: "sev-low", hint: "Folosit des și legitim" },
  optional: { label: "opțional", cls: "", hint: "Facilitate de confort (descoperirea dispozitivelor); poate fi oprit fără efecte la birou" },
  necunoscut: { label: "de verificat", cls: "", hint: "Port fără serviciu standard: verifică aplicația" },
  nerecomandat: { label: "nerecomandat", cls: "warnb", hint: "Protocol vechi sau ușor de abuzat: de oprit unde nu e folosit" },
  risc: { label: "risc", cls: "bad", hint: "Acces de la distanță la stație: permis doar conștient" },
};
const Useful = ({ u }: { u: string }) => <span className={`badge ${USEFULNESS[u]?.cls ?? ""}`} title={USEFULNESS[u]?.hint}>{USEFULNESS[u]?.label ?? u}</span>;
const Dir = ({ d }: { d: string }) => d === "Inbound"
  ? <span className="badge warnb" title="Conexiune de intrare: alt dispozitiv s-a conectat la această stație"><ArrowDownLeft size={11} /> intrare</span>
  : <span className="badge" title="Conexiune de ieșire: această stație s-a conectat la alt dispozitiv"><ArrowUpRight size={11} /> ieșire</span>;
const KIND: Record<string, string> = { local: "", multicast: "multicast", broadcast: "broadcast" };
const PERIODS: [number, string][] = [[1, "1 oră"], [24, "24 de ore"], [24 * 7, "7 zile"], [24 * 30, "30 de zile"]];

/** Conexiunea sintetică pentru dialogul de blocare (IP, port, aplicație). */
const asConn = (peer: Peer, f: Flow): ConnectionEvent => ({
  timestamp: f.last, eventType: "Opened", protocol: f.protocol as ConnectionEvent["protocol"], direction: f.direction as ConnectionEvent["direction"],
  localAddress: f.localAddress, localPort: f.direction === "Inbound" ? f.port : f.peerPort, remoteAddress: peer.address,
  remotePort: f.direction === "Inbound" ? f.peerPort : f.port, state: "", pid: 0, processName: f.process, processPath: f.processPath,
});

export function LanTab({ agentId, hostname }: { agentId: string; hostname: string }) {
  const { canOperate } = useMe();
  const [hours, setHours] = useState(24);
  const data = useAsync(() => api<LanData>(`/api/agents/${agentId}/lan?hours=${hours}`), [agentId, hours]);
  const [block, setBlock] = useState<BlockTarget | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [q, setQ] = useState("");
  const [dir, setDir] = useState("all");
  const [useful, setUseful] = useState("all");
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const d = data.data;

  const rules = d?.rules ?? [];
  const ipRules = (address: string) => rules.filter((r) => r.type === "BlockIp" && r.value === address);
  const portRules = (port: number, protocol: string) =>
    rules.filter((r) => r.type === "BlockPort" && r.value.split(/[,\s]+/).some((v) => {
      const [a, b] = v.split("-").map(Number);
      return b ? port >= a && port <= b : port === a;
    }) && (r.protocol === "Any" || r.protocol === protocol));
  const appRules = (path?: string | null) => path ? rules.filter((r) => r.type === "BlockApp" && r.value.toLowerCase() === path.toLowerCase()) : [];

  const peers = useMemo(() => (d?.peers ?? []).filter((p) => {
    if (dir === "in" && p.inbound === 0) return false;
    if (dir === "out" && p.outbound === 0) return false;
    if (useful !== "all" && !p.flows.some((f) => f.service.usefulness === useful)) return false;
    const s = q.trim().toLowerCase();
    return !s || p.address.includes(s) || (p.name ?? "").toLowerCase().includes(s) || p.processes.some((x) => x.toLowerCase().includes(s))
      || p.flows.some((f) => String(f.port) === s || f.service.name.toLowerCase().includes(s));
  }), [d, dir, useful, q]);

  const unblock = async (r: LanRule) => {
    if (!confirm(`Ștergi regula de blocare „${r.type === "BlockIp" ? "IP " : r.type === "BlockPort" ? "port " : "aplicație "}${r.value}” (${r.scope})?`)) return;
    try { await api(`/api/rules/${r.id}`, "DELETE"); data.reload(); } catch (e) { setMsg({ ok: false, text: (e as Error).message }); }
  };
  const disableService = async (svc: Service) => {
    if (!svc.windowsService) return;
    if (!confirm(`Oprești și dezactivezi serviciul Windows „${svc.windowsServiceLabel}” (${svc.windowsService}) pe ${hostname}?\n\n${svc.advice}`)) return;
    setMsg(null);
    try {
      await api(`/api/agents/${agentId}/task-action`, "POST", { kind: "service", op: "stop", name: svc.windowsService });
      await api(`/api/agents/${agentId}/task-action`, "POST", { kind: "service", op: "startup", name: svc.windowsService, value: "disabled" });
      setMsg({ ok: true, text: `Comenzile au fost trimise: serviciul ${svc.windowsServiceLabel} va fi oprit și dezactivat în câteva secunde (vezi tabul Servicii).` });
    } catch (e) { setMsg({ ok: false, text: (e as Error).message }); }
  };

  const Blocked = ({ list }: { list: LanRule[] }) => list.length === 0 ? null : (
    <>{list.map((r) => (
      <span key={r.id} className="badge bad" title={`${r.description ?? "Regulă de blocare"} · ${r.scope}`} style={{ marginLeft: 4 }}>
        <ShieldOff size={11} /> blocat{r.scope !== "stația" ? ` (${r.scope})` : ""}
        {canOperate && <button className="link small" title="Șterge blocarea" onClick={(e) => { e.stopPropagation(); unblock(r); }} style={{ marginLeft: 4 }}><Unlock size={11} /></button>}
      </span>
    ))}</>
  );

  return (
    <div>
      <p className="muted small" style={{ marginTop: 0 }}>
        Dispozitivele din <b>rețeaua locală</b> cu care stația a comunicat (alte calculatoare, imprimante, routere, televizoare) și grupurile
        multicast / broadcast prin care Windows își caută dispozitivele. Pentru fiecare serviciu vezi ce este, cât de util e la birou și ce
        poți face: blochezi adresa, portul sau aplicația, ori dezactivezi serviciul Windows care face traficul.
      </p>
      <div className="toolbar">
        <div className="seg">
          {PERIODS.map(([h, l]) => <button key={h} className={hours === h ? "active" : ""} onClick={() => setHours(h)}>{l}</button>)}
        </div>
        <button onClick={data.reload}>Reîncarcă</button>
      </div>
      <ErrorBox error={data.error} />
      {msg && <div className={msg.ok ? "banner-ok" : "error"}>{msg.text}</div>}
      {!d && !data.error && <div className="muted">Se încarcă…</div>}
      {d && (
        <>
          <div className="task-stats" style={{ marginBottom: 12 }}>
            <div className="stat"><Monitor size={16} /><div><b>{d.totals.peers}</b><span>Dispozitive locale{d.agentIp ? ` · stația: ${d.agentIp}` : ""}</span></div></div>
            <div className="stat"><Radio size={16} /><div><b>{d.totals.groups}</b><span>Grupuri multicast / broadcast</span></div></div>
            <div className="stat"><Network size={16} /><div><b>{d.totals.connections.toLocaleString("ro-RO")}</b><span>Conexiuni · {d.totals.inbound.toLocaleString("ro-RO")} de intrare</span></div></div>
            <div className="stat"><ShieldAlert size={16} /><div><b className={d.totals.risky > 0 ? "warn-text" : ""}>{d.totals.risky}</b><span>Adrese cu servicii riscante / nerecomandate</span></div></div>
          </div>

          <div className="card">
            <h3 style={{ marginTop: 0 }}>Servicii folosite în rețeaua locală</h3>
            {d.services.length === 0 ? <Empty>Nicio conexiune în rețeaua locală în perioada aleasă.</Empty> : (
              <div className="table-wrap">
                <Table className="lan-table">
                  <thead><tr><th>Serviciu</th><th>Utilitate</th><th>Conexiuni</th><th>Adrese</th><th>Aplicații</th><th>Ce înseamnă / ce poți face</th><th /></tr></thead>
                  <tbody>
                    {d.services.map((s) => {
                      const blocked = portRules(s.port, s.protocol);
                      return (
                        <tr key={`${s.port}-${s.protocol}-${s.direction}`}>
                          <td><b>{s.service.name}</b><div className="muted small mono">{s.port}/{s.protocol.toUpperCase()} <Dir d={s.direction} /></div><Blocked list={blocked} /></td>
                          <td><Useful u={s.service.usefulness} /></td>
                          <td>{s.connections.toLocaleString("ro-RO")}<div className="muted small" title={fmtDateTime(s.lastSeen)}>{ago(s.lastSeen)}</div></td>
                          <td>{s.peers}</td>
                          <td className="small">{s.processes.join(", ")}</td>
                          <td className="small wrap-cell">{s.service.description}<div className="muted">{s.service.advice}</div></td>
                          <td className="nowrap">
                            {canOperate && blocked.length === 0 && (
                              <button className="small" title="Blochează portul (alegi stația, grupul sau toate stațiile)"
                                onClick={() => {
                                  const peer = d.peers.find((p) => p.flows.some((f) => f.port === s.port && f.protocol === s.protocol))!;
                                  const f = peer.flows.find((x) => x.port === s.port && x.protocol === s.protocol)!;
                                  setBlock({ conn: asConn(peer, f), agentId, hostname });
                                }}>⛔ Blochează</button>
                            )}
                            {canOperate && s.service.windowsService && (
                              <button className="small" style={{ marginLeft: 4 }} title={`Oprește și dezactivează serviciul ${s.service.windowsServiceLabel}`} onClick={() => disableService(s.service)}>
                                Dezactivează serviciul
                              </button>
                            )}
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </Table>
              </div>
            )}
          </div>

          <div className="card">
            <div className="detail-head" style={{ marginBottom: 8 }}>
              <h3 style={{ margin: 0 }}>Adrese din rețeaua locală ({peers.length})</h3>
            </div>
            <div className="toolbar">
              <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Caută IP, nume, aplicație, port…" />
              <div className="seg">
                {[["all", "toate"], ["out", "ieșire"], ["in", "intrare"]].map(([k, l]) => <button key={k} className={dir === k ? "active" : ""} onClick={() => setDir(k)}>{l}</button>)}
              </div>
              <select value={useful} onChange={(e) => setUseful(e.target.value)}>
                <option value="all">orice utilitate</option>
                {Object.entries(USEFULNESS).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
              </select>
            </div>
            {peers.length === 0 ? <Empty>Nicio adresă locală pentru filtrul ales.</Empty> : (
              <div className="table-wrap">
                <Table noSearch className="lan-table">
                  <thead><tr><th /><th>Adresă</th><th>Conexiuni</th><th>Porturi / servicii</th><th>Aplicații</th><th>Ultima</th><th>Utilitate</th><th /></tr></thead>
                  <tbody>
                    {peers.map((p) => {
                      const isOpen = open === p.address;
                      return (
                        <Fragment key={p.address}>
                          <tr className="clickable" onClick={() => setOpen(isOpen ? null : p.address)}>
                            <td>{isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</td>
                            <td>
                              <span className="mono">{p.address}</span>{KIND[p.kind] && <span className="badge" style={{ marginLeft: 4 }}>{KIND[p.kind]}</span>}
                              <Blocked list={ipRules(p.address)} />
                              {p.name && <div className="muted small">{p.stationId ? <a href={`#/endpoints/${p.stationId}`} onClick={(e) => e.stopPropagation()}><Monitor size={11} /> {p.name} (stație NetGuard)</a> : p.name}</div>}
                            </td>
                            <td>{p.connections.toLocaleString("ro-RO")}<div className="muted small">{p.outbound > 0 && <>↑ {p.outbound}</>}{p.inbound > 0 && <span className="warn-text"> ↓ {p.inbound}</span>}</div></td>
                            <td className="wrap-cell">
                              {p.flows.map((f) => (
                                <span key={`${f.direction}-${f.port}-${f.protocol}-${f.process}`} className={`badge ${USEFULNESS[f.service.usefulness]?.cls ?? ""}`} style={{ margin: "0 4px 4px 0" }}
                                  title={`${f.service.name} – ${USEFULNESS[f.service.usefulness]?.label}`}>
                                  {f.direction === "Inbound" ? "↓" : "↑"} {f.port}/{f.protocol.toUpperCase()} · {f.service.name.split(" (")[0]}
                                </span>
                              ))}
                            </td>
                            <td className="small">{p.processes.join(", ")}</td>
                            <td className="small nowrap" title={fmtDateTime(p.lastSeen)}>{ago(p.lastSeen)}</td>
                            <td><Useful u={p.usefulness} /></td>
                            <td className="nowrap">
                              {canOperate && ipRules(p.address).length === 0 && p.kind === "local" && (
                                <button className="btn-icon danger" title="Blochează adresa, portul sau aplicația"
                                  onClick={(e) => { e.stopPropagation(); setBlock({ conn: asConn(p, p.flows[0]), agentId, hostname }); }}>⛔</button>
                              )}
                            </td>
                          </tr>
                          {isOpen && (
                            <tr className="details-row">
                              <td />
                              <td colSpan={7}>
                                <div className="muted small" style={{ marginBottom: 6 }}>
                                  Prima conexiune {fmtDateTime(p.firstSeen)} · ultima {fmtDateTime(p.lastSeen)} · trimis {fmtBytes(p.bytesSent)} · primit {fmtBytes(p.bytesReceived)}
                                </div>
                                <Table className="lan-table inner">
                                  <thead><tr><th>Direcție</th><th>Port</th><th>Serviciu</th><th>Aplicația de pe stație</th><th>Conexiuni</th><th>Trafic</th><th>Recomandare</th><th /></tr></thead>
                                  <tbody>
                                    {p.flows.map((f) => {
                                      const blocked = [...portRules(f.port, f.protocol), ...appRules(f.processPath)];
                                      return (
                                        <tr key={`${f.direction}-${f.port}-${f.protocol}-${f.process}`}>
                                          <td><Dir d={f.direction} /></td>
                                          <td className="mono small">
                                            {f.port}/{f.protocol.toUpperCase()}
                                            <div className="muted" title={f.direction === "Inbound" ? "Portul de pe dispozitivul care s-a conectat" : "Portul local folosit de stație"}>
                                              {f.direction === "Inbound" ? `de la portul ${f.peerPort}` : `din portul local ${f.peerPort}`}
                                            </div>
                                          </td>
                                          <td className="small wrap-cell"><b>{f.service.name}</b> <Useful u={f.service.usefulness} /><div className="muted">{f.service.description}</div></td>
                                          <td className="small wrap-cell"><b>{f.process}</b>{f.processPath && <div className="muted mono">{f.processPath}</div>}<Blocked list={blocked} /></td>
                                          <td>{f.count.toLocaleString("ro-RO")}<div className="muted small">{ago(f.first)} – {ago(f.last)}</div></td>
                                          <td className="small nowrap">↑ {fmtBytes(f.bytesSent)}<br />↓ {fmtBytes(f.bytesReceived)}</td>
                                          <td className="small wrap-cell">{f.service.advice}</td>
                                          <td className="nowrap">
                                            {canOperate && <button className="btn-icon danger" title="Blochează (adresa, portul sau aplicația)" onClick={() => setBlock({ conn: asConn(p, f), agentId, hostname })}>⛔</button>}
                                          </td>
                                        </tr>
                                      );
                                    })}
                                  </tbody>
                                </Table>
                              </td>
                            </tr>
                          )}
                        </Fragment>
                      );
                    })}
                  </tbody>
                </Table>
              </div>
            )}
          </div>
        </>
      )}
      {block && <BlockDialog target={block} onClose={(created) => { setBlock(null); if (created) data.reload(); }} />}
    </div>
  );
}

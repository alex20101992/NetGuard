import { useEffect, useMemo, useState } from "react";
import {
  ago, api, fmtDateTime, RULE_LABELS,
  type Agent, type CategoryStatus, type ConnectionEvent, type DnsQuery, type Group, type Rule, type Snapshot,
} from "../api";
import {
  BlockDialog, ConnTable, Empty, ErrorBox, GroupChip, OnlineDot, Port, RuleScope, rulesForAgent, useAgents, useAsync,
  useGroups, type BlockTarget,
} from "../components";
import { QuickRuleForm } from "./Groups";
import { AppControlTab } from "./AppControl";
import { AutorunsList, LaunchControlCard, ProcessPanel } from "./Processes";
import { AllowlistTab } from "./Allowlist";
import { ServicesTab, TaskManagerTab } from "./TaskManager";
import { ExecFoldersTab } from "./ExecFolders";
import { LanTab } from "./LanTab";
import { BlockedFilter, PeriodPicker, periodRange, rangeQuery, type Period } from "../Filters";
import { useMe } from "../auth";
import { subscribe } from "../live";
import { Table } from "../table";

export function EndpointList({ navigate }: { navigate: (path: string) => void }) {
  const { agents } = useAgents();
  const { groups } = useGroups();
  const [groupFilter, setGroupFilter] = useState("");
  const shown = agents.filter((a) => !groupFilter
    || (groupFilter === "none" ? a.groupIds.length === 0 : a.groupIds.includes(Number(groupFilter))));

  return (
    <div>
      <h2>Stații (endpoints)</h2>
      {groups.length > 0 && agents.length > 0 && (
        <div className="toolbar">
          <label className="field inline">
            <span>Grup</span>
            <select value={groupFilter} onChange={(e) => setGroupFilter(e.target.value)}>
              <option value="">Toate stațiile ({agents.length})</option>
              {groups.map((g) => <option key={g.id} value={g.id}>{g.name} ({g.agentIds.length})</option>)}
              <option value="none">Fără grup</option>
            </select>
          </label>
          <a href="#/groups" className="small">Gestionează grupurile →</a>
        </div>
      )}
      {agents.length === 0 ? (
        <Empty>
          Nicio stație înrolată. Instalează agentul pe un calculator folosind tokenul din <a href="#/settings">Setări</a>.
        </Empty>
      ) : (
        <div className="table-wrap">
          <Table>
            <thead>
              <tr>
                <th />
                <th>Stație</th>
                <th>Grupuri</th>
                <th>Utilizator</th>
                <th>IP</th>
                <th>Sistem</th>
                <th>Agent</th>
                <th>Ultima activitate</th>
                <th>Politică</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((a) => (
                <tr key={a.id} className="clickable" onClick={() => navigate(`/endpoints/${a.id}`)}>
                  <td><OnlineDot online={a.online} /></td>
                  <td><b>{a.hostname}</b>{a.hasCertificate && <span className="cc" title={`Certificat mTLS valabil până la ${a.certNotAfter ? fmtDateTime(a.certNotAfter) : "?"}`}>🔒 mTLS</span>}</td>
                  <td><GroupChips ids={a.groupIds} groups={groups} /></td>
                  <td>{a.loggedUser ?? <span className="muted">–</span>}</td>
                  <td className="mono">{a.lastIp}</td>
                  <td className="small">{a.osVersion}</td>
                  <td>{a.agentVersion}</td>
                  <td title={fmtDateTime(a.lastSeen)}>{ago(a.lastSeen)}</td>
                  <td><PolicyStatus agent={a} /></td>
                </tr>
              ))}
            </tbody>
          </Table>
        </div>
      )}
    </div>
  );
}

function GroupChips({ ids, groups }: { ids: number[]; groups: Group[] }) {
  const list = groups.filter((g) => ids.includes(g.id));
  if (list.length === 0) return <span className="muted">–</span>;
  return <span className="chip-row">{list.map((g) => <GroupChip key={g.id} group={g} small />)}</span>;
}

function AgentGroupsDialog({ agent, groups, onClose }: { agent: Agent; groups: Group[]; onClose: () => void }) {
  const [selected, setSelected] = useState<Set<number>>(new Set(groups.filter((g) => g.agentIds.includes(agent.id)).map((g) => g.id)));
  const [error, setError] = useState<string | null>(null);
  const flip = (id: number) => setSelected((s) => {
    const n = new Set(s);
    if (n.has(id)) n.delete(id); else n.add(id);
    return n;
  });
  const save = async () => {
    try {
      await api(`/api/agents/${agent.id}/groups`, "PUT", { groupIds: [...selected] });
      onClose();
    } catch (e) {
      setError((e as Error).message);
    }
  };
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <h3>Grupurile stației {agent.hostname}</h3>
        {groups.length === 0 ? (
          <Empty>Nu există grupuri. Creează-le din pagina <a href="#/groups">Grupuri</a>.</Empty>
        ) : (
          <div className="member-picker">
            {groups.map((g) => (
              <label key={g.id} className={`option ${selected.has(g.id) ? "selected" : ""}`}>
                <input type="checkbox" checked={selected.has(g.id)} onChange={() => flip(g.id)} />
                <GroupChip group={g} small /> <span className="muted small">{g.ruleCount} reguli · {g.agentIds.length} stații</span>
              </label>
            ))}
          </div>
        )}
        <ErrorBox error={error} />
        <div className="modal-actions">
          <button onClick={onClose}>Anulează</button>
          {groups.length > 0 && <button className="primary" onClick={save}>Salvează</button>}
        </div>
      </div>
    </div>
  );
}

function PolicyStatus({ agent }: { agent: Agent }) {
  if (agent.policyError) return <span className="badge bad" title={agent.policyError}>eroare</span>;
  return agent.policyInSync
    ? <span className="badge good">aplicată</span>
    : <span className="badge warnb">în așteptare</span>;
}

type Tab = "open" | "listen" | "history" | "lan" | "dns" | "apps" | "allowlist" | "execfolders" | "processes" | "taskmgr" | "services" | "interfaces" | "rules";

export function EndpointDetail({ id, navigate }: { id: string; navigate: (p: string) => void }) {
  const { canOperate, isAdmin } = useMe();
  const [tab, setTab] = useState<Tab>("open");
  const [block, setBlock] = useState<BlockTarget | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [groupsOpen, setGroupsOpen] = useState(false);
  const { agents } = useAgents();
  const { groups, reload: reloadGroups } = useGroups();
  const { data: categories } = useAsync(() => api<CategoryStatus[]>("/api/categories"), []);
  const detail = useAsync(() => api<{ agent: Agent; snapshot: Snapshot | null }>(`/api/agents/${id}`), [id]);
  const rules = useAsync(() => api<Rule[]>("/api/rules"), [id]);
  // Perioada se aplică la Istoric conexiuni, DNS și traficul din Aplicații
  const [period, setPeriod] = useState<Period>({ preset: "today" });
  const range = useMemo(() => periodRange(period), [period]);
  const [blocked, setBlocked] = useState("");
  const history = useAsync(() => api<ConnectionEvent[]>(`/api/connections?agentId=${id}&limit=1000${rangeQuery(range)}`), [id, tab, range.from, range.to]);
  const dns = useAsync(() => api<DnsQuery[]>(`/api/dns?agentId=${id}&limit=1000${blocked ? `&blocked=${blocked}` : ""}${rangeQuery(range)}`),
    [id, tab, range.from, range.to, blocked]);

  useEffect(() => {
    const t = setInterval(detail.reload, 10000);
    const unsub = subscribe({ rules: rules.reload });
    return () => {
      clearInterval(t);
      unsub();
    };
  }, [detail.reload, rules.reload]);

  const agent = detail.data?.agent;
  const snap = detail.data?.snapshot;
  const agentRules = rulesForAgent(rules.data ?? [], id, groups);
  const myGroups = groups.filter((g) => g.agentIds.includes(id));
  const isolation = (rules.data ?? []).find((r) => r.agentId === id && r.type === "Isolate" && r.enabled);

  const toggleIsolation = async () => {
    setError(null);
    try {
      if (isolation) {
        await api(`/api/rules/${isolation.id}`, "DELETE");
      } else {
        if (!confirm(`Izolezi ${agent?.hostname}? Stația va pierde accesul la rețea, cu excepția serverului NetGuard.`)) return;
        await api("/api/rules", "POST", { type: "Isolate", value: "isolate", agentId: id, description: "Izolare din dashboard" });
      }
      rules.reload();
    } catch (e) {
      setError((e as Error).message);
    }
  };

  const revoke = async () => {
    if (!confirm(`Revoci stația ${agent?.hostname}? Agentul va trebui reînrolat, iar regulile ei specifice se șterg.`)) return;
    try {
      await api(`/api/agents/${id}`, "DELETE");
      navigate("/endpoints");
    } catch (e) {
      setError((e as Error).message);
    }
  };

  if (detail.error) return <ErrorBox error={detail.error} />;
  if (!agent) return <div className="muted">Se încarcă…</div>;

  const withAgent = <T extends object>(rows: T[]) => rows.map((r) => ({ ...r, agentId: id, hostname: agent.hostname }));

  return (
    <div>
      <div className="detail-head">
        <div>
          <a href="#/endpoints" className="muted small">← Stații</a>
          <h2><OnlineDot online={agent.online} /> {agent.hostname}</h2>
          <div className="muted small">
            {agent.loggedUser ?? "niciun utilizator logat"} · {agent.lastIp} · {agent.osVersion} · agent {agent.agentVersion} ·
            ultima activitate {ago(agent.lastSeen)}
          </div>
          <div className="chip-row" style={{ marginTop: 6 }}>
            {myGroups.length === 0 ? <span className="muted small">Fără grup</span> : myGroups.map((g) => <GroupChip key={g.id} group={g} small />)}
            {canOperate && <button className="link small" onClick={() => setGroupsOpen(true)}>modifică grupurile</button>}
          </div>
          {agent.policyError && <div className="error">Eroare la aplicarea politicii: {agent.policyError}</div>}
          {isolation && <div className="banner-danger">🔒 Stația este IZOLATĂ de rețea</div>}
        </div>
        <div className="actions">
          {canOperate && (
            <button className={isolation ? "primary" : "danger"} onClick={toggleIsolation}>
              {isolation ? "🔓 Scoate din izolare" : "🔒 Izolează stația"}
            </button>
          )}
          {isAdmin && <button onClick={revoke}>Revocă</button>}
        </div>
      </div>
      <ErrorBox error={error} />

      <div className="tabs">
        {([
          ["open", `Conexiuni deschise (${snap?.openConnections.length ?? 0})`],
          ["listen", `Porturi în ascultare (${snap?.listeningPorts.length ?? 0})`],
          ["history", "Istoric conexiuni"],
          ["lan", "Rețea locală"],
          ["dns", "DNS / site-uri"],
          ["apps", "Aplicații și internet"],
          ["allowlist", "Aplicații permise"],
          ["execfolders", "Execuție interzisă"],
          ["processes", "Procese și terminale"],
          ["taskmgr", "Manager de activități"],
          ["services", "Servicii"],
          ["interfaces", "Interfețe rețea"],
          ["rules", `Reguli (${agentRules.length})`],
        ] as [Tab, string][]).map(([k, label]) => (
          <button key={k} className={tab === k ? "active" : ""} onClick={() => setTab(k)}>{label}</button>
        ))}
      </div>

      {tab === "open" && (snap
        ? <ConnTable rows={withAgent(snap.openConnections)} onBlock={setBlock} />
        : <Empty>Instantaneul nu a fost primit încă.</Empty>)}

      {tab === "listen" && (snap ? (
        <div className="table-wrap">
          <Table>
            <thead><tr><th>Proto</th><th>Adresă</th><th>Port</th><th>Aplicație</th><th>Expunere</th><th /></tr></thead>
            <tbody>
              {snap.listeningPorts
                .slice()
                .sort((a, b) => a.localPort - b.localPort)
                .map((p, i) => {
                  const exposed = p.localAddress !== "127.0.0.1" && p.localAddress !== "::1";
                  return (
                    <tr key={i}>
                      <td>{p.protocol.toUpperCase()}</td>
                      <td className="mono">{p.localAddress}</td>
                      <td><Port port={p.localPort} /></td>
                      <td title={p.processPath ?? undefined}>{p.processName} <span className="muted small">#{p.pid}</span></td>
                      <td>{exposed ? <span className="badge warnb">rețea</span> : <span className="badge">doar local</span>}</td>
                      <td>
                        <button className="btn-icon danger" title="Blochează accesul din exterior"
                          onClick={() => setBlock({ conn: p, agentId: id, hostname: agent.hostname })}>⛔</button>
                      </td>
                    </tr>
                  );
                })}
            </tbody>
          </Table>
        </div>
      ) : <Empty>Instantaneul nu a fost primit încă.</Empty>)}

      {tab === "processes" && <LaunchControlCard agentId={id} />}

      {(tab === "history" || tab === "dns" || tab === "apps" || tab === "processes") && (
        <div className="toolbar period-bar">
          <PeriodPicker value={period} onChange={setPeriod} />
          <span className="muted small">
            {tab === "history" && (history.data ? `${history.data.length.toLocaleString("ro-RO")} evenimente${history.data.length >= 1000 ? " (cele mai recente 1000)" : ""}` : "Se încarcă…")}
            {tab === "dns" && (dns.data ? `${dns.data.length.toLocaleString("ro-RO")} interogări${dns.data.length >= 1000 ? " (cele mai recente 1000)" : ""}` : "Se încarcă…")}
            {tab === "apps" && "trimis / primit în perioada aleasă"}
            {tab === "processes" && "procesele pornite în perioada aleasă"}
          </span>
        </div>
      )}

      {tab === "history" && <ConnTable rows={withAgent(history.data ?? [])} onBlock={setBlock} />}

      {tab === "dns" && (
        <div className="table-wrap">
          <BlockedFilter agentId={id} range={range} value={blocked} onChange={setBlocked} />
          <Table>
            <thead><tr><th>Ora</th><th>Domeniu</th><th>Aplicație</th><th>Rezultat</th><th /></tr></thead>
            <tbody>
              {(dns.data ?? []).map((d) => (
                <tr key={d.id}>
                  <td className="mono">{fmtDateTime(d.timestamp)}</td>
                  <td><b>{d.queryName}</b></td>
                  <td>{d.processName}</td>
                  <td className="small mono">
                    {d.blockedBy
                      ? <span className="badge bad" title="Blocat de filtrul DNS NetGuard">⛔ blocat – {d.blockedBy}</span>
                      : d.results || <span className="muted">status {d.status}</span>}
                  </td>
                  <td>
                    <button className="btn-icon danger" title="Blochează site-ul"
                      onClick={() => setBlock({ domain: d.queryName, agentId: id, hostname: agent.hostname })}>⛔</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </Table>
          {(dns.data ?? []).length === 0 && <Empty>Nicio interogare DNS pentru perioada și filtrul alese.</Empty>}
        </div>
      )}

      {tab === "apps" && <AppControlTab agentId={id} range={range} />}

      {tab === "allowlist" && <AllowlistTab agentId={id} />}

      {tab === "execfolders" && <ExecFoldersTab agentId={id} />}
      {tab === "lan" && <LanTab agentId={id} hostname={agent.hostname} />}

      {tab === "taskmgr" && <TaskManagerTab agentId={id} />}

      {tab === "services" && <ServicesTab agentId={id} />}

      {tab === "processes" && <><ProcessPanel agentId={id} range={range} /><AutorunsList agentId={id} /></>}

      {tab === "interfaces" && (
        <div className="cards">
          {(snap?.interfaces ?? []).map((n) => (
            <div className="card" key={n.name + n.mac}>
              <h3>{n.name} <span className={`badge ${n.status === "Up" ? "good" : ""}`}>{n.status}</span></h3>
              <div className="small muted">{n.description}</div>
              <div className="small">Tip: {n.type} · MAC: <span className="mono">{n.mac || "–"}</span></div>
              <div className="small mono">{n.addresses.join(", ")}</div>
            </div>
          ))}
        </div>
      )}

      {tab === "rules" && (
        <div className="table-wrap">
          {canOperate && (
            <div className="card">
              <h3>Regulă doar pentru {agent.hostname}</h3>
              <QuickRuleForm target={{ agentId: id }} categories={categories ?? []} onCreated={rules.reload}
                hint="Folosește „Excepție (permite site)” ca stația să aibă acces la un site blocat pe grupul ei sau global." />
            </div>
          )}
          <Table>
            <thead><tr><th>#</th><th>Tip</th><th>Valoare</th><th>Provine din</th><th>Stare</th></tr></thead>
            <tbody>
              {agentRules.map((r) => (
                <tr key={r.id}>
                  <td>{r.id}</td>
                  <td>{RULE_LABELS[r.type]}</td>
                  <td className="mono">{r.value}</td>
                  <td><RuleScope rule={r} agents={agents} groups={groups} /></td>
                  <td>{r.enabled ? <span className="badge good">activă</span> : <span className="badge">inactivă</span>}</td>
                </tr>
              ))}
            </tbody>
          </Table>
          <p className="muted small">Regulile se gestionează din pagina <a href="#/rules">Politici</a>.</p>
        </div>
      )}

      {groupsOpen && <AgentGroupsDialog agent={agent} groups={groups} onClose={() => { setGroupsOpen(false); reloadGroups(); }} />}
      {block && <BlockDialog target={block} onClose={(created) => { setBlock(null); if (created) rules.reload(); }} />}
    </div>
  );
}

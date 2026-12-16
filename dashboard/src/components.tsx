import { useCallback, useEffect, useRef, useState } from "react";
import {
  api, DIR_LABELS, fmtBytes, fmtTime, portLabel, RISKY_PORTS, SEVERITY_LABELS,
  type Agent, type ConnectionEvent, type CreateRule, type Direction, type Group, type Protocol, type Rule, type RuleType, type Severity,
  countryName, fmtDateTime, isPrivateIp } from "./api";
import { Building2, Boxes, Globe2, Monitor } from "lucide-react";
import { AppCell, AppDialog, useAppCatalog } from "./AppInfo";
import { useMe } from "./auth";
import { subscribe } from "./live";
import { Table } from "./table";

export function SeverityBadge({ s }: { s: Severity }) {
  return <span className={`badge sev-${s.toLowerCase()}`}>{SEVERITY_LABELS[s]}</span>;
}

// ───────────────────────── Hooks ─────────────────────────

/** Grupurile de stații, reîncărcate la schimbări (live). */
export function useGroups() {
  const [groups, setGroups] = useState<Group[]>([]);
  const load = useCallback(() => {
    api<Group[]>("/api/groups").then(setGroups).catch(() => {});
  }, []);
  useEffect(() => {
    load();
    return subscribe({ groups: load, rules: load });
  }, [load]);
  return { groups, reload: load };
}

// ───────────────────────── Ținta unei reguli: toate / grup / stație ─────────────────────────

/** "all" | "g:<id grup>" | "a:<id stație>" – codificare simplă pentru <select>. */
export type Scope = string;

export function scopeBody(scope: Scope): { agentId: string | null; groupId: number | null } {
  if (scope.startsWith("a:")) return { agentId: scope.slice(2), groupId: null };
  if (scope.startsWith("g:")) return { agentId: null, groupId: Number(scope.slice(2)) };
  return { agentId: null, groupId: null };
}

export const DEFAULT_GROUP_COLOR = "#6366f1";

export function GroupChip({ group, small }: { group: Pick<Group, "name" | "color">; small?: boolean }) {
  const c = group.color || DEFAULT_GROUP_COLOR;
  return (
    <span className={`group-chip ${small ? "sm" : ""}`} style={{ borderColor: c + "88", background: c + "22", color: c }}>
      <span className="dot" style={{ background: c }} />{group.name}
    </span>
  );
}

/** Ținta regulii, afișată ca etichetă (globe / grup colorat / stație). */
export function RuleScope({ rule, agents, groups }: { rule: Pick<Rule, "agentId" | "groupId">; agents: Agent[]; groups: Group[] }) {
  if (rule.groupId) {
    const g = groups.find((x) => x.id === rule.groupId);
    return g ? <GroupChip group={g} small /> : <span className="muted">grup #{rule.groupId}</span>;
  }
  if (rule.agentId) {
    const a = agents.find((x) => x.id === rule.agentId);
    return <span className="scope-tag"><Monitor size={13} /> {a?.hostname ?? rule.agentId.slice(0, 8)}</span>;
  }
  return <span className="scope-tag muted"><Globe2 size={13} /> Toate stațiile</span>;
}

export function ScopeSelect({ value, onChange, agents, groups, allowAll = true }: {
  value: Scope; onChange: (s: Scope) => void; agents: Agent[]; groups: Group[]; allowAll?: boolean;
}) {
  return (
    <select value={value} onChange={(e) => onChange(e.target.value)} required>
      {allowAll ? <option value="all">🌐 Toate stațiile</option> : <option value="">— alege grupul sau stația —</option>}
      {groups.length > 0 && (
        <optgroup label="Grupuri">
          {groups.map((g) => <option key={g.id} value={`g:${g.id}`}>▣ {g.name} ({g.agentIds.length} stații)</option>)}
        </optgroup>
      )}
      {agents.length > 0 && (
        <optgroup label="Stații individuale">
          {agents.map((a) => <option key={a.id} value={`a:${a.id}`}>🖥 {a.hostname}</option>)}
        </optgroup>
      )}
    </select>
  );
}

/** Regulile care se aplică efectiv unei stații: globale + ale grupurilor ei + individuale. */
export function rulesForAgent(rules: Rule[], agentId: string, groups: Group[]) {
  const mine = new Set(groups.filter((g) => g.agentIds.includes(agentId)).map((g) => g.id));
  return rules.filter((r) => r.agentId === agentId || (r.groupId != null && mine.has(r.groupId)) || (!r.agentId && r.groupId == null));
}

/** Lista de stații, reîmprospătată la evenimentele live (cu limitare la 1 cerere / 3s). */
export function useAgents() {
  const [agents, setAgents] = useState<Agent[]>([]);
  const pending = useRef(false);
  const last = useRef(0);

  const load = useCallback(() => {
    api<Agent[]>("/api/agents").then(setAgents).catch(() => {});
    last.current = Date.now();
  }, []);

  useEffect(() => {
    load();
    const unsub = subscribe({
      agents: () => {
        if (pending.current) return;
        const wait = Math.max(0, 3000 - (Date.now() - last.current));
        pending.current = true;
        setTimeout(() => {
          pending.current = false;
          load();
        }, wait);
      },
    });
    const timer = setInterval(load, 15000); // actualizează starea online/offline
    return () => {
      unsub();
      clearInterval(timer);
    };
  }, [load]);

  return { agents, reload: load };
}

export function useAsync<T>(fn: () => Promise<T>, deps: unknown[]) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const reload = useCallback(() => {
    setLoading(true);
    fn()
      .then((d) => {
        setData(d);
        setError(null);
      })
      .catch((e: Error) => setError(e.message))
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(reload, [reload]);
  return { data, error, loading, reload };
}

// ───────────────────────── Componente mici ─────────────────────────

export function DirBadge({ dir }: { dir: Direction }) {
  return <span className={`badge dir-${dir.toLowerCase()}`}>{DIR_LABELS[dir]}</span>;
}

export function OnlineDot({ online }: { online: boolean }) {
  return <span className={`dot ${online ? "on" : "off"}`} title={online ? "Online" : "Offline"} />;
}

export function Port({ port }: { port: number }) {
  if (!port) return <span className="muted">–</span>;
  return <span className={RISKY_PORTS.has(port) ? "risky" : undefined}>{portLabel(port)}</span>;
}

export function Remote({ c }: { c: ConnectionEvent }) {
  if (c.direction === "Listen") return <span className="muted">*</span>;
  const local = isPrivateIp(c.remoteAddress);
  const owner = c.asnOrg ?? (local ? "Rețea locală" : null);
  const tip = [c.remoteAddress, c.asn ? `AS${c.asn}` : null, c.asnOrg, c.country ? countryName(c.country) : null].filter(Boolean).join(" · ");
  return (
    <div className="remote" title={tip}>
      <div className="remote-main">
        {c.remoteDomain ? <b>{c.remoteDomain}</b> : <span className="mono">{c.remoteAddress}</span>}
        {c.remoteDomain && <span className="muted small mono"> {c.remoteAddress}</span>}
      </div>
      {(owner || c.country) && (
        <div className="remote-owner">
          {owner && <><Building2 size={12} className={local ? "lan" : undefined} /><span className={local ? "lan" : undefined}>{owner}</span></>}
          {c.country && <span className="cc" title={countryName(c.country)}>{c.country}</span>}
        </div>
      )}
    </div>
  );
}

export function ErrorBox({ error }: { error: string | null }) {
  return error ? <div className="error">{error}</div> : null;
}

export function Empty({ children }: { children: React.ReactNode }) {
  return <div className="empty">{children}</div>;
}

// ───────────────────────── Tabel de conexiuni ─────────────────────────

export type BlockTarget = {
  conn?: ConnectionEvent;
  domain?: string;
  agentId?: string;
  hostname?: string;
};

export function ConnTable({
  rows, showHost, onBlock,
}: {
  rows: (ConnectionEvent & { key?: string; hostname?: string; agentId?: string })[];
  showHost?: boolean;
  onBlock?: (t: BlockTarget) => void;
}) {
  const { canOperate } = useMe();
  const lookupApp = useAppCatalog();
  const [details, setDetails] = useState<(ConnectionEvent & { hostname?: string; agentId?: string }) | null>(null);
  if (!canOperate) onBlock = undefined;
  if (rows.length === 0) return <Empty>Nicio conexiune de afișat.</Empty>;
  return (
    <div className="table-wrap">
      <Table>
        <thead>
          <tr>
            <th>Ora</th>
            {showHost && <th>Stație</th>}
            <th>Aplicație</th>
            <th>Direcție</th>
            <th>Proto</th>
            <th>Local</th>
            <th>Destinație / Sursă</th>
            <th>Port remote</th>
            <th title="Octeți trimiși / primiți (la închiderea conexiunii, din ETW)">↑ / ↓</th>
            <th>Stare</th>
            {onBlock && <th />}
          </tr>
        </thead>
        <tbody>
          {rows.map((c, i) => (
            <tr key={c.key ?? c.id ?? i} className={c.eventType === "Closed" ? "closed" : undefined}>
              <td className="mono" data-sort={c.timestamp} title={fmtDateTime(c.timestamp)}>{fmtTime(c.timestamp)}</td>
              {showHost && <td>{c.hostname}</td>}
              <td><AppCell c={c} app={lookupApp(c.agentId, c.processPath)} onOpen={() => setDetails(c)} /></td>
              <td><DirBadge dir={c.direction} /></td>
              <td>{c.protocol.toUpperCase()}</td>
              <td className="mono">
                {c.localAddress}:<Port port={c.localPort} />
              </td>
              <td><Remote c={c} /></td>
              <td><Port port={c.remotePort} /></td>
              <td className="small mono">
                {c.bytesSent || c.bytesReceived ? `${fmtBytes(c.bytesSent)} / ${fmtBytes(c.bytesReceived)}` : <span className="muted">–</span>}
              </td>
              <td className="small" title={c.source === "etw" ? "Captat prin ETW (kernel)" : "Captat prin polling"}>
                {c.eventType === "Closed" ? "închisă" : c.state}
              </td>
              {onBlock && (
                <td>
                  <button className="btn-icon danger" title="Blochează…"
                    onClick={() => onBlock({ conn: c, agentId: c.agentId, hostname: c.hostname })}>
                    ⛔
                  </button>
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </Table>
      {details && (
        <AppDialog c={details} onClose={() => setDetails(null)}
          onBlock={onBlock ? () => { const d = details; setDetails(null); onBlock!({ conn: d, agentId: d.agentId, hostname: d.hostname }); } : undefined} />
      )}
    </div>
  );
}

// ───────────────────────── Dialog de blocare rapidă ─────────────────────────

interface Option {
  id: string;
  label: string;
  rule: CreateRule;
}

const SYSTEM_PROCESSES = new Set(["system", "svchost.exe", "lsass.exe", "services.exe", "wininit.exe", "csrss.exe", "smss.exe", "winlogon.exe", "dns.exe", "netguard.agent.exe"]);

function buildOptions(t: BlockTarget): Option[] {
  const opts: Option[] = [];
  const c = t.conn;
  if (t.domain) {
    opts.push({ id: "domain", label: `Site-ul ${t.domain} (și subdomeniile)`, rule: { type: "BlockDomain", value: t.domain } });
  }
  if (c) {
    const proto: Protocol = c.protocol === "Udp" ? "Udp" : "Tcp";
    if (c.remoteDomain) {
      const parts = c.remoteDomain.split(".");
      const root = parts.length > 2 ? parts.slice(-2).join(".") : c.remoteDomain;
      opts.push({ id: "domain", label: `Site-ul ${root} (și subdomeniile)`, rule: { type: "BlockDomain", value: root } });
    }
    if (c.direction === "Inbound") {
      opts.push({ id: "ip-in", label: `Conexiunile de intrare de la IP-ul ${c.remoteAddress}`, rule: { type: "BlockIp", value: c.remoteAddress, direction: "Inbound" } });
      opts.push({ id: "lport-in", label: `Portul local ${portLabel(c.localPort)} pentru intrare (${proto.toUpperCase()})`, rule: { type: "BlockPort", value: String(c.localPort), direction: "Inbound", protocol: proto } });
    } else if (c.direction === "Listen") {
      opts.push({ id: "lport-in", label: `Accesul din exterior la portul ${portLabel(c.localPort)} (${proto.toUpperCase()})`, rule: { type: "BlockPort", value: String(c.localPort), direction: "Inbound", protocol: proto } });
    } else {
      opts.push({ id: "ip-out", label: `Toate conexiunile către IP-ul ${c.remoteAddress}`, rule: { type: "BlockIp", value: c.remoteAddress, direction: "Both" } });
      opts.push({ id: "port-out", label: `Portul de destinație ${portLabel(c.remotePort)} (${proto.toUpperCase()}), către orice adresă`, rule: { type: "BlockPort", value: String(c.remotePort), direction: "Outbound", protocol: proto } });
    }
    // Procesele de sistem (svchost găzduiește zeci de servicii Windows): blocarea lor ar tăia rețeaua întregii stații
    if (c.processPath && !SYSTEM_PROCESSES.has(c.processName.toLowerCase())) {
      opts.push({ id: "app", label: `Accesul la rețea pentru aplicația ${c.processName}`, rule: { type: "BlockApp", value: c.processPath, direction: "Both" } });
    }
  }
  return opts;
}

export function BlockDialog({ target, onClose }: { target: BlockTarget; onClose: (created: boolean) => void }) {
  const options = buildOptions(target);
  const [selected, setSelected] = useState(options[0]?.id ?? "");
  const { groups } = useGroups();
  const agentGroups = target.agentId ? groups.filter((g) => g.agentIds.includes(target.agentId!)) : [];
  const [scope, setScope] = useState<Scope>(target.agentId ? `a:${target.agentId}` : "all");
  const [description, setDescription] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async () => {
    const opt = options.find((o) => o.id === selected);
    if (!opt) return;
    setBusy(true);
    setError(null);
    try {
      await api("/api/rules", "POST", {
        ...opt.rule,
        ...scopeBody(scope),
        description: description || undefined,
      });
      onClose(true);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={() => onClose(false)}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <h3>⛔ Blochează</h3>
        {options.length === 0 ? (
          <Empty>Nu există acțiuni de blocare pentru acest element.</Empty>
        ) : (
          <>
            <div className="options">
              {options.map((o) => (
                <label key={o.id} className={`option ${selected === o.id ? "selected" : ""}`}>
                  <input type="radio" name="opt" checked={selected === o.id} onChange={() => setSelected(o.id)} />
                  {o.label}
                </label>
              ))}
            </div>
            <div className="field">
              <span>Se aplică pe</span>
              <div className="seg wrap">
                {target.agentId && (
                  <button className={scope === `a:${target.agentId}` ? "active" : ""} onClick={() => setScope(`a:${target.agentId}`)}>
                    <Monitor size={13} /> Doar {target.hostname ?? "această stație"}
                  </button>
                )}
                {agentGroups.map((g) => (
                  <button key={g.id} className={scope === `g:${g.id}` ? "active" : ""} onClick={() => setScope(`g:${g.id}`)}>
                    <Boxes size={13} /> Grupul {g.name}
                  </button>
                ))}
                <button className={scope === "all" ? "active" : ""} onClick={() => setScope("all")}>
                  <Globe2 size={13} /> Toate stațiile
                </button>
              </div>
              {!target.agentId && groups.length > 0 && (
                <ScopeSelect value={scope} onChange={setScope} agents={[]} groups={groups} />
              )}
            </div>
            <label className="field">
              <span>Motiv (opțional, apare în audit)</span>
              <input value={description} onChange={(e) => setDescription(e.target.value)} maxLength={500} />
            </label>
          </>
        )}
        <ErrorBox error={error} />
        <div className="modal-actions">
          <button onClick={() => onClose(false)}>Anulează</button>
          {options.length > 0 && (
            <button className="primary danger" disabled={busy} onClick={submit}>
              {busy ? "Se aplică…" : "Blochează"}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

/** Mic ajutor: toate tipurile de reguli, pentru formulare. */
export const RULE_TYPES: RuleType[] = ["BlockDomain", "BlockCategory", "AllowDomain", "BlockIp", "BlockCountry", "BlockPort", "BlockApp", "BlockAppRun", "BlockExecFolder", "BlockLaunch", "Isolate"];

import { useEffect, useMemo, useRef, useState } from "react";
import type { Direction } from "../api";
import { BlockDialog, ConnTable, useAgents, type BlockTarget } from "../components";
import { subscribe, type LiveConnection } from "../live";

const MAX_ROWS = 1500;

export default function Live() {
  const { agents } = useAgents();
  const [rows, setRows] = useState<LiveConnection[]>([]);
  const [paused, setPaused] = useState(false);
  const [agentId, setAgentId] = useState("");
  const [dir, setDir] = useState<"" | Direction>("");
  const [q, setQ] = useState("");
  const [hideClosed, setHideClosed] = useState(true);
  const [block, setBlock] = useState<BlockTarget | null>(null);
  const pausedRef = useRef(paused);
  pausedRef.current = paused;

  useEffect(
    () =>
      subscribe({
        connections: (items) => {
          if (pausedRef.current) return;
          setRows((prev) => [...items.slice().reverse(), ...prev].slice(0, MAX_ROWS));
        },
      }),
    [],
  );

  const filtered = useMemo(() => {
    const term = q.trim().toLowerCase();
    return rows.filter(
      (r) =>
        (!agentId || r.agentId === agentId) &&
        (!dir || r.direction === dir) &&
        (!hideClosed || r.eventType !== "Closed") &&
        (!term ||
          r.processName.toLowerCase().includes(term) ||
          r.remoteAddress.includes(term) ||
          (r.remoteDomain ?? "").includes(term) ||
          String(r.remotePort) === term ||
          String(r.localPort) === term),
    );
  }, [rows, agentId, dir, q, hideClosed]);

  return (
    <div>
      <h2>Trafic live</h2>
      <div className="toolbar">
        <select value={agentId} onChange={(e) => setAgentId(e.target.value)}>
          <option value="">Toate stațiile</option>
          {agents.map((a) => <option key={a.id} value={a.id}>{a.hostname}</option>)}
        </select>
        <select value={dir} onChange={(e) => setDir(e.target.value as Direction | "")}>
          <option value="">Toate direcțiile</option>
          <option value="Outbound">Ieșire</option>
          <option value="Inbound">Intrare</option>
          <option value="Listen">Porturi noi în ascultare</option>
        </select>
        <input placeholder="Caută aplicație, IP, domeniu, port…" value={q} onChange={(e) => setQ(e.target.value)} />
        <label className="check">
          <input type="checkbox" checked={hideClosed} onChange={(e) => setHideClosed(e.target.checked)} />
          Ascunde închise
        </label>
        <button onClick={() => setPaused(!paused)} className={paused ? "primary" : ""}>
          {paused ? "▶ Reia" : "⏸ Pauză"}
        </button>
        <button onClick={() => setRows([])}>Golește</button>
        <span className="muted small">{filtered.length} / {rows.length} evenimente</span>
      </div>
      <ConnTable rows={filtered} showHost onBlock={setBlock} />
      {block && <BlockDialog target={block} onClose={() => setBlock(null)} />}
    </div>
  );
}

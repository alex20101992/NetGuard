import { useMemo } from "react";
import { CalendarRange } from "lucide-react";
import { api } from "./api";
import { useAsync } from "./components";

// ───────────────────────── Perioadă ─────────────────────────

export type PeriodPreset = "today" | "2d" | "3d" | "7d" | "custom";
export interface Period { preset: PeriodPreset; from?: string; to?: string } // from/to: yyyy-mm-dd (custom)
export interface Range { from: string; to?: string; label: string }

const PRESETS: [PeriodPreset, string][] = [["today", "Azi"], ["2d", "Ultimele 2 zile"], ["3d", "Ultimele 3 zile"], ["7d", "Ultimele 7 zile"], ["custom", "Interval…"]];

const dayStart = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate());
const ymd = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
const parseYmd = (s: string) => { const [y, m, d] = s.split("-").map(Number); return new Date(y, m - 1, d); };

/** Intervalul (ora locală a browserului): „ultimele N zile” = de la miezul nopții de acum N−1 zile până acum. */
export function periodRange(p: Period): Range {
  const today = dayStart(new Date());
  if (p.preset === "custom" && p.from) {
    const from = parseYmd(p.from);
    const to = p.to ? new Date(parseYmd(p.to).getTime() + 86_400_000 - 1) : undefined; // inclusiv ziua de sfârșit
    const fmt = (d: Date) => d.toLocaleDateString("ro-RO");
    return { from: from.toISOString(), to: to?.toISOString(), label: `${fmt(from)} – ${to ? fmt(to) : "azi"}` };
  }
  const days = p.preset === "2d" ? 2 : p.preset === "3d" ? 3 : p.preset === "7d" ? 7 : 1;
  const from = new Date(today.getTime() - (days - 1) * 86_400_000);
  return { from: from.toISOString(), label: PRESETS.find((x) => x[0] === p.preset)?.[1] ?? "Azi" };
}

/** Query string pentru API: &from=…&to=… */
export const rangeQuery = (r: Range) => `&from=${encodeURIComponent(r.from)}${r.to ? `&to=${encodeURIComponent(r.to)}` : ""}`;

export function PeriodPicker({ value, onChange }: { value: Period; onChange: (p: Period) => void }) {
  const today = ymd(new Date());
  return (
    <div className="period-picker">
      <CalendarRange size={15} className="muted" />
      <div className="seg">
        {PRESETS.map(([k, label]) => (
          <button key={k} className={value.preset === k ? "active" : ""}
            onClick={() => onChange(k === "custom"
              ? { preset: "custom", from: value.from ?? ymd(new Date(Date.now() - 6 * 86_400_000)), to: value.to ?? today }
              : { preset: k })}>
            {label}
          </button>
        ))}
      </div>
      {value.preset === "custom" && (
        <span className="period-custom">
          <label>de la <input type="date" value={value.from ?? ""} max={value.to ?? today}
            onChange={(e) => onChange({ ...value, from: e.target.value })} /></label>
          <label>până la <input type="date" value={value.to ?? ""} min={value.from} max={today}
            onChange={(e) => onChange({ ...value, to: e.target.value })} /></label>
        </span>
      )}
    </div>
  );
}

// ───────────────────────── Categorii blocate ─────────────────────────

export interface BlockedGroup { key: string; label: string; count: number }

/** Cheia de filtrare pentru motivul de blocare al unei interogări (aceeași logică ca pe server). */
export function blockKey(blockedBy?: string | null): string | null {
  if (!blockedBy) return null;
  if (blockedBy.startsWith("categorie: ")) return "cat:" + blockedBy.slice("categorie: ".length);
  if (blockedBy.startsWith("domeniu: ")) return "rules";
  if (blockedBy.startsWith("virustotal")) return "virustotal";
  return "other";
}

/** Se potrivește interogarea cu filtrul? ("" = toate, "any" = blocate, "none" = permise, altfel cheia categoriei). */
export function matchesBlocked(blockedBy: string | null | undefined, filter: string) {
  if (!filter) return true;
  if (filter === "any") return !!blockedBy;
  if (filter === "none") return !blockedBy;
  return blockKey(blockedBy) === filter;
}

/** Butoane: Toate · Permise · Toate blocate · fiecare categorie care a blocat ceva în perioadă (cu număr). */
export function BlockedFilter({ agentId, range, value, onChange, refreshKey }: {
  agentId?: string; range: Range; value: string; onChange: (key: string) => void; refreshKey?: unknown;
}) {
  const url = `/api/dns/blocked-summary?${agentId ? `agentId=${agentId}` : ""}${rangeQuery(range)}`;
  const { data } = useAsync(() => api<{ total: number; groups: BlockedGroup[] }>(url), [url, refreshKey]);
  const groups = useMemo(() => data?.groups ?? [], [data]);
  const nf = (n: number) => n.toLocaleString("ro-RO");
  return (
    <div className="chip-filter" role="group" aria-label="Filtrează după categoria blocată">
      <button className={value === "" ? "active" : ""} onClick={() => onChange("")}>Toate</button>
      <button className={value === "none" ? "active" : ""} onClick={() => onChange("none")}>Permise</button>
      <button className={`blocked ${value === "any" ? "active" : ""}`} onClick={() => onChange("any")} disabled={!data?.total}>
        ⛔ Toate blocate <span className="chip-count">{nf(data?.total ?? 0)}</span>
      </button>
      {groups.map((g) => (
        <button key={g.key} className={`blocked ${value === g.key ? "active" : ""}`} onClick={() => onChange(value === g.key ? "" : g.key)}>
          {g.label} <span className="chip-count">{nf(g.count)}</span>
        </button>
      ))}
      {data && data.total === 0 && <span className="muted small">nicio blocare în perioada aleasă</span>}
    </div>
  );
}

import {
  Children, Fragment, cloneElement, isValidElement, useLayoutEffect, useRef, useState,
  type KeyboardEvent, type ReactElement, type ReactNode, type TableHTMLAttributes,
} from "react";
import { ArrowDown, ArrowUp, ArrowUpDown, Search, X } from "lucide-react";

/**
 * Tabel cu sortare pe orice coloană (clic pe antet: crescător → descrescător → ordinea inițială) și căutare în rânduri.
 * Înlocuiește direct <table>: primește aceleași <thead> / <tbody>, fără să schimbe felul în care paginile își desenează rândurile.
 *  • valoarea de sortare a unei celule: atributul data-sort (dacă e dat), o dată din title (ex. title={fmtDateTime(...)}),
 *    altfel textul afișat, recunoscut ca număr, dimensiune (2.0 MB), procent, adresă IP, dată / oră sau „acum 5 min”;
 *  • celulele goale („–”) rămân la final indiferent de direcție;
 *  • rândurile cu detalii (Fragment: rândul + rândul de detalii) se mută împreună;
 *  • antetele care au deja sortarea lor (onClick), cele goale și cele cu data-nosort nu sunt sortabile.
 */
type El = ReactElement<Record<string, unknown>>;
type Key = number | string | null;

export interface TableProps extends TableHTMLAttributes<HTMLTableElement> {
  /** Fără căutare (pagina are deja un câmp de căutare pentru acest tabel). */
  noSearch?: boolean;
  /** Fără sortare (ordinea rândurilor contează, ex. o listă de pași). */
  noSort?: boolean;
  /** De la câte rânduri apare căutarea (implicit 6). */
  searchFrom?: number;
}

const isEl = (n: unknown): n is El => isValidElement(n);
const kids = (n: unknown): unknown[] => (isEl(n) ? Children.toArray(n.props.children as ReactNode) : []);

/** Textul unui nod (inclusiv componentele: valorile simple din props, ex. <Badge s="High" />). */
function textOf(n: unknown, titles = false): string {
  if (n == null || typeof n === "boolean") return "";
  if (typeof n === "string" || typeof n === "number") return String(n);
  if (Array.isArray(n)) return n.map((x) => textOf(x, titles)).join(" ");
  if (!isEl(n)) return "";
  const p = n.props;
  if (p["data-sort"] != null && !titles) return String(p["data-sort"]);
  const own = titles && typeof p.title === "string" ? ` ${p.title}` : "";
  if (p.children !== undefined) return textOf(p.children, titles) + own;
  if (typeof n.type !== "string")
    return Object.entries(p).filter(([k, v]) => k !== "key" && (typeof v === "string" || typeof v === "number")).map(([, v]) => v).join(" ");
  return (typeof p.value === "string" || typeof p.value === "number" ? String(p.value) : "") + own;
}

const RO_DATE = /^(\d{1,2})\.(\d{1,2})\.(\d{4}),?\s*(\d{1,2}):(\d{2})(?::(\d{2}))?/;
const RO_DAY = /^(\d{1,2})\.(\d{1,2})\.(\d{4})$/;
const ISO = /^\d{4}-\d{2}-\d{2}T/;
const AGO = /^acum\s+(\d+)\s*(s|min|h|zile|zi)\b/;
const TIME = /^(\d{1,2}):(\d{2})(?::(\d{2}))?$/;
const IPV4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::(\d+))?(?![\d.])/;
const SIZE = /^(\d+(?:[.,]\d+)?)\s*(B|KB|MB|GB|TB)\b/;
const NUM = /^[-−]?\d[\d.\s]*(?:,\d+)?|^[-−]?\d+(?:\.\d+)?/;
const UNIT: Record<string, number> = { B: 1, KB: 1024, MB: 1024 ** 2, GB: 1024 ** 3, TB: 1024 ** 4 };

/** Valoarea comparabilă a unui text afișat. */
export function sortKey(raw: string): Key {
  const t = raw.replace(/\s+/g, " ").trim();
  if (!t || t === "–" || t === "-" || t === "—") return null;
  let m = RO_DATE.exec(t);
  if (m) return new Date(+m[3], +m[2] - 1, +m[1], +m[4], +m[5], +(m[6] ?? 0)).getTime();
  if ((m = RO_DAY.exec(t))) return new Date(+m[3], +m[2] - 1, +m[1]).getTime();
  if (ISO.test(t)) { const d = Date.parse(t.split(" ")[0]); if (!isNaN(d)) return d; }
  if ((m = AGO.exec(t))) {
    const mult = m[2] === "s" ? 1 : m[2] === "min" ? 60 : m[2] === "h" ? 3600 : 86400;
    return Date.now() - +m[1] * mult * 1000;
  }
  if ((m = TIME.exec(t))) return +m[1] * 3600 + +m[2] * 60 + +(m[3] ?? 0);
  if ((m = IPV4.exec(t))) return (((+m[1] * 256 + +m[2]) * 256 + +m[3]) * 256 + +m[4]) * 65536 + +(m[5] ?? 0);
  if ((m = SIZE.exec(t))) return parseFloat(m[1].replace(",", ".")) * UNIT[m[2]];
  if ((m = NUM.exec(t))) {
    let s = m[0].replace(/\s/g, "").replace("−", "-");
    // ro-RO: „1.234” = o mie două sute…, „1.234,5” = zecimale cu virgulă; „2.5” (toFixed) = zecimal
    if (s.includes(",")) s = s.replace(/\./g, "").replace(",", ".");
    else if (/^\-?\d{1,3}(\.\d{3})+$/.test(s)) s = s.replace(/\./g, "");
    const v = parseFloat(s);
    if (!isNaN(v)) return v;
  }
  return t.toLocaleLowerCase("ro");
}

function compare(a: Key, b: Key, dir: 1 | -1): number {
  if (a === null || b === null) return a === b ? 0 : a === null ? 1 : -1; // goale la final
  if (typeof a === "number" && typeof b === "number") return (a - b) * dir;
  if (typeof a === "number") return -1; // numerele înaintea textelor
  if (typeof b === "number") return 1;
  return a.localeCompare(b, "ro", { numeric: true, sensitivity: "base" }) * dir;
}

/** Rândul principal al unui grup (tr sau Fragment cu tr + rând de detalii). */
function keyRow(g: unknown): El | null {
  if (!isEl(g)) return null;
  if (g.type === "tr") return g;
  if (g.type === Fragment) return (kids(g).find((x) => isEl(x) && x.type === "tr") as El) ?? null;
  return null;
}

/** Valoarea de sortare a unei celule din pagină (textul afișat, inclusiv al componentelor). */
function domKey(cell: HTMLTableCellElement | undefined): Key {
  if (!cell) return null;
  const ds = cell.dataset.sort;
  if (ds != null) return sortKey(ds);
  const title = cell.getAttribute("title");
  if (title && (RO_DATE.test(title) || ISO.test(title))) return sortKey(title);
  return sortKey(cell.innerText || cell.textContent || "");
}

/** Textul în care se caută: rândul (și detaliile lui) plus indiciile (title) – ex. data completă de sub „acum 5 min”. */
function rowText(r: HTMLTableRowElement): string {
  const titles = [...r.querySelectorAll("[title]")].map((e) => e.getAttribute("title")).join(" ");
  return `${r.textContent ?? ""} ${r.getAttribute("title") ?? ""} ${titles}`.toLocaleLowerCase("ro");
}

/** Marchează rândul principal al grupului (pentru citirea din pagină) și ascunde grupul care nu se potrivește căutării. */
function tag(g: unknown, gk: string, hidden: boolean): ReactNode {
  if (!isEl(g)) return g as ReactNode;
  const hide = hidden ? { hidden: true } : {};
  if (g.type === "tr") return cloneElement(g, { "data-gk": gk, ...hide });
  if (g.type === Fragment) {
    let first = true;
    return cloneElement(g, {}, (kids(g) as ReactNode[]).map((x) => {
      if (!isEl(x) || x.type !== "tr") return x;
      const mark = first ? { "data-gk": gk } : {};
      first = false;
      return cloneElement(x, { ...mark, ...hide });
    }));
  }
  return g as ReactNode; // rând desenat de o componentă proprie: rămâne pe loc
}

interface View { order: string[] | null; hidden: string[] }

export function Table({ children, noSearch, noSort, searchFrom = 6, ...rest }: TableProps) {
  const [sort, setSort] = useState<{ col: number; dir: 1 | -1 } | null>(null);
  const [q, setQ] = useState("");
  const [view, setView] = useState<View | null>(null);
  const ref = useRef<HTMLTableElement>(null);
  const parts = Children.toArray(children);
  const thead = parts.find((p) => isEl(p) && p.type === "thead") as El | undefined;
  const tbody = parts.find((p) => isEl(p) && p.type === "tbody") as El | undefined;
  const groups = tbody ? Children.toArray(tbody.props.children as ReactNode) : [];
  const gks = groups.map((g, i) => (isEl(g) && g.key != null ? String(g.key) : `#${i}`));
  const rowGroups = groups.filter((g) => keyRow(g) !== null || (isEl(g) && typeof g.type !== "string"));
  // Un singur rând „gol” (ex. „Nicio înregistrare”, colSpan) nu se sortează / caută
  const single = rowGroups.length === 1 && isEl(keyRow(rowGroups[0])) && kids(keyRow(rowGroups[0])).length === 1;
  const showSearch = !noSearch && rowGroups.length >= searchFrom;
  const needle = showSearch ? q.trim().toLocaleLowerCase("ro") : "";

  // Ordinea și filtrarea se calculează din pagină (textul real al celulelor), înainte de afișare (fără pâlpâire)
  useLayoutEffect(() => {
    const t = ref.current;
    if (!t || (!sort && !needle)) { if (view) setView(null); return; }
    const rows = [...t.querySelectorAll(":scope > tbody > tr[data-gk]")] as HTMLTableRowElement[];
    const orig = new Map(gks.map((k, i) => [k, i]));
    const hidden = needle ? rows.filter((r) => !rowText(r).includes(needle)).map((r) => r.dataset.gk!) : [];
    let order: string[] | null = null;
    if (sort && !single) {
      order = rows.map((r) => ({ gk: r.dataset.gk!, k: domKey(r.cells[sort.col]) }))
        .sort((a, b) => compare(a.k, b.k, sort.dir) || (orig.get(a.gk) ?? 0) - (orig.get(b.gk) ?? 0))
        .map((x) => x.gk);
    }
    const next: View = { order, hidden };
    if (JSON.stringify(next) !== JSON.stringify(view)) setView(next);
  });

  let ordered = groups.map((g, i) => ({ g, gk: gks[i], i }));
  if (view?.order) {
    const pos = new Map(view.order.map((k, i) => [k, i]));
    ordered = [...ordered].sort((a, b) => (pos.get(a.gk) ?? 1e9 + a.i) - (pos.get(b.gk) ?? 1e9 + b.i));
  }
  const hiddenSet = new Set(needle ? view?.hidden ?? [] : []);
  const visible = rowGroups.length - [...hiddenSet].filter((k) => gks.includes(k)).length;

  let head: unknown = thead;
  if (thead && !noSort && !single) {
    const rows = kids(thead);
    const last = rows.length - 1;
    head = cloneElement(thead, {}, (rows as ReactNode[]).map((tr, ri) => {
      if (ri !== last || !isEl(tr)) return tr;
      let col = -1;
      return cloneElement(tr, {}, (kids(tr) as ReactNode[]).map((th) => {
        if (!isEl(th) || (th.type !== "th" && th.type !== "td")) return th;
        col += Number(th.props.colSpan ?? 1);
        const p = th.props;
        const label = textOf(p.children).trim();
        const cls = String(p.className ?? "");
        if (p.onClick || p["data-nosort"] || !label || cls.includes("check-col") || rowGroups.length < 2 || Number(p.colSpan ?? 1) > 1) return th;
        const c = col;
        const active = sort?.col === c ? sort.dir : 0;
        const next = () => setSort(active === 0 ? { col: c, dir: 1 } : active === 1 ? { col: c, dir: -1 } : null);
        return cloneElement(th, {
          className: `${cls} sortable${active ? " sorted" : ""}`.trim(),
          onClick: next,
          onKeyDown: (e: KeyboardEvent) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); next(); } },
          tabIndex: 0,
          "aria-sort": active === 1 ? "ascending" : active === -1 ? "descending" : "none",
          title: (p.title as string | undefined) ?? (active === 1 ? "Sortat crescător – clic pentru descrescător"
            : active === -1 ? "Sortat descrescător – clic pentru ordinea inițială" : `Sortează după „${label}”`),
        }, <span className="th-sort">{p.children as ReactNode}<i className="sort-ico">
          {active === 1 ? <ArrowUp size={12} /> : active === -1 ? <ArrowDown size={12} /> : <ArrowUpDown size={12} />}
        </i></span>);
      }));
    }));
  }

  const rowsOut: ReactNode[] = ordered.map(({ g, gk }) => tag(g, gk, hiddenSet.has(gk)));
  if (needle && visible === 0)
    rowsOut.push(<tr key="__nomatch"><td colSpan={99} className="muted small table-nomatch">Niciun rând nu conține „{q.trim()}”.</td></tr>);
  const body = tbody ? cloneElement(tbody, {}, rowsOut) : null;

  return (
    <>
      {showSearch && (
        <div className="table-search">
          <Search size={13} />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Caută în tabel…" aria-label="Caută în tabel" />
          {q && <button className="btn-icon" title="Șterge căutarea" onClick={() => setQ("")}><X size={13} /></button>}
          <span className="muted small">{needle ? `${visible} din ${rowGroups.length}` : `${rowGroups.length} rânduri`}</span>
        </div>
      )}
      <table ref={ref} {...rest}>
        {parts.map((p) => (p === thead ? head : p === tbody ? body : p)) as ReactNode}
      </table>
    </>
  );
}

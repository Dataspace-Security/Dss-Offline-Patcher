import { useMemo, useState, type CSSProperties, type KeyboardEvent, type ReactNode } from "react";

/** A column's sort value: numbers sort numerically, strings naturally ("KB9" < "KB10"),
 *  ISO dates as strings. null/undefined/"" always sort last, whatever the direction. */
export type SortValue = string | number | boolean | null | undefined;
export type SortDir = "asc" | "desc";
export type SortState = { key: string; dir: SortDir } | null;

export type Sorter<T> = {
  sorted: T[];
  state: SortState;
  /** Next state for a header click: ascending → descending → the server's order. */
  toggle: (key: string) => void;
};

/** Severities from most to least risky. */
export const SEVERITIES = ["critical", "important", "moderate", "low"];

/** Sorts severities by risk: ascending puts critical first; unknown ones last. */
export function severityRank(s: string | undefined): number {
  const i = SEVERITIES.indexOf((s ?? "").toLowerCase());
  return i < 0 ? SEVERITIES.length : i;
}

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

function blank(v: SortValue): boolean {
  return v === null || v === undefined || v === "" || (typeof v === "number" && Number.isNaN(v));
}

export function compareValues(a: SortValue, b: SortValue): number {
  if (typeof a === "number" && typeof b === "number") return a - b;
  if (typeof a === "boolean" && typeof b === "boolean") return Number(a) - Number(b);
  return collator.compare(String(a), String(b));
}

/** Client-side sorting for a table. keys maps a column key to its sort value; rows with no
 *  active sort keep the order they came in (the server's order). The sort is stable. */
export function useSort<T>(rows: readonly T[] | undefined, keys: Record<string, (row: T) => SortValue>, initial: SortState = null): Sorter<T> {
  const [state, setState] = useState<SortState>(initial);
  const sorted = useMemo(() => {
    const list = [...(rows ?? [])];
    const get = state ? keys[state.key] : undefined;
    if (!state || !get) return list;
    const sign = state.dir === "asc" ? 1 : -1;
    return list
      .map((row, i) => ({ row, i, v: get(row) }))
      .sort((x, y) => {
        const bx = blank(x.v), by = blank(y.v);
        if (bx || by) return bx === by ? x.i - y.i : bx ? 1 : -1;
        return sign * compareValues(x.v, y.v) || x.i - y.i;
      })
      .map((x) => x.row);
    // keys is usually an inline object literal of pure functions of a row: not a dependency.
  }, [rows, state]);
  const toggle = (key: string) =>
    setState((s) => (!s || s.key !== key ? { key, dir: "asc" } : s.dir === "asc" ? { key, dir: "desc" } : null));
  return { sorted, state, toggle };
}

/** A sortable column header: click or Enter/Space cycles ascending → descending → original order. */
export function SortTh<T>({ sort, k, children, className, title, style }: {
  sort: Sorter<T>; k: string; children: ReactNode; className?: string; title?: string; style?: CSSProperties;
}) {
  const dir = sort.state?.key === k ? sort.state.dir : null;
  const onKey = (e: KeyboardEvent) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      sort.toggle(k);
    }
  };
  return (
    <th
      className={`sortable${dir ? ` sorted-${dir}` : ""}${className ? ` ${className}` : ""}`}
      aria-sort={dir === "asc" ? "ascending" : dir === "desc" ? "descending" : "none"}
      title={title ? `${title} · click to sort` : "Click to sort"}
      style={style}
      tabIndex={0}
      onClick={() => sort.toggle(k)}
      onKeyDown={onKey}
    >
      {children}
    </th>
  );
}

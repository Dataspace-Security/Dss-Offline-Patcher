import { Fragment, type ReactNode } from "react";
import { Link } from "react-router-dom";

/**
 * Renders the console's documentation pages (src/docs/*.md): the Markdown
 * subset they use (as Dataspace-DLP/web/site/build_docs.py does for the
 * website). Builds React elements only, never raw HTML, so page text cannot
 * inject markup. Status marks: [x] Shipped, [~] Partial, [ ] Not built.
 */

export type TocEntry = { id: string; text: string; level: 2 | 3 };

type Block =
  | { kind: "h"; level: number; text: string }
  | { kind: "p"; text: string }
  | { kind: "code"; text: string }
  | { kind: "quote"; text: string }
  | { kind: "table"; rows: string[] }
  | { kind: "list"; lines: string[] };

const LIST_RE = /^(\s*)([-*]|\d+\.)\s+(.*)$/;

export function slugify(text: string): string {
  return text.toLowerCase().replace(/[`*[\]]/g, "").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "") || "section";
}

function parse(md: string): Block[] {
  const lines = md.replace(/\r\n/g, "\n").split("\n");
  const blocks: Block[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    if (line.startsWith("```")) {
      const buf: string[] = [];
      i++;
      while (i < lines.length && !lines[i].startsWith("```")) buf.push(lines[i++]);
      i++;
      blocks.push({ kind: "code", text: buf.join("\n") });
      continue;
    }
    if (!line.trim()) {
      i++;
      continue;
    }
    if (line.startsWith("|") && i + 1 < lines.length && /^\|\s*-+/.test(lines[i + 1])) {
      const rows: string[] = [];
      while (i < lines.length && lines[i].startsWith("|")) rows.push(lines[i++]);
      blocks.push({ kind: "table", rows });
      continue;
    }
    if (line.startsWith("#")) {
      const level = line.length - line.replace(/^#+/, "").length;
      blocks.push({ kind: "h", level: Math.min(Math.max(level, 1), 3), text: line.slice(level).trim() });
      i++;
      continue;
    }
    if (LIST_RE.test(line)) {
      const buf: string[] = [];
      while (i < lines.length && (LIST_RE.test(lines[i]) || (lines[i].startsWith("  ") && lines[i].trim()))) buf.push(lines[i++]);
      blocks.push({ kind: "list", lines: buf });
      continue;
    }
    if (line.startsWith(">")) {
      const buf: string[] = [];
      while (i < lines.length && lines[i].startsWith(">")) buf.push(lines[i++].replace(/^>\s?/, "").trim());
      blocks.push({ kind: "quote", text: buf.join(" ") });
      continue;
    }
    const buf = [line.trim()];
    i++;
    while (i < lines.length && lines[i].trim() && !/^(#|\||>|```)/.test(lines[i]) && !LIST_RE.test(lines[i])) buf.push(lines[i++].trim());
    blocks.push({ kind: "p", text: buf.join(" ") });
  }
  return blocks;
}

/** Where a link in a page goes in the console; null = not a page here (shown as text). */
function consoleHref(href: string): { to: string; external: boolean } | null {
  if (/^https?:\/\//.test(href)) return { to: href, external: true };
  if (href.startsWith("#")) return { to: href, external: false };
  const m = /^\/docs\/dss-patcher\/([a-z0-9-]*)\/?(#.*)?$/.exec(href);
  if (m) return { to: "/docs" + (m[1] ? "/" + m[1] : "") + (m[2] ?? ""), external: false };
  return null; // a page of the website that is not part of the console (e.g. Dataspace One)
}

const TAGS: Record<string, { cls: string; label: string }> = {
  "[x]": { cls: "doc-tag doc-tag-ok", label: "Shipped" },
  "[~]": { cls: "doc-tag doc-tag-part", label: "Partial" },
  "[ ]": { cls: "doc-tag doc-tag-no", label: "Not built" },
};

function tags(text: string, key: string): ReactNode[] {
  const out: ReactNode[] = [];
  let rest = text;
  let n = 0;
  for (;;) {
    const m = /\[(x|~| )\]/.exec(rest);
    if (!m) break;
    if (m.index > 0) out.push(rest.slice(0, m.index));
    const t = TAGS[m[0]];
    out.push(<span key={`${key}-t${n++}`} className={t.cls}>{t.label}</span>);
    rest = rest.slice(m.index + m[0].length);
  }
  if (rest) out.push(rest);
  return out;
}

const INLINE = /\[([^\]]+)\]\(([^)]+)\)|`([^`]+)`|\*\*([^*]+)\*\*|\*([^*]+)\*/g;

function inline(text: string, key = "i"): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  let n = 0;
  for (const m of text.matchAll(INLINE)) {
    const at = m.index ?? 0;
    if (at > last) out.push(...tags(text.slice(last, at), `${key}-${n}`));
    const k = `${key}-${n++}`;
    if (m[1] !== undefined) {
      const dest = consoleHref(m[2].trim());
      if (!dest) out.push(<Fragment key={k}>{inline(m[1], k)}</Fragment>);
      else if (dest.external) out.push(<a key={k} href={dest.to} target="_blank" rel="noreferrer">{inline(m[1], k)}</a>);
      else out.push(<Link key={k} to={dest.to}>{inline(m[1], k)}</Link>);
    } else if (m[3] !== undefined) {
      out.push(<code key={k}>{m[3]}</code>);
    } else if (m[4] !== undefined) {
      out.push(<strong key={k}>{inline(m[4], k)}</strong>);
    } else {
      out.push(<em key={k}>{inline(m[5], k)}</em>);
    }
    last = at + m[0].length;
  }
  if (last < text.length) out.push(...tags(text.slice(last), `${key}-e`));
  return out;
}

function cells(row: string): string[] {
  return row.trim().replace(/^\|/, "").replace(/\|$/, "").split("|").map((c) => c.trim());
}

function List({ lines, k }: { lines: string[]; k: string }) {
  // One level of nesting, which is what the pages use.
  type Item = { text: string; sub: string[]; subOrdered: boolean };
  const items: Item[] = [];
  let ordered = false;
  for (const line of lines) {
    const m = LIST_RE.exec(line);
    if (!m) {
      const last = items[items.length - 1];
      if (last) {
        if (last.sub.length) last.sub[last.sub.length - 1] += " " + line.trim();
        else last.text += " " + line.trim();
      }
      continue;
    }
    const indent = m[1].length;
    if (indent >= 2 && items.length) {
      items[items.length - 1].sub.push(m[3]);
      items[items.length - 1].subOrdered = /^\d/.test(m[2]);
    } else {
      if (!items.length) ordered = /^\d/.test(m[2]);
      items.push({ text: m[3], sub: [], subOrdered: false });
    }
  }
  const Tag = ordered ? "ol" : "ul";
  return (
    <Tag>
      {items.map((it, i) => {
        const Sub = it.subOrdered ? "ol" : "ul";
        return (
          <li key={i}>
            {inline(it.text, `${k}-${i}`)}
            {it.sub.length > 0 && <Sub>{it.sub.map((s, j) => <li key={j}>{inline(s, `${k}-${i}-${j}`)}</li>)}</Sub>}
          </li>
        );
      })}
    </Tag>
  );
}

/** Renders a page; returns its title, first paragraph, contents (h2/h3) and body. */
export function renderDoc(md: string): { title: string; lede: string; toc: TocEntry[]; body: ReactNode } {
  const blocks = parse(md);
  const seen = new Map<string, number>();
  const toc: TocEntry[] = [];
  let title = "";
  let lede = "";
  const body = blocks.map((b, i) => {
    const k = `b${i}`;
    switch (b.kind) {
      case "h": {
        if (b.level === 1 && !title) {
          title = b.text;
          return null; // the page header shows it
        }
        const base = slugify(b.text);
        const n = (seen.get(base) ?? 0) + 1;
        seen.set(base, n);
        const id = n === 1 ? base : `${base}-${n}`;
        const plain = b.text.replace(/\s*\[(x|~| )\]\s*/g, " ").trim();
        if (b.level === 2 || b.level === 3) toc.push({ id, text: plain, level: b.level as 2 | 3 });
        return b.level === 3 ? <h3 key={k} id={id}>{inline(b.text, k)}</h3> : <h2 key={k} id={id}>{inline(b.text, k)}</h2>;
      }
      case "p":
        if (!lede && !toc.length) {
          lede = b.text;
          return <p key={k} className="doc-lede">{inline(b.text, k)}</p>;
        }
        return <p key={k}>{inline(b.text, k)}</p>;
      case "code":
        return <pre key={k} className="doc-code"><code>{b.text}</code></pre>;
      case "quote":
        return <blockquote key={k}>{inline(b.text, k)}</blockquote>;
      case "table": {
        const head = cells(b.rows[0]);
        return (
          <div key={k} className="table-wrap">
            <table className="table">
              <thead><tr>{head.map((c, j) => <th key={j}>{inline(c, `${k}-h${j}`)}</th>)}</tr></thead>
              <tbody>
                {b.rows.slice(2).map((r, ri) => (
                  <tr key={ri}>{cells(r).map((c, j) => <td key={j}>{inline(c, `${k}-${ri}-${j}`)}</td>)}</tr>
                ))}
              </tbody>
            </table>
          </div>
        );
      }
      case "list":
        return <List key={k} lines={b.lines} k={k} />;
    }
    return null;
  });
  return { title, lede, toc, body };
}

/** Plain text of a page, for search. */
export function plainText(md: string): string {
  return md.replace(/[#>*`|_[\]()]/g, " ").replace(/\s+/g, " ").trim();
}

import { useEffect, useMemo, useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";
import { plainText, renderDoc } from "../components/Markdown";
import { DOC_PAGES } from "../docs/pages";
import { paths } from "../paths";

// Docs: the product guide, built into the console (works without internet).

type Hit = { slug: string; title: string; snippet: string; score: number };

/** Pages with every word; the exact phrase and title matches first. */
function search(q: string): Hit[] {
  const phrase = q.toLowerCase().trim().replace(/\s+/g, " ");
  const words = phrase.split(" ").filter(Boolean);
  if (!words.length) return [];
  const hits: Hit[] = [];
  for (const p of DOC_PAGES) {
    const text = plainText(p.md);
    const lowerText = text.toLowerCase();
    const lowerTitle = p.title.toLowerCase();
    if (!words.every((w) => lowerTitle.includes(w) || lowerText.includes(w))) continue;
    const phraseAt = lowerText.indexOf(phrase);
    const score = (lowerTitle.includes(phrase) ? 4 : 0) + (phraseAt >= 0 ? 2 : 0) + (words.every((w) => lowerTitle.includes(w)) ? 1 : 0);
    const at = phraseAt >= 0 ? phraseAt : lowerText.indexOf(words[0]);
    const start = Math.max(0, at - 60);
    const snippet = (start > 0 ? "…" : "") + text.slice(start, start + 160) + (start + 160 < text.length ? "…" : "");
    hits.push({ slug: p.slug, title: p.title, snippet, score });
  }
  return hits.sort((a, b) => b.score - a.score);
}

export default function DocsPage() {
  const { page = "" } = useParams();
  const { hash } = useLocation();
  const navigate = useNavigate();
  const [q, setQ] = useState("");
  const doc = DOC_PAGES.find((p) => p.slug === page);
  const rendered = useMemo(() => (doc ? renderDoc(doc.md) : null), [doc]);
  const hits = useMemo(() => search(q), [q]);

  // A new page starts at the top, or at the section in the address.
  useEffect(() => {
    if (hash) {
      document.getElementById(decodeURIComponent(hash.slice(1)))?.scrollIntoView({ block: "start" });
    } else {
      document.querySelector(".main")?.scrollTo?.({ top: 0 });
      window.scrollTo({ top: 0 });
    }
  }, [page, hash]);

  useEffect(() => {
    document.title = `${rendered?.title || "Docs"} · DSS Patcher docs`;
  }, [rendered?.title]);

  return (
    <div className="docs-layout">
      <aside className="docs-side" aria-label="Documentation pages">
        <input className="input docs-search" type="search" placeholder="Search docs" value={q} onChange={(e) => setQ(e.target.value)}
               onKeyDown={(e) => { if (e.key === "Enter" && hits[0]) { navigate(paths.docs(hits[0].slug)); setQ(""); } }} />
        {q.trim() ? (
          <div className="docs-hits">
            {hits.length === 0 && <div className="muted">No page mentions “{q}”.</div>}
            {hits.map((h) => (
              <Link key={h.slug} to={paths.docs(h.slug)} className="docs-hit" onClick={() => setQ("")}>
                <b>{h.title}</b>
                <span className="muted">{h.snippet}</span>
              </Link>
            ))}
          </div>
        ) : (
          <nav className="docs-nav">
            <div className="docs-nav-group">DSS Patcher</div>
            {DOC_PAGES.map((p) => (
              <Link key={p.slug} to={paths.docs(p.slug)} className={p.slug === page ? "active" : undefined}
                    aria-current={p.slug === page ? "page" : undefined}>{p.title}</Link>
            ))}
          </nav>
        )}
      </aside>
      <article className="docs-article">
        {rendered ? (
          <>
            <h1>{rendered.title}</h1>
            {rendered.body}
            <div className="docs-legend muted">
              Status marks: <span className="doc-tag doc-tag-ok">Shipped</span> you can use it end to end ·{" "}
              <span className="doc-tag doc-tag-part">Partial</span> part of it works, or not yet run for real; the page says which ·{" "}
              <span className="doc-tag doc-tag-no">Not built</span>
            </div>
          </>
        ) : (
          <>
            <h1>Page not found</h1>
            <p>There is no documentation page “{page}”. <Link to={paths.docs()}>Go to the overview</Link>.</p>
          </>
        )}
      </article>
      {rendered && rendered.toc.length > 0 && (
        <aside className="docs-toc" aria-label="On this page">
          <div className="docs-toc-title">On this page</div>
          {rendered.toc.map((t) => (
            <a key={t.id} href={`#${t.id}`} className={t.level === 3 ? "docs-toc-sub" : undefined}
               onClick={(e) => { e.preventDefault(); navigate({ hash: t.id }, { replace: true }); document.getElementById(t.id)?.scrollIntoView({ block: "start" }); }}>
              {t.text}
            </a>
          ))}
        </aside>
      )}
    </div>
  );
}

# Console docs (Docs area)

These pages are built into the console (`/docs`), so they work inside an isolated network.
The same pages are published on the Dataspace One docs site from
`Dataspace-DLP/web/site/docs-src/dss-patcher/`: change both copies together.

Format: the Markdown subset `components/Markdown.tsx` renders (headings, paragraphs, one level of
nested lists, tables, code blocks, quotes, links, `code`, **bold**, *italic*) and the status marks
`[x]` Shipped, `[~]` Partial, `[ ]` Not built. Links to `/docs/dss-patcher/<page>/` open the page
in the console.

One difference on purpose: the console's overview does not link to the website's Dataspace One
pages (they are not in the console).

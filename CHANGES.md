# Change history

Newest entries at the top. Use this format (one line per change set):

`YYYY-MM-DD - User - What changed`

---

2026-03-21 - Harikrishnan - Referer header: Analysis dedupe uses referer origin only (`scheme://host:port`), so multiple paths/queries to the same referer host show as one row; other headers unchanged.

2026-03-21 - Harikrishnan - Added Cursor rule `.cursor/rules/changelog-and-collab.mdc` (always on) so anyone pulling the repo—including collaborators—gets instructed to prepend `CHANGES.md` lines (`YYYY-MM-DD - Name - summary`) and write clear commits for substantive work.

2026-03-21 - Harikrishnan - Analysis tab deduplication for SSRF scope: cookies and headers collapse by name + value across requests; URL params dedupe by method, origin/path (ignores unrelated query keys), param name, and value; body params still keyed by full URL; added Cookie / Header / Body (raw) detection, header URL scan, scan order, and table/highlight colors.

2026-03-21 - Harikrishnan - Initial repository: Ninja-SSRF Burp extension (Gradle build, Java sources, docs, extension JAR).

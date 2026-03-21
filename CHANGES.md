# Change history

Newest entries at the top. Use this format (one line per change set):

`YYYY-MM-DD - User - What changed`

---

2026-03-21 - Harikrishnan - Open redirect scan module: Analysis context menu opens Attacks + \"Open redirect\" config tab; payload list from `OpenRedirectPayloads` (protocol-relative, slashes, encoding tricks) with per-request bypass rotation default; detection via `OpenRedirectDetector` (Location, Refresh, body contains canary domain); results window with sortable table and req/res viewer. Injects URL/body/cookie params and HTTP headers from \"Parameters to attack\" or auto-detected param.

2026-03-21 - Harikrishnan - Sortable tables (click column headers) with default newest-first: added `SortableTableHelper` / `SortKeys`, monotonic keys on candidates and exploit results, row sorters on Analysis, Attacks param table, port/attack/DoS/file result tables, SSRF Exploiter results; `#` column shows view position; list sort combos for available params and file payloads (scan order / A–Z / Z–A); custom adds for file targets prepend for “latest first” in list order.

2026-03-21 - Harikrishnan - Referer header: Analysis dedupe uses referer origin only (`scheme://host:port`), so multiple paths/queries to the same referer host show as one row; other headers unchanged.

2026-03-21 - Harikrishnan - Added Cursor rule `.cursor/rules/changelog-and-collab.mdc` (always on) so anyone pulling the repo—including collaborators—gets instructed to prepend `CHANGES.md` lines (`YYYY-MM-DD - Name - summary`) and write clear commits for substantive work.

2026-03-21 - Harikrishnan - Analysis tab deduplication for SSRF scope: cookies and headers collapse by name + value across requests; URL params dedupe by method, origin/path (ignores unrelated query keys), param name, and value; body params still keyed by full URL; added Cookie / Header / Body (raw) detection, header URL scan, scan order, and table/highlight colors.

2026-03-21 - Harikrishnan - Initial repository: Ninja-SSRF Burp extension (Gradle build, Java sources, docs, extension JAR).

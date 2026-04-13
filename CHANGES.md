# Change history

Newest entries at the top. Use this format (one line per change set):

`YYYY-MM-DD - User - What changed`

---

2026-04-10 - Jackson - Decouple normal redirect and r3dir SSRF flows: removed direct Google baseline gating from r3dir controls so external normal redirects remain separate testcases.

2026-04-10 - Jackson - Redirect SSRF gating improved: Auto Exploit now first verifies direct external URL acceptance via `https://www.google.com/` per parameter, then runs r3dir control checks before internal r3dir payloads.

2026-04-10 - Jackson - Redirect SSRF flow now validates external r3dir controls (Google/Bing) per parameter before running internal-target r3dir payloads; payload set updated to include controls first by mode.

2026-04-10 - Jackson - Replace redirect fallback payload from `http://example.com/redirect` to working redirector `https://302.r3dir.me/--to/?url=http://example.com/` for practical Auto Exploit redirect testing.

2026-04-10 - Jackson - Fix redirect false positives in DetectionEngine: REDIRECT category now requires redirect evidence (3xx/Location/chain/final internal URL) and no longer falls through to generic HTTP-200 success.

2026-04-10 - Jackson - CommonPortScan AGGRESSIVE mode tuned for speed: scan top 10,000 common ports and dispatch in 1,000-port batches per second.

2026-04-10 - Jackson - CommonPortScan AGGRESSIVE mode now scans the full TCP range (1..65535) instead of top-1000 common ports.

2026-04-10 - Jackson - CommonPortScan: treat wrapper protocol-mismatch banners (e.g. BadStatusLine with SSH-2.0) as OPEN_HIGH before closed-network regex classification.

2026-04-10 - Jackson - Auto Exploit logs now show redirect-trace runtime details (hop count, internal/metadata hop flags, chain summary) even when no exploit result is added.

2026-04-10 - Jackson - Auto Exploit redirect SSRF upgrade: mode-based redirect testcases (QUICK/BALANCED/AGGRESSIVE) plus redirect-chain tracing (up to mode hop limit) with internal-hop evidence appended to results.

2026-04-10 - Jackson - Add cloud provider-aware metadata probing in SSRFExploitationEngine (GCP Metadata-Flavor, Azure Metadata:true) with best-result selection and probe-tagged evidence, including DNS-rebind metadata follow-ups.

2026-04-10 - Jackson - Harden cloud metadata detection to avoid reflection false positives: require provider indicators, add endpoint-reflection guard, and stop METADATA category from falling through to generic HTTP-200 success.

2026-04-10 - Jackson - CommonPortScan: uniform-body timing-gap oracle (bimodal control RTT → middle band OPEN) before skeleton match; median timing on retries.

2026-04-10 - Jackson - CommonPortScan: tiered body regex (CLOSED_NETWORK vs FILTERED_TIMEOUT vs POLICY_VALIDATION + BLOCKED_OR_POLICY); contextual 502/503/504 and Go dial-tcp split.

2026-04-10 - Jackson - CommonPortScan: expand wrapped-connection error regex (runtime/library tokens) and add closed-control skeleton template match before open heuristics.

2026-04-10 - Jackson - CommonPortScan: treat app-layer "could not connect" / "unable to connect" messages as CLOSED to fix false open ports (e.g. stock check SSRF labs).

2026-04-10 - Jackson - Document workflow: run `./gradlew jar` after code changes; `jar` copies the extension JAR to the repo parent directory (Gradle `doLast`).

2026-04-10 - Jackson - Fix Auto Exploiter parameter detection to recognize URL-encoded and double-encoded URL values in ExploitParamParser.

2026-04-10 - Jackson - Improve SSRFScanner parameter detection for URL-encoded and double-encoded URL values (e.g. http%3A%2F%2F...).

2026-04-10 - Jackson - Remove DNS_ERROR category from CommonPortScan; keep explicit CLOSED and FILTERED timeout classification.

2026-04-02 - Jackson - Add explicit per-port detection outcome logs in CommonPortScan (including CLOSED/FILTERED_TIMEOUT/DNS_ERROR and retry outcomes).

2026-04-02 - Jackson - Add explicit CLOSED/FILTERED/DNS regex pre-classifier in CommonPortScan to reduce false positives from wrapped error responses.

2026-04-02 - Jackson - Replace Auto Exploit CommonPortScan with priority-based open/closed logic using closed-port consensus baseline and retry confirmation.

2026-04-02 - Jackson - Remove extra `IBurpExtender` scan classes so Burp loads only `ninja.ssrf.BurpExtender` and shows Ninja SSRF GUI tab reliably.

2026-04-02 - Jackson - Disable separate XSPA active-scanner registration; keep port detection confined to Auto Exploit SSRF module.

2026-04-02 - Jackson - Add XSPA / local port scanner oracle active scan check using closed-port timing baseline.

2026-04-02 - Jackson - Rewrite common port scan open/closed/filtered detection using closed controls baseline + retry consistency + dominant-cluster suppression.

2026-03-21 - Harikrishnan - `SortableTableHelper.newViewRowNumberRenderer`: override `setValue` so `#` cells stay 1..n by view row (model holds sort keys like `Long`); Analysis sorter listener `invokeLater` + `revalidate`.

2026-03-21 - Harikrishnan - Analysis table: `#` column sortable by `insertionOrder` (default newest first); removed extra hidden column; cells still show 1..n by view row.

2026-03-21 - Harikrishnan - Param selector: Burp JSON/XML/multipart parameters grouped under **Body params** (not Other); location labels JSON/XML/Multipart; `findParameterForAttackParam` matches those locations.

2026-03-21 - Harikrishnan - Open redirect / DoS / file / port scan: `BurpParameterInjection` wraps `updateParameter` — Burp error #124 (unsupported param types like JSON/XML/multipart) falls back to raw replacement at `valueStart`/`valueEnd` with JSON/XML escaping where needed.

2026-03-21 - Harikrishnan - DoS config UI: hint (first row in Parameters to attack; plain URLs); heavy-file combo editable; validation dialogs parented to DoS window.

2026-03-21 - Harikrishnan - DoS (heavy file): use **Parameters to attack** via `resolveOpenRedirectParams` (fixes extension/manual flow with empty `getParamName()`). Preset heavy URLs stored plain; `urlEncode` when injecting into URL params. `stopDosAttackWorkers()` on Stop, Close, attack window close; `shutdownNow` + interrupt-aware loop.

2026-03-21 - Harikrishnan - Analysis `#` column: override `JTable.prepareRenderer` so row labels always use view row index after sort; `RowSorterListener` repaint.

2026-03-21 - Harikrishnan - Analysis table: hidden insertion-order column for default newest-first sort; `#` column unsortable and shows current view row (1..n) so numbers track the row after any sort; explicit comparators for Method, URL, Param, Detection.

2026-03-21 - Harikrishnan - Extensions → Ninja SSRF: submenu lists each attack (same as Analysis). Param selector defers attack config bar until at least one parameter is added, then shows only the chosen module(s). `NinjaSSRFAttackTab.setHideAttackToolbarUntilParamsAdded`.

2026-03-21 - Harikrishnan - Removed Attack queue tab; restored Analysis \"Pull new in-scope items\" flow and context-menu attacks. Extensions → Ninja SSRF → Attack selection opens Param selector directly (no queue). BurpExtender copy updated.

2026-03-21 - Harikrishnan - Analysis tab: primary-flow hint (Attack queue → Send to Param selector); \"Open Attack queue\" button; proxy import renamed to \"Scan proxy history for SSRF hints\" (optional). BurpExtender copy updated.

2026-03-21 - Harikrishnan - Attack queue: context menu nested Extensions → Ninja SSRF → Attack selection (`JMenu` + `JMenuItem`).

2026-03-21 - Harikrishnan - UI: `getColumnClass` on Analysis, Attacks (params, port/XSPA, DoS, file, open-redirect results), and SSRF Exploiter result models so `TableRowSorter` sorts numerics/enums correctly on all columns. Open redirect from Analysis opens Attacks + param selector only; \"Open redirect configuration…\" opens the scan tab (tooltips clarify flow).

2026-03-21 - Harikrishnan - Open redirect: `Location` allowed on any status including 200 when resolved host matches canary; body scan adds common redirect-related params (query, JSON, `<input name/value>`, `data-*`) plus existing meta/JS.

2026-03-21 - Harikrishnan - Open redirect detection stricter: pass probe `request` into `OpenRedirectDetector.detect`; percent-decode redirect values; resolve relative `Location`/`Refresh`/meta/JS URLs against request URL; `Location` hits only for status 301/302/303/307/308 with resolved host matching canary; body hits only via meta refresh or common `location`/`window.location` URL patterns (no raw substring). Labels \"Body nav\" / \"Loc+nav\".

2026-03-21 - Harikrishnan - Open redirect payloads: extended `basePayloads` from [PayloadsAllTheThings Open Redirect](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Open%20Redirect/README.md) (ideographic dot %E3%80%82 / U+3002, whitelist-domain suffix, @userinfo, nested http(s) in path, `?` second-URL, path folder host-like).

2026-03-21 - Harikrishnan - Open redirect detection: `Location`/`Refresh` targets parsed as URLs; host matched to canary (exact, port-aware, or subdomain of canary); body still flags canary substring reflection. Match column labels \"Possible URL redir (…)\"; green cell background for hits in brute-force probe table.

2026-03-21 - Harikrishnan - Open redirect custom URL: exhaustive scan — always extra encoding variants, merge `extraPayloadsFromAbsoluteUrl`, every `exhaustiveBypassModes()` applied per payload (deduped jobs); cap warning dialog. Added `parseCustomHttpHttpsUrl` / `ParsedCustomHttpUrl`, `exhaustiveBypassModes`, `mergePayloadListsDedupe`.

2026-03-21 - Harikrishnan - Open redirect domain UI: default uses `OpenRedirectPayloads.DEFAULT_OPEN_REDIRECT_URL` (`https://evil.com/`); optional \"Custom\" mode with one `http://`/`https://` URL validated via `OpenRedirectPayloads.hostFromValidatedHttpHttpsUrl` (URI parse, host required).

2026-03-21 - Harikrishnan - Open redirect scan module: Analysis context menu opens Attacks + \"Open redirect\" config tab; payload list from `OpenRedirectPayloads` (protocol-relative, slashes, encoding tricks) with per-request bypass rotation default; detection via `OpenRedirectDetector` (Location, Refresh, body contains canary domain); results window with sortable table and req/res viewer. Injects URL/body/cookie params and HTTP headers from \"Parameters to attack\" or auto-detected param.

2026-03-21 - Harikrishnan - Sortable tables (click column headers) with default newest-first: added `SortableTableHelper` / `SortKeys`, monotonic keys on candidates and exploit results, row sorters on Analysis, Attacks param table, port/attack/DoS/file result tables, SSRF Exploiter results; `#` column shows view position; list sort combos for available params and file payloads (scan order / A–Z / Z–A); custom adds for file targets prepend for “latest first” in list order.

2026-03-21 - Harikrishnan - Referer header: Analysis dedupe uses referer origin only (`scheme://host:port`), so multiple paths/queries to the same referer host show as one row; other headers unchanged.

2026-03-21 - Harikrishnan - Added Cursor rule `.cursor/rules/changelog-and-collab.mdc` (always on) so anyone pulling the repo—including collaborators—gets instructed to prepend `CHANGES.md` lines (`YYYY-MM-DD - Name - summary`) and write clear commits for substantive work.

2026-03-21 - Harikrishnan - Analysis tab deduplication for SSRF scope: cookies and headers collapse by name + value across requests; URL params dedupe by method, origin/path (ignores unrelated query keys), param name, and value; body params still keyed by full URL; added Cookie / Header / Body (raw) detection, header URL scan, scan order, and table/highlight colors.

2026-03-21 - Harikrishnan - Initial repository: Ninja-SSRF Burp extension (Gradle build, Java sources, docs, extension JAR).

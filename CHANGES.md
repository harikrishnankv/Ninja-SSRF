# Change history

Newest entries at the top. Use this format (one line per change set):

`YYYY-MM-DD - User - What changed`

---

2026-04-13 - Harikrishnan - Internal/XSPA full port scans: throttle Swing log updates, cap worker pool size on large ranges, avoid per-port attack table rows and repeated table resorting, hash response bodies without full string conversion, and fill the attack table only for open/suspicious ports after detection (with a short re-probe) so Burp stays responsive.

2026-03-21 - Harikrishnan - Added downloadable debug logs in both modules: Analysis tab (`Download analysis log...`) and Attack workspace (`Download attack log...`) to capture rows + request/response snapshots for correlation troubleshooting.

2026-03-21 - Harikrishnan - Bulk quick injection selection now uses Analysis detection metadata directly: exact param by name+offset first, then same-name params, with broad fallback only when Analysis has no detected param name.

2026-03-21 - Harikrishnan - Bulk Auto Exploit from Analysis now prioritizes the exact detected Analysis parameter (name + offsets when available) for collaborator injection instead of broad fallback probing across all extracted params.

2026-03-21 - Harikrishnan - Bulk Quick robustness: each selected request now always emits a result row (worker exceptions/failures included); RequestDispatcher now prefers exact param match by name+offset before fallback name match, improving payload injection reliability on multi-parameter requests.

2026-03-21 - Harikrishnan - Bulk Quick detection now runs with up to 10 concurrent workers (thread cap) instead of strict one-by-one, while preserving per-request injected probe capture and status rows.

2026-03-21 - Harikrishnan - Quick detection Status column now color-codes results: `Got interaction` = green, `No interaction` = red.

2026-03-21 - Harikrishnan - Raw parameter offset injection now auto-fixes `Content-Length` when present (non-chunked), reducing false `No response` outcomes where Repeater worked after manual edits.

2026-03-21 - Harikrishnan - Quick collaborator checks now wait/poll before final status: if response exists, waits +1s then polls; if no response, waits a few seconds and still polls Collaborator before marking `No interaction`.

2026-03-21 - Harikrishnan - Exploiter request injection now uses `BurpParameterInjection.updateParameterValue` (same robust path as attack modules), so collaborator payload is correctly injected/displayed for JSON/XML/multipart params (e.g., `jwksUri`).

2026-03-21 - Harikrishnan - DoS table now has explicit `Send selected to Repeater`, sending the exact stored injected request bytes (with collaborator/heavy payload) against the run’s target service.

2026-03-21 - Harikrishnan - Quick single-request collaborator flow now sends one OOB probe per parameter (not two http/https variants) and preserves injected request bytes in results so collaborator payload is visible in Request view.

2026-03-21 - Harikrishnan - Quick single-request Auto Exploit now always records row results (including failed/no-interaction) so URL/Status entries appear; Quick table now keeps `Parameter` column visible.

2026-03-21 - Harikrishnan - DoS heavy-file reliability: Stop/Close now performs graceful shutdown first (waits before forced interrupt) to reduce status=0 from cut connections; added explicit in-flight gate so pending requests never exceed thread count while waiting for responses.

2026-03-21 - Harikrishnan - Bulk Quick Auto Exploit now keeps injected probe requests (with collaborator payload), adds `Parameter` column in Quick view, and highlights injected parameter + collaborator payload in the request viewer on row click.

2026-03-21 - Harikrishnan - Quick detection view now shows URL + Status (`Got interaction`/`No interaction`); clicking a row still shows request/response for that URL.

2026-03-21 - Harikrishnan - Analysis right-click menu simplified to two entries only: `Auto exploit module` and `Attack module` (submenu of attacks); removed `Attack All` from Analysis context menu.

2026-03-21 - Harikrishnan - Analysis multi-select Auto Exploit: opens SSRF Exploiter directly in Quick mode (no Param selector), auto-detects params per URL, runs collaborator-only checks, and shows per-URL SUCCESS/FAILED rows in the UI.

2026-03-21 - Harikrishnan - Auto Exploit mode split: Quick = collaborator-only checks; Balanced/Aggressive restored to full checks (internal/encoding/metadata/protocol/DNS-rebinding + optional common port scan) with their prior UI options.

2026-03-21 - Harikrishnan - Auto Exploit simplified to collaborator-only detection/execution; removed collaborator/port-specific option controls from the Exploiter UI (across Quick/Balanced/Aggressive modes).

2026-03-21 - Harikrishnan - Auto Exploit now goes through Param selector (new "Run Auto Exploit SSRF" module/button uses selected target + selected parameters); replaced payload baseline/domain literals from `example.com` to `www.google.com`.

2026-03-21 - Harikrishnan - Internal file/metadata: "Try all payloads" checkbox defaults to on.

2026-03-21 - Harikrishnan - Internal file/metadata config: removed Threads / Max requests controls; fixed `FILE_METADATA_ATTACK_THREADS=10`, `FILE_METADATA_ATTACK_MAX_REQUESTS=200`.

2026-03-21 - Harikrishnan - DoS URL params: `strictPercentEncodeUtf8` (RFC 3986 unreserved) + offset injection; skips Burp `buildParameter` for that path so values like `(MMA)` and `/` encode fully.

2026-03-21 - Harikrishnan - Analysis `#`: show per-row `insertionOrder` in the cell (not 1..n rank); sort by `#` orders rows by that id (e.g. 200,199,198); other sorts keep each row’s id so the column is non-consecutive.

2026-03-21 - Harikrishnan - Open redirect: hints via `JEditorPane` (Burp/FlatLAF shows raw HTML in `JLabel`); status column shows em dash when no response; `parseHttpStatusLine` fallback after `analyzeResponse`.

2026-03-21 - Harikrishnan - `SortableTableHelper.newViewRowNumberRenderer`: override `setValue` (used on attack/result tables, not Analysis `#`).

2026-03-21 - Harikrishnan - Analysis table: `#` column sortable by `insertionOrder` (default newest first); hidden-seq column removed earlier.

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

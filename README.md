# Ninja SSRF – Burp Suite Extension

Burp extension to **passively identify** endpoints that may be vulnerable to SSRF (Server-Side Request Forgery) and collect them in an **Analysis** tab for manual review.

## Part 1 – Detection and manual review

1. **Automatic analysis from HTTP history**  
   The extension uses Burp’s **Proxy HTTP history** only (no resend – request and response are already there). It **automatically** processes history in batches of 50: when the tab is active it processes the first 50, waits a short delay, then processes the next 50 if more arrived, and so on. No button to click. It looks for:
   - **Parameter names**: `url`, `host`, `uri`, `path`, `dest`, `redirect`, `link`, `src`, `target`, and other common SSRF-related names (in URL or body).
   - **Parameter values**: Values that look like URLs (`http://...`, `https://...`).
   - **Body content**: Raw request body searched for `http://` or `https://` (URL-like patterns).
   - **No duplicates**: Each endpoint (method + URL) is added at most once.

2. **Analysis tab**  
   Results appear in the **Ninja SSRF** tab:
   - **Table**: #, Method, URL, **Detection** (URL param / Body param with different colors), Param name.
   - **On row click**: Request and response are shown below the table.
   - **Remove**: “Remove selected” removes the current row; “Clear all” clears the list.
   - You can manually verify and remove false positives.

## Build

- **Requirements**: Java 11+ (Gradle wrapper is included).

```bash
./gradlew jar
```

Output: `build/libs/Ninja_SSRF-1.0.0.jar`

Optional: build a fat JAR (includes runtime dependencies; Burp API is still provided by Burp):

```bash
./gradlew fatJar
```

## Load in Burp Suite

1. Open Burp → **Extender** → **Extensions** → **Add**.
2. **Extension type**: Java.
3. **Extension file**: Choose `build/libs/Ninja_SSRF-1.0.0.jar`.
4. Click **Next**. If loading fails, ensure you use a JAR built with the same Java version Burp uses (typically Java 11 or 17).

The **Ninja SSRF** tab appears in the main window. Browse traffic through Burp Proxy; entries go into **Proxy → HTTP history**. The extension automatically analyzes history in batches of 50 (with a short delay between batches) and fills the table with potential SSRF endpoints. No user action needed.

## Project layout

```
Ninja-SSRF/
├── build.gradle.kts
├── settings.gradle
├── README.md
└── src/main/java/ninja/ssrf/
    ├── BurpExtender.java        # Entry point, adds tab only (no HTTP listener)
    ├── NinjaSSRFTab.java        # Analysis UI + "Scan HTTP history" button
    ├── SSRFScanner.java         # Scans one request (params + URL patterns)
    └── SSRFCandidate.java       # Model for one detected endpoint
```

## Detection type colors

- **URL param**: Light blue – parameter was in the URL (query string).
- **Body param**: Light orange – parameter or URL pattern was in the request body.

## Next (Part 2+)

Planned: active testing / exploitation features building on the Analysis list (e.g. send to Repeater, payloads, etc.).

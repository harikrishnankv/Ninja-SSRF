package ninja.ssrf.redirect;

import burp.IExtensionHelpers;
import burp.IRequestInfo;
import burp.IResponseInfo;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Flags possible open redirects when a resolved <em>target</em> matches the canary host: decoded
 * {@code Location} (including on {@code 200} if present), {@code Refresh}, HTML meta refresh,
 * common {@code location} JS assignments, query/form/JSON fields named like {@code redirect_uri},
 * {@code next}, {@code return}, {@code url}, etc. Relative values resolve against the probe request URL.
 */
public final class OpenRedirectDetector {

    public enum MatchKind {
        NONE,
        LOCATION,
        REFRESH,
        BODY,
        LOCATION_AND_BODY
    }

    private static final Pattern META_REFRESH_CONTENT_FIRST = Pattern.compile(
            "(?is)<meta\\s[^>]*content\\s*=\\s*[\"']([^\"']+)[\"'][^>]*http-equiv\\s*=\\s*[\"']?\\s*refresh\\s*[\"']?",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern META_REFRESH_HTTP_EQUIV_FIRST = Pattern.compile(
            "(?is)<meta\\s[^>]*http-equiv\\s*=\\s*[\"']?\\s*refresh\\s*[\"']?[^>]*content\\s*=\\s*[\"']([^\"']+)[\"']",
            Pattern.CASE_INSENSITIVE);
    private static final Pattern META_REFRESH_URL_IN_CONTENT = Pattern.compile(
            "(?i)\\burl\\s*=\\s*([^;\\s\"']+)", Pattern.CASE_INSENSITIVE);

    private static final Pattern[] JS_NAV_URL = new Pattern[] {
            Pattern.compile("location\\.href\\s*=\\s*[\"']([^\"']+)[\"']", Pattern.CASE_INSENSITIVE),
            Pattern.compile("location\\.replace\\s*\\(\\s*[\"']([^\"']+)[\"']", Pattern.CASE_INSENSITIVE),
            Pattern.compile("location\\.assign\\s*\\(\\s*[\"']([^\"']+)[\"']", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\blocation\\s*=\\s*[\"']([^\"']+)[\"']", Pattern.CASE_INSENSITIVE),
            Pattern.compile("window\\.location\\s*=\\s*[\"']([^\"']+)[\"']", Pattern.CASE_INSENSITIVE),
            Pattern.compile("window\\.location\\.href\\s*=\\s*[\"']([^\"']+)[\"']", Pattern.CASE_INSENSITIVE),
    };

    /** Common redirect-related parameter names (query, forms, JSON) — cf. open-redirect cheat sheets. */
    private static final String BODY_REDIRECT_PARAM_ALT =
            "redirect_uri|redirect_url|post_logout_redirect_uri|redirect|next|next_url|return|return_url|"
                    + "return_to|returnto|returnTo|return_path|dest|destination|continue|goto|target|redir|rurl|"
                    + "url|checkout_url|image_url|login_url|success_url|error_url|callback|view|go|out|source_url|"
                    + "done_uri";

    private static final Pattern BODY_PARAM_QUOTED = Pattern.compile(
            "(?i)(?:[?&]|\\A|\\s)(?:" + BODY_REDIRECT_PARAM_ALT + ")\\s*=\\s*[\"']([^\"']+)[\"']");
    private static final Pattern BODY_PARAM_UNQUOTED = Pattern.compile(
            "(?i)(?:[?&]|\\A|\\s)(?:" + BODY_REDIRECT_PARAM_ALT + ")\\s*=\\s*([^&\\s\"'<>]+)");
    private static final Pattern BODY_JSON_REDIRECT = Pattern.compile(
            "(?i)\"(?:" + BODY_REDIRECT_PARAM_ALT + ")\"\\s*:\\s*\"([^\"\\\\]*(?:\\\\.[^\"\\\\]*)*)\"");
    private static final Pattern BODY_FORM_NAME_THEN_VALUE = Pattern.compile(
            "(?is)<input[^>]+name\\s*=\\s*[\"'](?:" + BODY_REDIRECT_PARAM_ALT + ")[\"'][^>]*value\\s*=\\s*[\"']([^\"']*)[\"']");
    private static final Pattern BODY_FORM_VALUE_THEN_NAME = Pattern.compile(
            "(?is)<input[^>]+value\\s*=\\s*[\"']([^\"']+)[\"'][^>]*name\\s*=\\s*[\"'](?:" + BODY_REDIRECT_PARAM_ALT + ")[\"']");
    private static final Pattern BODY_DATA_ATTR_REDIRECT = Pattern.compile(
            "(?i)data-(?:redirect|redirect_uri|redirect_url|next|return|url|target)\\s*=\\s*[\"']([^\"']+)[\"']");

    private OpenRedirectDetector() {}

    public static MatchKind detect(String canaryDomain, byte[] response, IExtensionHelpers helpers) {
        if (canaryDomain == null || canaryDomain.isEmpty()) {
            return MatchKind.NONE;
        }
        return detect(Collections.singletonList(canaryDomain), null, response, helpers);
    }

    /**
     * Same as {@link #detect(List, byte[], byte[], IExtensionHelpers)} without request context
     * (relative {@code Location} / body URLs cannot be resolved).
     */
    public static MatchKind detect(List<String> canaryDomains, byte[] response, IExtensionHelpers helpers) {
        return detect(canaryDomains, null, response, helpers);
    }

    /**
     * @param requestBytes the request that was sent for this response (for resolving relative targets)
     */
    public static MatchKind detect(List<String> canaryDomains, byte[] requestBytes, byte[] response,
                                   IExtensionHelpers helpers) {
        if (canaryDomains == null || canaryDomains.isEmpty() || response == null || response.length == 0) {
            return MatchKind.NONE;
        }
        List<String> needles = new ArrayList<>();
        for (String c : canaryDomains) {
            if (c == null) {
                continue;
            }
            String n = c.trim().toLowerCase(Locale.ROOT);
            if (!n.isEmpty()) {
                needles.add(n);
            }
        }
        if (needles.isEmpty()) {
            return MatchKind.NONE;
        }

        URL baseUrl = baseUrlFromRequest(requestBytes, helpers);

        IResponseInfo ri = helpers.analyzeResponse(response);
        List<String> headers = ri.getHeaders();

        // Location counts whenever the resolved target is the canary (including 200 + Location).
        boolean inLocation = locationHeaderMatchesAnyCanary(headers, needles, baseUrl);
        boolean inRefresh = refreshHeaderMatchesAnyCanary(headers, needles, baseUrl);

        int bodyOff = ri.getBodyOffset();
        boolean inBodyNav = false;
        if (bodyOff >= 0 && bodyOff < response.length) {
            String body = new String(response, bodyOff, response.length - bodyOff, StandardCharsets.UTF_8);
            inBodyNav = bodyNavigatesToCanary(body, needles, baseUrl);
        }

        if ((inLocation || inRefresh) && inBodyNav) {
            return MatchKind.LOCATION_AND_BODY;
        }
        if (inLocation) {
            return MatchKind.LOCATION;
        }
        if (inRefresh) {
            return MatchKind.REFRESH;
        }
        if (inBodyNav) {
            return MatchKind.BODY;
        }
        return MatchKind.NONE;
    }

    private static URL baseUrlFromRequest(byte[] requestBytes, IExtensionHelpers helpers) {
        if (requestBytes == null || requestBytes.length == 0 || helpers == null) {
            return null;
        }
        try {
            IRequestInfo info = helpers.analyzeRequest(requestBytes);
            return info.getUrl();
        } catch (Exception ignored) {
            return null;
        }
    }

    private static boolean locationHeaderMatchesAnyCanary(List<String> headers, List<String> canaryNeedles,
                                                          URL baseUrl) {
        for (String h : headers) {
            if (h == null) {
                continue;
            }
            String hl = h.toLowerCase(Locale.ROOT);
            if (!hl.startsWith("location:")) {
                continue;
            }
            String value = headerValueAfterName(h);
            if (resolvedRedirectMatchesAnyCanary(value, canaryNeedles, baseUrl)) {
                return true;
            }
        }
        return false;
    }

    private static boolean refreshHeaderMatchesAnyCanary(List<String> headers, List<String> canaryNeedles,
                                                         URL baseUrl) {
        for (String h : headers) {
            if (h == null) {
                continue;
            }
            String hl = h.toLowerCase(Locale.ROOT);
            if (!hl.startsWith("refresh:")) {
                continue;
            }
            String value = headerValueAfterName(h);
            String urlPart = extractRefreshUrlParameter(value);
            String target = urlPart != null ? urlPart : value;
            if (resolvedRedirectMatchesAnyCanary(target, canaryNeedles, baseUrl)) {
                return true;
            }
        }
        return false;
    }

    private static String headerValueAfterName(String headerLine) {
        int idx = headerLine.indexOf(':');
        if (idx < 0) {
            return "";
        }
        return headerLine.substring(idx + 1).trim();
    }

    private static String extractRefreshUrlParameter(String refreshValue) {
        if (refreshValue == null) {
            return null;
        }
        String v = refreshValue.trim();
        int ui = v.toLowerCase(Locale.ROOT).indexOf("url=");
        if (ui < 0) {
            return null;
        }
        String rest = v.substring(ui + 4).trim();
        int semi = rest.indexOf(';');
        if (semi >= 0) {
            rest = rest.substring(0, semi).trim();
        }
        if ((rest.startsWith("\"") && rest.endsWith("\"")) || (rest.startsWith("'") && rest.endsWith("'"))) {
            rest = rest.substring(1, rest.length() - 1).trim();
        }
        return rest.isEmpty() ? null : rest;
    }

    private static boolean resolvedRedirectMatchesAnyCanary(String raw, List<String> canaryNeedles, URL baseUrl) {
        String hostPort = resolvedHostPortFromRedirectValue(raw, baseUrl);
        if (hostPort == null) {
            return false;
        }
        for (String canary : canaryNeedles) {
            if (sameDomainOrHost(hostPort, canary)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Percent-decodes (up to a few rounds), parses absolute / protocol-relative URLs, or resolves
     * relative references against {@code baseUrl}.
     */
    private static String resolvedHostPortFromRedirectValue(String raw, URL baseUrl) {
        if (raw == null) {
            return null;
        }
        String v = urlDecodeRepeatedly(raw.trim(), 4);
        if (v.isEmpty()) {
            return null;
        }
        String direct = hostPortFromUriStyles(v);
        if (direct != null) {
            return direct;
        }
        if (baseUrl == null) {
            return null;
        }
        try {
            URL resolved = new URL(baseUrl, v);
            if (resolved.getHost() != null && !resolved.getHost().isEmpty()) {
                return formatHostPort(resolved.getHost(), resolved.getPort());
            }
        } catch (Exception ignored) {
            // fall through
        }
        return null;
    }

    private static String urlDecodeRepeatedly(String s, int maxRounds) {
        String cur = s;
        for (int i = 0; i < maxRounds; i++) {
            try {
                String next = URLDecoder.decode(cur, StandardCharsets.UTF_8.name());
                if (next.equals(cur)) {
                    break;
                }
                cur = next;
            } catch (Exception e) {
                break;
            }
        }
        return cur;
    }

    private static String hostPortFromUriStyles(String v) {
        if (v == null || v.isEmpty()) {
            return null;
        }
        try {
            URI uri = new URI(v);
            if (uri.getScheme() != null && uri.getHost() != null && !uri.getHost().isEmpty()) {
                return formatHostPort(uri.getHost(), uri.getPort());
            }
        } catch (URISyntaxException ignored) {
            // continue
        }
        if (v.startsWith("//")) {
            try {
                URI uri = new URI("https:" + v);
                if (uri.getHost() != null && !uri.getHost().isEmpty()) {
                    return formatHostPort(uri.getHost(), uri.getPort());
                }
            } catch (URISyntaxException ignored) {
                return null;
            }
        }
        return null;
    }

    private static String formatHostPort(String host, int port) {
        String h = host.toLowerCase(Locale.ROOT);
        return port > 0 ? h + ":" + port : h;
    }

    private static boolean sameDomainOrHost(String redirectHostPortLower, String canaryNeedleLower) {
        if (redirectHostPortLower == null || canaryNeedleLower == null) {
            return false;
        }
        String loc = redirectHostPortLower.toLowerCase(Locale.ROOT);
        String can = canaryNeedleLower.toLowerCase(Locale.ROOT);
        if (loc.equals(can)) {
            return true;
        }
        if (can.contains(":")) {
            return loc.equals(can);
        }
        int colon = loc.indexOf(':');
        String locHost = colon > 0 ? loc.substring(0, colon) : loc;
        if (locHost.equals(can)) {
            return true;
        }
        return locHost.endsWith("." + can);
    }

    private static boolean bodyNavigatesToCanary(String body, List<String> needles, URL baseUrl) {
        if (body == null || body.isEmpty()) {
            return false;
        }
        Set<String> candidates = new LinkedHashSet<>();
        collectMetaRefreshTargets(body, candidates);
        collectJsNavigationTargets(body, candidates);
        collectBodyRedirectParamTargets(body, candidates);
        for (String url : candidates) {
            if (url == null || url.trim().isEmpty()) {
                continue;
            }
            String t = url.trim();
            if (t.toLowerCase(Locale.ROOT).startsWith("javascript:")
                    || t.toLowerCase(Locale.ROOT).startsWith("data:")) {
                continue;
            }
            if (resolvedRedirectMatchesAnyCanary(t, needles, baseUrl)) {
                return true;
            }
        }
        return false;
    }

    private static void collectMetaRefreshTargets(String html, Set<String> out) {
        addMetaRefreshContentMatches(html, META_REFRESH_HTTP_EQUIV_FIRST, out);
        addMetaRefreshContentMatches(html, META_REFRESH_CONTENT_FIRST, out);
    }

    private static void addMetaRefreshContentMatches(String html, Pattern tagPattern, Set<String> out) {
        Matcher tm = tagPattern.matcher(html);
        while (tm.find()) {
            String content = tm.group(1);
            if (content == null) {
                continue;
            }
            String c = content.trim();
            Matcher um = META_REFRESH_URL_IN_CONTENT.matcher(c);
            boolean foundUrlParam = false;
            while (um.find()) {
                out.add(um.group(1).trim());
                foundUrlParam = true;
            }
            if (!foundUrlParam) {
                if (c.regionMatches(true, 0, "http://", 0, 7)
                        || c.regionMatches(true, 0, "https://", 0, 8)
                        || c.startsWith("//")) {
                    int semi = c.indexOf(';');
                    out.add(semi > 0 ? c.substring(0, semi).trim() : c);
                }
            }
        }
    }

    private static void collectJsNavigationTargets(String body, Set<String> out) {
        for (Pattern p : JS_NAV_URL) {
            Matcher m = p.matcher(body);
            while (m.find()) {
                out.add(m.group(1).trim());
            }
        }
    }

    /**
     * URLs/paths from query strings, JSON, hidden form fields, and {@code data-*} attributes that
     * use common redirect parameter names.
     */
    private static void collectBodyRedirectParamTargets(String body, Set<String> out) {
        addAllMatches(body, BODY_PARAM_QUOTED, 1, out);
        addAllMatches(body, BODY_PARAM_UNQUOTED, 1, out);
        addAllMatches(body, BODY_JSON_REDIRECT, 1, out);
        addAllMatches(body, BODY_FORM_NAME_THEN_VALUE, 1, out);
        addAllMatches(body, BODY_FORM_VALUE_THEN_NAME, 1, out);
        addAllMatches(body, BODY_DATA_ATTR_REDIRECT, 1, out);
    }

    private static void addAllMatches(String haystack, Pattern p, int group, Set<String> out) {
        Matcher m = p.matcher(haystack);
        while (m.find()) {
            String v = m.group(group);
            if (v != null) {
                String t = v.trim();
                if (t.length() >= 2) {
                    out.add(unescapeJsonString(t));
                }
            }
        }
    }

    private static String unescapeJsonString(String s) {
        if (s == null || !s.contains("\\")) {
            return s;
        }
        return s.replace("\\\"", "\"").replace("\\\\", "\\").replace("\\/", "/");
    }

    public static String matchLabel(MatchKind k) {
        switch (k) {
            case LOCATION:
                return "Possible URL redir (Location)";
            case REFRESH:
                return "Possible URL redir (Refresh)";
            case BODY:
                return "Possible URL redir (Body)";
            case LOCATION_AND_BODY:
                return "Possible URL redir (Loc+Body)";
            case NONE:
            default:
                return "—";
        }
    }
}

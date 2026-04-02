package ninja.ssrf;

import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IRequestInfo;

import java.net.URL;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Represents a potential SSRF endpoint detected by scanning.
 * Includes offsets into the raw request for highlighting the matched pattern.
 */
public class SSRFCandidate {

    private static final AtomicLong INSERT_SEQ = new AtomicLong();

    public enum DetectionType {
        URL_PARAM("URL param"),
        BODY_PARAM("Body param"),
        COOKIE("Cookie"),
        HEADER("Header"),
        BODY_SCHEME("Body (raw)"),
        /** From Repeater, Proxy history, etc. — not from automated SSRF scan. */
        MANUAL("Manual (queue)");

        private final String label;

        DetectionType(String label) {
            this.label = label;
        }

        public String getLabel() {
            return label;
        }
    }

    private final String method;
    private final String url;
    private final DetectionType detectionType;
    private final String paramName;  // optional: which param triggered detection
    /** Value that triggered detection; used for deduplication (cookie/header especially). */
    private final String matchValue;
    /** Monotonic id for default table sort (newest / last pulled first). */
    private final long insertionOrder;
    private final IHttpRequestResponse messageInfo;
    private final int highlightStart;
    private final int highlightEnd;

    public SSRFCandidate(String method, String url, DetectionType detectionType,
                         String paramName, IHttpRequestResponse messageInfo,
                         int highlightStart, int highlightEnd, String matchValue) {
        this.method = method;
        this.url = url;
        this.detectionType = detectionType;
        this.paramName = paramName != null ? paramName : "";
        this.matchValue = matchValue != null ? matchValue : "";
        this.insertionOrder = INSERT_SEQ.incrementAndGet();
        this.messageInfo = messageInfo;
        this.highlightStart = highlightStart;
        this.highlightEnd = highlightEnd;
    }

    public String getMatchValue() {
        return matchValue;
    }

    public long getInsertionOrder() {
        return insertionOrder;
    }

    /**
     * Origin + path only (no query, no fragment) so the same SSRF URL param on one endpoint
     * is not duplicated when unrelated query keys differ.
     */
    private static String urlParamLocationKey(String fullUrl) {
        try {
            URL u = new URL(fullUrl);
            String path = u.getPath();
            if (path == null) {
                path = "";
            }
            String auth = u.getAuthority();
            if (auth == null) {
                auth = "";
            }
            return u.getProtocol() + "://" + auth + path;
        } catch (Exception e) {
            int q = fullUrl.indexOf('?');
            int h = fullUrl.indexOf('#');
            int end = fullUrl.length();
            if (q >= 0) {
                end = Math.min(end, q);
            }
            if (h >= 0) {
                end = Math.min(end, h);
            }
            return fullUrl.substring(0, end);
        }
    }

    /**
     * Referer-only: one Analysis row per referer origin (scheme + host[:port]), ignoring path/query.
     */
    private static String refererOriginDedupeKey(String refererValue) {
        String trimmed = refererValue.trim();
        try {
            URL u = new URL(trimmed);
            String auth = u.getAuthority();
            if (auth == null) {
                auth = "";
            }
            return u.getProtocol().toLowerCase(Locale.ROOT) + "://" + auth.toLowerCase(Locale.ROOT);
        } catch (Exception e) {
            return trimmed.toLowerCase(Locale.ROOT);
        }
    }

    /**
     * Key for de-duplicating rows in the Analysis table.
     * Cookies and headers collapse across requests when name + value match.
     * Referer: collapses to one row per referer host origin (not full URL).
     * URL params: same method, path (query ignored), param name, and value → one row.
     * Body params: still keyed by full request URL including query.
     */
    public String dedupeKey() {
        String norm = matchValue.trim().toLowerCase(Locale.ROOT);
        switch (detectionType) {
            case COOKIE:
                return "c:" + paramName.toLowerCase(Locale.ROOT) + ":" + norm;
            case HEADER:
                if ("referer".equals(paramName.toLowerCase(Locale.ROOT))) {
                    return "h:referer:" + refererOriginDedupeKey(matchValue);
                }
                return "h:" + paramName.toLowerCase(Locale.ROOT) + ":" + norm;
            case URL_PARAM:
                return "u:" + method + ":" + urlParamLocationKey(url) + ":"
                        + paramName.toLowerCase(Locale.ROOT) + ":" + norm;
            case BODY_PARAM:
                return "b:" + method + ":" + url + ":" + paramName.toLowerCase(Locale.ROOT) + ":" + norm;
            case BODY_SCHEME:
                return "r:" + method + ":" + url + ":" + norm;
            case MANUAL:
                return "m:" + insertionOrder;
        }
        throw new AssertionError(detectionType);
    }

    /**
     * Build a candidate from any Burp message (Repeater, history, site map) for the attack queue / param selector.
     * Uses {@code MANUAL} detection type so each row keeps a unique key even when URL matches another request.
     */
    public static SSRFCandidate fromManualMessage(IHttpRequestResponse message, IExtensionHelpers helpers) {
        if (message == null || helpers == null) {
            return null;
        }
        byte[] req = message.getRequest();
        if (req == null || req.length == 0) {
            return null;
        }
        IRequestInfo ri = helpers.analyzeRequest(message.getHttpService(), req);
        String method = ri.getMethod() != null ? ri.getMethod() : "GET";
        URL u = ri.getUrl();
        String urlStr = u != null ? u.toString() : "";
        return new SSRFCandidate(method, urlStr, DetectionType.MANUAL, "", message, -1, -1, "");
    }

    public String getMethod() {
        return method;
    }

    public String getUrl() {
        return url;
    }

    public DetectionType getDetectionType() {
        return detectionType;
    }

    public String getParamName() {
        return paramName;
    }

    public IHttpRequestResponse getMessageInfo() {
        return messageInfo;
    }

    /**
     * Start offset (in bytes / characters) of the matched pattern within the raw request.
     * -1 if not available.
     */
    public int getHighlightStart() {
        return highlightStart;
    }

    /**
     * End offset (exclusive) of the matched pattern within the raw request.
     * -1 if not available.
     */
    public int getHighlightEnd() {
        return highlightEnd;
    }
}


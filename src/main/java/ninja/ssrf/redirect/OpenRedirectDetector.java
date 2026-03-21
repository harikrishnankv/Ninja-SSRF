package ninja.ssrf.redirect;

import burp.IExtensionHelpers;
import burp.IResponseInfo;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;

/**
 * Detects whether a canary domain appears in redirect-related headers or the response body.
 */
public final class OpenRedirectDetector {

    public enum MatchKind {
        NONE,
        LOCATION,
        REFRESH,
        BODY,
        LOCATION_AND_BODY
    }

    private OpenRedirectDetector() {}

    public static MatchKind detect(String canaryDomain, byte[] response, IExtensionHelpers helpers) {
        if (canaryDomain == null || canaryDomain.isEmpty() || response == null || response.length == 0) {
            return MatchKind.NONE;
        }
        String needle = canaryDomain.trim().toLowerCase(Locale.ROOT);
        if (needle.isEmpty()) {
            return MatchKind.NONE;
        }

        IResponseInfo ri = helpers.analyzeResponse(response);
        List<String> headers = ri.getHeaders();
        boolean inLocation = false;
        boolean inRefresh = false;
        for (String h : headers) {
            if (h == null) {
                continue;
            }
            String hl = h.toLowerCase(Locale.ROOT);
            if (hl.startsWith("location:") && hl.contains(needle)) {
                inLocation = true;
            }
            if (hl.startsWith("refresh:") && hl.contains(needle)) {
                inRefresh = true;
            }
        }
        int bodyOff = ri.getBodyOffset();
        if (bodyOff >= 0 && bodyOff < response.length) {
            String body = new String(response, bodyOff, response.length - bodyOff, StandardCharsets.UTF_8)
                    .toLowerCase(Locale.ROOT);
            boolean inBody = body.contains(needle);
            if ((inLocation || inRefresh) && inBody) {
                return MatchKind.LOCATION_AND_BODY;
            }
            if (inLocation) {
                return MatchKind.LOCATION;
            }
            if (inRefresh) {
                return MatchKind.REFRESH;
            }
            if (inBody) {
                return MatchKind.BODY;
            }
            return MatchKind.NONE;
        }
        if (inLocation) {
            return MatchKind.LOCATION;
        }
        if (inRefresh) {
            return MatchKind.REFRESH;
        }
        return MatchKind.NONE;
    }

    public static String matchLabel(MatchKind k) {
        switch (k) {
            case LOCATION:
                return "Location";
            case REFRESH:
                return "Refresh";
            case BODY:
                return "Body";
            case LOCATION_AND_BODY:
                return "Location+Body";
            case NONE:
            default:
                return "—";
        }
    }
}

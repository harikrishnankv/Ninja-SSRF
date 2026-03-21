package ninja.ssrf;

import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IParameter;
import burp.IRequestInfo;

import java.net.URL;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Scans a single HTTP request for SSRF-prone parameters and URL patterns.
 * Returns an SSRFCandidate with highlight offsets if something interesting is found.
 */
public final class SSRFScanner {

    /**
     * Parameter names that are strong SSRF indicators.
     * Includes common patterns plus extras from practical SSRF cheat sheets.
     */
    private static final Set<String> SSRF_PARAM_NAMES = new HashSet<>(Arrays.asList(
            "url", "uri", "host", "path", "dest", "destination", "redirect", "link",
            "src", "source", "target", "next", "return",
            "redirect_uri", "redirect_url", "return_url", "returnurl", "return_uri",
            "callback", "continue", "out",
            "view", "file", "document", "document_url", "folder", "root", "doc", "img", "load",
            "domain", "site", "address", "page", "feed", "avatar", "logo", "webhook",
            "import_url",
            // Sometimes applications use very generic names or even scheme-looking names
            "http", "https", "ftp", "gopher", "dict", "ws",
            "hostname", "port"
    ));

    private static final int MAX_BODY_SCAN = 64 * 1024;
    private static final byte[][] BODY_SCHEME_MARKERS = new byte[][] {
            "http://".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1),
            "https://".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1),
            "ftp://".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1),
            "file://".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1),
            "gopher://".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1),
            "dict://".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1),
            "ws://".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1),
            "wss://".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1)
    };

    private SSRFScanner() {}

    /**
     * Analyze one request. Returns an SSRF candidate if the request looks SSRF-relevant, else null.
     * The provided requestInfo and request must correspond to messageInfo.getRequest().
     */
    public static SSRFCandidate analyze(IExtensionHelpers helpers, byte[] request, IRequestInfo requestInfo,
                                     IHttpRequestResponse messageInfo) {
        if (request == null || requestInfo == null) {
            return null;
        }

        URL url = requestInfo.getUrl();
        String method = requestInfo.getMethod();
        String urlString = url.toString();

        List<IParameter> parameters = requestInfo.getParameters();
        if (parameters != null) {
            for (IParameter param : parameters) {
                String name = param.getName();
                String value = param.getValue();
                if (name == null) name = "";
                if (value == null) value = "";

                boolean nameMatch = SSRF_PARAM_NAMES.contains(name.toLowerCase());

                // Value-based detection: look for any URL-like scheme, not just http/https.
                String lowerValue = value.toLowerCase();
                boolean valueHasUrl = lowerValue.contains("http://") || lowerValue.contains("https://")
                        || lowerValue.contains("ftp://") || lowerValue.contains("file://")
                        || lowerValue.contains("gopher://") || lowerValue.contains("dict://")
                        || lowerValue.contains("ws://") || lowerValue.contains("wss://");

                if (nameMatch || valueHasUrl) {
                    SSRFCandidate.DetectionType type = (param.getType() == IParameter.PARAM_URL)
                            ? SSRFCandidate.DetectionType.URL_PARAM
                            : SSRFCandidate.DetectionType.BODY_PARAM;
                    int hs = param.getValueStart();
                    int he = param.getValueEnd();
                    return new SSRFCandidate(method, urlString, type, name, messageInfo, hs, he);
                }
            }
        }

        int bodyOffset = requestInfo.getBodyOffset();
        if (bodyOffset >= 0 && bodyOffset < request.length) {
            int bodyLen = request.length - bodyOffset;
            if (bodyLen > MAX_BODY_SCAN) bodyLen = MAX_BODY_SCAN;
            int to = bodyOffset + bodyLen;

            int firstHit = -1;
            int firstEnd = -1;
            for (byte[] marker : BODY_SCHEME_MARKERS) {
                int hit = helpers.indexOf(request, marker, false, bodyOffset, to);
                if (hit >= 0 && (firstHit == -1 || hit < firstHit)) {
                    // Find end of the URL-ish token
                    int end = hit;
                    while (end < to) {
                        byte b = request[end];
                        if (b == 32 || b == 9 || b == 10 || b == 13) break;
                        end++;
                    }
                    firstHit = hit;
                    firstEnd = end;
                }
            }
            if (firstHit >= 0) {
                return new SSRFCandidate(method, urlString, SSRFCandidate.DetectionType.BODY_PARAM,
                        "(body)", messageInfo, firstHit, firstEnd);
            }
        }

        return null;
    }
}

package ninja.ssrf;

import burp.IExtensionHelpers;
import burp.IHttpRequestResponse;
import burp.IParameter;
import burp.IRequestInfo;

import java.net.URL;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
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

    private static boolean valueHasUrlScheme(String lowerValue) {
        return lowerValue.contains("http://") || lowerValue.contains("https://")
                || lowerValue.contains("ftp://") || lowerValue.contains("file://")
                || lowerValue.contains("gopher://") || lowerValue.contains("dict://")
                || lowerValue.contains("ws://") || lowerValue.contains("wss://");
    }

    /**
     * Burp may expose parameter values still encoded in some flows.
     * Decode a couple of rounds so http%3A%2F%2F... and double-encoded variants are detected.
     */
    private static boolean valueHasUrlSchemeMaybeEncoded(IExtensionHelpers helpers, String value) {
        if (value == null || value.isEmpty()) {
            return false;
        }

        String current = value;
        for (int i = 0; i < 3; i++) {
            String lower = current.toLowerCase(Locale.ROOT);
            if (valueHasUrlScheme(lower)) {
                return true;
            }
            String decoded = helpers.urlDecode(current);
            if (decoded == null || decoded.equals(current)) {
                break;
            }
            current = decoded;
        }
        return false;
    }

    private static boolean isBodyLikeParam(byte paramType) {
        return paramType == IParameter.PARAM_BODY
                || paramType == IParameter.PARAM_JSON
                || paramType == IParameter.PARAM_XML
                || paramType == IParameter.PARAM_XML_ATTR
                || paramType == IParameter.PARAM_MULTIPART_ATTR;
    }

    private static SSRFCandidate candidateFromParameter(String method, String urlString, IParameter param,
            IHttpRequestResponse messageInfo, SSRFCandidate.DetectionType type) {
        String name = param.getName();
        if (name == null) name = "";
        String value = param.getValue();
        if (value == null) value = "";
        int hs = param.getValueStart();
        int he = param.getValueEnd();
        return new SSRFCandidate(method, urlString, type, name, messageInfo, hs, he, value);
    }

    /**
     * First header whose value looks URL-like. Highlights the header value portion in the raw request.
     */
    private static SSRFCandidate analyzeHeaders(IExtensionHelpers helpers, byte[] request,
            IRequestInfo requestInfo, IHttpRequestResponse messageInfo, String method, String urlString) {
        List<String> headers = requestInfo.getHeaders();
        if (headers == null || headers.size() <= 1) {
            return null;
        }
        String reqText = helpers.bytesToString(request);
        int headerStartOffset = reqText.indexOf("\r\n");
        if (headerStartOffset < 0) {
            return null;
        }
        headerStartOffset += 2;

        for (int i = 1; i < headers.size(); i++) {
            String line = headers.get(i);
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String hName = line.substring(0, colon).trim();
            String hVal = line.substring(colon + 1).trim();
            if (hName.isEmpty()) {
                continue;
            }
            String lowerVal = hVal.toLowerCase(Locale.ROOT);
            if (!valueHasUrlScheme(lowerVal)) {
                continue;
            }

            int lineStart = reqText.indexOf(line, headerStartOffset);
            if (lineStart < 0) {
                continue;
            }
            int valueStartInLine = line.indexOf(':') + 1;
            while (valueStartInLine < line.length() && line.charAt(valueStartInLine) == ' ') {
                valueStartInLine++;
            }
            int hs = lineStart + valueStartInLine;
            int he = lineStart + line.length();
            return new SSRFCandidate(method, urlString, SSRFCandidate.DetectionType.HEADER,
                    hName, messageInfo, hs, he, hVal);
        }
        return null;
    }

    /**
     * Analyze one request. Returns an SSRF candidate if the request looks SSRF-relevant, else null.
     * The provided requestInfo and request must correspond to messageInfo.getRequest().
     * Order: URL params, body-like params, cookies, URL-like header values, then raw body schemes.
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
                if (param.getType() != IParameter.PARAM_URL) {
                    continue;
                }
                SSRFCandidate c = matchParameter(helpers, method, urlString, param, messageInfo,
                        SSRFCandidate.DetectionType.URL_PARAM);
                if (c != null) {
                    return c;
                }
            }
            for (IParameter param : parameters) {
                if (!isBodyLikeParam(param.getType())) {
                    continue;
                }
                SSRFCandidate c = matchParameter(helpers, method, urlString, param, messageInfo,
                        SSRFCandidate.DetectionType.BODY_PARAM);
                if (c != null) {
                    return c;
                }
            }
            for (IParameter param : parameters) {
                if (param.getType() != IParameter.PARAM_COOKIE) {
                    continue;
                }
                SSRFCandidate c = matchParameter(helpers, method, urlString, param, messageInfo,
                        SSRFCandidate.DetectionType.COOKIE);
                if (c != null) {
                    return c;
                }
            }
            for (IParameter param : parameters) {
                byte t = param.getType();
                if (t == IParameter.PARAM_URL || t == IParameter.PARAM_COOKIE || isBodyLikeParam(t)) {
                    continue;
                }
                SSRFCandidate c = matchParameter(helpers, method, urlString, param, messageInfo,
                        SSRFCandidate.DetectionType.BODY_PARAM);
                if (c != null) {
                    return c;
                }
            }
        }

        SSRFCandidate headerHit = analyzeHeaders(helpers, request, requestInfo, messageInfo, method, urlString);
        if (headerHit != null) {
            return headerHit;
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
                String rawToken = helpers.bytesToString(
                        Arrays.copyOfRange(request, firstHit, firstEnd));
                return new SSRFCandidate(method, urlString, SSRFCandidate.DetectionType.BODY_SCHEME,
                        "(body)", messageInfo, firstHit, firstEnd, rawToken);
            }
        }

        return null;
    }

    private static SSRFCandidate matchParameter(IExtensionHelpers helpers, String method, String urlString, IParameter param,
            IHttpRequestResponse messageInfo, SSRFCandidate.DetectionType type) {
        String name = param.getName();
        String value = param.getValue();
        if (name == null) name = "";
        if (value == null) value = "";

        boolean nameMatch = SSRF_PARAM_NAMES.contains(name.toLowerCase(Locale.ROOT));
        boolean valueHasUrl = valueHasUrlSchemeMaybeEncoded(helpers, value);

        if (nameMatch || valueHasUrl) {
            return candidateFromParameter(method, urlString, param, messageInfo, type);
        }
        return null;
    }
}

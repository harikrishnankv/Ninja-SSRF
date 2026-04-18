package ninja.ssrf;

import burp.IExtensionHelpers;
import burp.IParameter;
import burp.IRequestInfo;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Burp {@code buildParameter}/{@code updateParameter} only support URL, url-encoded body, and cookie
 * parameters. JSON, XML, and multipart attributes throw e.g. "Error #124: Action is not supported
 * for this parameter type". This helper tries the native API first, then raw byte replacement
 * using {@link IParameter#getValueStart()}/{@link IParameter#getValueEnd()}.
 */
public final class BurpParameterInjection {

    private BurpParameterInjection() {}

    public static boolean supportsNativeUpdate(byte type) {
        return type == IParameter.PARAM_URL
                || type == IParameter.PARAM_BODY
                || type == IParameter.PARAM_COOKIE;
    }

    /**
     * @param urlEncodeWhenUrlParam when true and type is {@link IParameter#PARAM_URL}, encode for query placement.
     * @param strictUrlQueryEncoding when true with URL params, use {@link #strictPercentEncodeUtf8} and skip Burp
     *                               {@code buildParameter} (avoids partial encoding e.g. {@code ( )} left raw, or
     *                               double-encoding {@code %}).
     */
    public static byte[] updateParameterValue(IExtensionHelpers helpers, byte[] request, IParameter orig,
                                              String payload, boolean urlEncodeWhenUrlParam) {
        return updateParameterValue(helpers, request, orig, payload, urlEncodeWhenUrlParam, false);
    }

    public static byte[] updateParameterValue(IExtensionHelpers helpers, byte[] request, IParameter orig,
                                              String payload, boolean urlEncodeWhenUrlParam,
                                              boolean strictUrlQueryEncoding) {
        if (helpers == null || request == null || orig == null || payload == null) {
            return null;
        }
        String v = payload;
        if (urlEncodeWhenUrlParam && orig.getType() == IParameter.PARAM_URL) {
            v = strictUrlQueryEncoding ? strictPercentEncodeUtf8(payload) : helpers.urlEncode(payload);
        }
        boolean skipNativeBurpBuild = strictUrlQueryEncoding && orig.getType() == IParameter.PARAM_URL;
        if (supportsNativeUpdate(orig.getType()) && !skipNativeBurpBuild) {
            try {
                IParameter np = helpers.buildParameter(orig.getName(), v, orig.getType());
                return helpers.updateParameter(request, np);
            } catch (Exception ignored) {
                // Burp #124 or similar — fall through
            }
        }
        return replaceParameterBytesByOffsets(helpers, request, orig, payload, urlEncodeWhenUrlParam,
                strictUrlQueryEncoding);
    }

    /**
     * RFC 3986 unreserved only stay literal; all other UTF-8 bytes become {@code %XX} (uppercase hex).
     * Stronger than {@link IExtensionHelpers#urlEncode} for nested URLs in query values (e.g. {@code ( )} → {@code %28 %29}).
     */
    public static String strictPercentEncodeUtf8(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder sb = new StringBuilder(s.length() * 3);
        for (int i = 0; i < s.length(); ) {
            int cp = s.codePointAt(i);
            i += Character.charCount(cp);
            if ((cp >= 'A' && cp <= 'Z') || (cp >= 'a' && cp <= 'z') || (cp >= '0' && cp <= '9')
                    || cp == '-' || cp == '.' || cp == '_' || cp == '~') {
                sb.appendCodePoint(cp);
            } else {
                for (byte b : new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8)) {
                    sb.append(String.format("%%%02X", b & 0xff));
                }
            }
        }
        return sb.toString();
    }

    private static byte[] replaceParameterBytesByOffsets(IExtensionHelpers helpers, byte[] request,
                                                           IParameter orig, String rawPayload,
                                                           boolean urlEncodeWhenUrlParam,
                                                           boolean strictUrlQueryEncoding) {
        int s = orig.getValueStart();
        int e = orig.getValueEnd();
        // e == s is valid for empty values (e.g. JSON key with ""), and we still need to inject.
        if (s < 0 || e < s || e > request.length || s > request.length) {
            return null;
        }
        byte[] slice = Arrays.copyOfRange(request, s, e);
        String seg = helpers.bytesToString(slice);
        byte[] mid;
        switch (orig.getType()) {
            case IParameter.PARAM_JSON:
                if (seg.length() >= 2 && seg.charAt(0) == '"' && seg.endsWith("\"")) {
                    mid = helpers.stringToBytes("\"" + escapeJsonString(rawPayload) + "\"");
                } else {
                    mid = helpers.stringToBytes(escapeJsonString(rawPayload));
                }
                break;
            case IParameter.PARAM_XML:
            case IParameter.PARAM_XML_ATTR:
                mid = helpers.stringToBytes(escapeXml(rawPayload));
                break;
            case IParameter.PARAM_MULTIPART_ATTR:
                mid = helpers.stringToBytes(rawPayload);
                break;
            case IParameter.PARAM_URL:
                if (!urlEncodeWhenUrlParam) {
                    mid = helpers.stringToBytes(rawPayload);
                } else if (strictUrlQueryEncoding) {
                    mid = helpers.stringToBytes(strictPercentEncodeUtf8(rawPayload));
                } else {
                    mid = helpers.stringToBytes(helpers.urlEncode(rawPayload));
                }
                break;
            case IParameter.PARAM_COOKIE:
                mid = helpers.stringToBytes(helpers.urlEncode(rawPayload));
                break;
            case IParameter.PARAM_BODY:
                mid = helpers.stringToBytes(helpers.urlEncode(rawPayload));
                break;
            default:
                mid = urlEncodeWhenUrlParam
                        ? helpers.stringToBytes(helpers.urlEncode(rawPayload))
                        : helpers.stringToBytes(rawPayload);
                break;
        }
        byte[] out = new byte[s + mid.length + (request.length - e)];
        System.arraycopy(request, 0, out, 0, s);
        System.arraycopy(mid, 0, out, s, mid.length);
        System.arraycopy(request, e, out, s + mid.length, request.length - e);
        return adjustContentLengthIfPresent(helpers, out);
    }

    /**
     * Raw offset replacement can change body size. If request carries Content-Length (and is not chunked),
     * rebuild the message with corrected Content-Length so upstream does not hang waiting for bytes.
     */
    private static byte[] adjustContentLengthIfPresent(IExtensionHelpers helpers, byte[] request) {
        if (helpers == null || request == null || request.length == 0) {
            return request;
        }
        try {
            IRequestInfo info = helpers.analyzeRequest(request);
            int bodyOffset = info.getBodyOffset();
            List<String> headers = new ArrayList<>(info.getHeaders());
            if (headers.isEmpty()) {
                return request;
            }
            boolean hasContentLength = false;
            boolean chunked = false;
            for (int i = 1; i < headers.size(); i++) {
                String h = headers.get(i);
                if (h == null) continue;
                String hl = h.toLowerCase();
                if (hl.startsWith("transfer-encoding:") && hl.contains("chunked")) {
                    chunked = true;
                    break;
                }
                if (hl.startsWith("content-length:")) {
                    int bodyLen = Math.max(0, request.length - Math.max(0, bodyOffset));
                    headers.set(i, "Content-Length: " + bodyLen);
                    hasContentLength = true;
                }
            }
            if (chunked || !hasContentLength) {
                return request;
            }
            byte[] body = bodyOffset >= 0 && bodyOffset <= request.length
                    ? Arrays.copyOfRange(request, bodyOffset, request.length)
                    : new byte[0];
            return helpers.buildHttpMessage(headers, body);
        } catch (Exception ignored) {
            return request;
        }
    }

    static String escapeJsonString(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\':
                    sb.append("\\\\");
                    break;
                case '"':
                    sb.append("\\\"");
                    break;
                case '\n':
                    sb.append("\\n");
                    break;
                case '\r':
                    sb.append("\\r");
                    break;
                case '\t':
                    sb.append("\\t");
                    break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                    break;
            }
        }
        return sb.toString();
    }

    static String escapeXml(String s) {
        StringBuilder sb = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&':
                    sb.append("&amp;");
                    break;
                case '<':
                    sb.append("&lt;");
                    break;
                case '>':
                    sb.append("&gt;");
                    break;
                case '"':
                    sb.append("&quot;");
                    break;
                case '\'':
                    sb.append("&apos;");
                    break;
                default:
                    sb.append(c);
                    break;
            }
        }
        return sb.toString();
    }
}

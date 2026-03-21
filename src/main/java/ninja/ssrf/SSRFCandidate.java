package ninja.ssrf;

import burp.IHttpRequestResponse;

/**
 * Represents a potential SSRF endpoint detected by scanning.
 * Includes offsets into the raw request for highlighting the matched pattern.
 */
public class SSRFCandidate {

    public enum DetectionType {
        URL_PARAM("URL param"),
        BODY_PARAM("Body param");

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
    private final IHttpRequestResponse messageInfo;
    private final int highlightStart;
    private final int highlightEnd;

    public SSRFCandidate(String method, String url, DetectionType detectionType,
                         String paramName, IHttpRequestResponse messageInfo,
                         int highlightStart, int highlightEnd) {
        this.method = method;
        this.url = url;
        this.detectionType = detectionType;
        this.paramName = paramName != null ? paramName : "";
        this.messageInfo = messageInfo;
        this.highlightStart = highlightStart;
        this.highlightEnd = highlightEnd;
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

package com.ironsuite.core;

import java.awt.Color;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;

    /**
     * Thread-safe-at-the-boundary data model representing a complete HTTP request/response
     * exchange. Scalar fields remain mutable because interceptors build an exchange in stages;
     * byte arrays and header collections are copied whenever they cross this object's boundary.
     */
public class HttpRequestResponse {

    private static final AtomicLong ID_COUNTER = new AtomicLong(1);
    private static final byte[] CRLF = "\r\n".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] DOUBLE_CRLF = "\r\n\r\n".getBytes(StandardCharsets.US_ASCII);

    // --- Request fields ---
    private long id;
    private String method;
    private String url;
    private String host;
    private int port;
    private String path;
    private String protocol;
    private Map<String, List<String>> requestHeaders;
    private byte[] requestBody;

    // --- Response fields ---
    private int statusCode;
    private String statusReason;
    private Map<String, List<String>> responseHeaders;
    private byte[] responseBody;
    private String mimeType;
    private long contentLength;

    // --- Metadata ---
    private Instant timestamp;
    private long duration; // milliseconds
    private String comment;
    private Color highlight;
    private boolean inScope;

    // ========== Constructors ==========

    /** Default constructor with auto-generated ID. */
    public HttpRequestResponse() {
        this.id = ID_COUNTER.getAndIncrement();
        this.requestHeaders = new LinkedHashMap<>();
        this.responseHeaders = new LinkedHashMap<>();
        this.requestBody = new byte[0];
        this.responseBody = new byte[0];
        this.protocol = "HTTP/1.1";
        this.method = "GET";
        this.path = "/";
        this.port = 80;
        this.host = "";
        this.url = "";
        this.timestamp = Instant.now();
        this.comment = "";
    }

    /**
     * Construct from raw HTTP request bytes.
     * Parses the request line, headers, and body.
     */
    public HttpRequestResponse(byte[] rawRequest) {
        this();
        if (rawRequest == null || rawRequest.length == 0) return;
        parseRawRequest(rawRequest);
    }

    /**
     * Construct from raw HTTP request and response bytes.
     */
    public HttpRequestResponse(byte[] rawRequest, byte[] rawResponse) {
        this(rawRequest);
        if (rawResponse != null && rawResponse.length > 0) {
            parseRawResponse(rawResponse);
        }
    }

    // ========== Parsing ==========

    private void parseRawRequest(byte[] raw) {
        String rawStr = new String(raw, StandardCharsets.UTF_8);
        int headerEnd = rawStr.indexOf("\r\n\r\n");
        if (headerEnd == -1) headerEnd = rawStr.indexOf("\n\n");

        String headerSection;
        if (headerEnd != -1) {
            headerSection = rawStr.substring(0, headerEnd);
            // Body offset must be computed in BYTES, not chars: headerEnd is a char index
            // into the decoded string, but the body is sliced out of the raw byte array.
            // A multi-byte header value would otherwise misalign the split and corrupt the body.
            int delimLen = rawStr.indexOf("\r\n\r\n") != -1 ? 4 : 2;
            int bodyStart = headerSection.getBytes(StandardCharsets.UTF_8).length + delimLen;
            if (bodyStart < raw.length) {
                this.requestBody = Arrays.copyOfRange(raw, bodyStart, raw.length);
            }
        } else {
            headerSection = rawStr;
            this.requestBody = new byte[0];
        }

        String[] lines = headerSection.split("\\r?\\n");
        if (lines.length == 0) return;

        // Parse request line: METHOD path HTTP/version
        String requestLine = lines[0];
        String[] parts = requestLine.split("\\s+", 3);
        if (parts.length >= 1) this.method = parts[0];
        if (parts.length >= 2) this.path = parts[1];
        if (parts.length >= 3) this.protocol = parts[2];

        // Parse headers
        this.requestHeaders = new LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            int colonIdx = line.indexOf(':');
            if (colonIdx > 0) {
                String name = line.substring(0, colonIdx).trim();
                String value = line.substring(colonIdx + 1).trim();
                this.requestHeaders.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
            }
        }

        // Extract host from Host header
        List<String> hostValues = getHeaderCaseInsensitive(this.requestHeaders, "Host");
        if (!hostValues.isEmpty()) {
            String hostHeader = hostValues.get(0);
            if (hostHeader.contains(":")) {
                String[] hp = hostHeader.split(":", 2);
                this.host = hp[0];
                try {
                    this.port = Integer.parseInt(hp[1].trim());
                } catch (NumberFormatException e) {
                    this.port = 80;
                }
            } else {
                this.host = hostHeader;
                this.port = 80;
            }
        }

        // Build URL if not absolute
        if (this.path.startsWith("http://") || this.path.startsWith("https://")) {
            this.url = this.path;
            extractFromUrl(this.url);
        } else {
            String scheme = this.port == 443 ? "https" : "http";
            boolean defaultPort = (scheme.equals("http") && this.port == 80)
                    || (scheme.equals("https") && this.port == 443);
            this.url = scheme + "://" + this.host
                    + (defaultPort ? "" : ":" + this.port)
                    + this.path;
        }
    }

    private void parseRawResponse(byte[] raw) {
        String rawStr = new String(raw, StandardCharsets.UTF_8);
        int headerEnd = rawStr.indexOf("\r\n\r\n");
        if (headerEnd == -1) headerEnd = rawStr.indexOf("\n\n");

        String headerSection;
        if (headerEnd != -1) {
            headerSection = rawStr.substring(0, headerEnd);
            // Body offset must be computed in BYTES, not chars (see parseRawRequest).
            int delimLen = rawStr.indexOf("\r\n\r\n") != -1 ? 4 : 2;
            int bodyStart = headerSection.getBytes(StandardCharsets.UTF_8).length + delimLen;
            if (bodyStart < raw.length) {
                this.responseBody = Arrays.copyOfRange(raw, bodyStart, raw.length);
            }
        } else {
            headerSection = rawStr;
            this.responseBody = new byte[0];
        }

        String[] lines = headerSection.split("\\r?\\n");
        if (lines.length == 0) return;

        // Parse status line: HTTP/1.1 200 OK
        String statusLine = lines[0];
        String[] parts = statusLine.split("\\s+", 3);
        if (parts.length >= 2) {
            try {
                this.statusCode = Integer.parseInt(parts[1]);
            } catch (NumberFormatException e) {
                this.statusCode = 0;
            }
        }
        if (parts.length >= 3) {
            this.statusReason = parts[2];
        }

        // Parse response headers
        this.responseHeaders = new LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            String line = lines[i];
            int colonIdx = line.indexOf(':');
            if (colonIdx > 0) {
                String name = line.substring(0, colonIdx).trim();
                String value = line.substring(colonIdx + 1).trim();
                this.responseHeaders.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
            }
        }

        // Extract MIME type
        List<String> ctValues = getHeaderCaseInsensitive(this.responseHeaders, "Content-Type");
        if (!ctValues.isEmpty()) {
            String ct = ctValues.get(0);
            int semiIdx = ct.indexOf(';');
            this.mimeType = semiIdx > 0 ? ct.substring(0, semiIdx).trim() : ct.trim();
        }

        // Extract content length
        List<String> clValues = getHeaderCaseInsensitive(this.responseHeaders, "Content-Length");
        if (!clValues.isEmpty()) {
            try {
                this.contentLength = Long.parseLong(clValues.get(0).trim());
            } catch (NumberFormatException e) {
                this.contentLength = this.responseBody != null ? this.responseBody.length : 0;
            }
        } else {
            this.contentLength = this.responseBody != null ? this.responseBody.length : 0;
        }
    }

    private void extractFromUrl(String fullUrl) {
        try {
            java.net.URI uri = java.net.URI.create(fullUrl);
            if (uri.getHost() != null) this.host = uri.getHost();
            this.port = uri.getPort();
            if (this.port == -1) {
                this.port = "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
            }
            this.path = uri.getRawPath();
            if (uri.getRawQuery() != null) {
                this.path += "?" + uri.getRawQuery();
            }
            if (this.path == null || this.path.isEmpty()) {
                this.path = "/";
            }
        } catch (IllegalArgumentException e) {
            // Keep existing values on parse failure
        }
    }

    // ========== Raw Message Reconstruction ==========

    /** Reconstruct the raw HTTP request bytes from fields. */
    public byte[] getRawRequest() {
        StringBuilder sb = new StringBuilder();
        sb.append(method != null ? method : "GET").append(' ')
          .append(path != null ? path : "/").append(' ')
          .append(protocol != null ? protocol : "HTTP/1.1")
          .append("\r\n");

        if (requestHeaders != null) {
            for (var entry : requestHeaders.entrySet()) {
                for (String val : entry.getValue()) {
                    sb.append(entry.getKey()).append(": ").append(val).append("\r\n");
                }
            }
        }
        sb.append("\r\n");

        byte[] headerBytes = sb.toString().getBytes(StandardCharsets.UTF_8);
        if (requestBody != null && requestBody.length > 0) {
            byte[] result = new byte[headerBytes.length + requestBody.length];
            System.arraycopy(headerBytes, 0, result, 0, headerBytes.length);
            System.arraycopy(requestBody, 0, result, headerBytes.length, requestBody.length);
            return result;
        }
        return headerBytes;
    }

    /** Reconstruct the raw HTTP response bytes from fields. */
    public byte[] getRawResponse() {
        StringBuilder sb = new StringBuilder();
        sb.append(protocol != null ? protocol : "HTTP/1.1").append(' ')
          .append(statusCode).append(' ')
          .append(statusReason != null ? statusReason : getDefaultReasonPhrase(statusCode))
          .append("\r\n");

        if (responseHeaders != null) {
            for (var entry : responseHeaders.entrySet()) {
                for (String val : entry.getValue()) {
                    sb.append(entry.getKey()).append(": ").append(val).append("\r\n");
                }
            }
        }
        sb.append("\r\n");

        byte[] headerBytes = sb.toString().getBytes(StandardCharsets.UTF_8);
        if (responseBody != null && responseBody.length > 0) {
            byte[] result = new byte[headerBytes.length + responseBody.length];
            System.arraycopy(headerBytes, 0, result, 0, headerBytes.length);
            System.arraycopy(responseBody, 0, result, headerBytes.length, responseBody.length);
            return result;
        }
        return headerBytes;
    }

    /** Get the request as a readable string. */
    public String getRequestAsString() {
        byte[] raw = getRawRequest();
        return new String(raw, StandardCharsets.UTF_8);
    }

    /** Get the response as a readable string. */
    public String getResponseAsString() {
        byte[] raw = getRawResponse();
        return new String(raw, StandardCharsets.UTF_8);
    }

    /** Create a deep copy of this HttpRequestResponse. */
    public HttpRequestResponse copy() {
        HttpRequestResponse clone = new HttpRequestResponse();
        clone.id = ID_COUNTER.getAndIncrement();
        clone.method = this.method;
        clone.url = this.url;
        clone.host = this.host;
        clone.port = this.port;
        clone.path = this.path;
        clone.protocol = this.protocol;
        clone.statusCode = this.statusCode;
        clone.statusReason = this.statusReason;
        clone.mimeType = this.mimeType;
        clone.contentLength = this.contentLength;
        clone.timestamp = this.timestamp;
        clone.duration = this.duration;
        clone.comment = this.comment;
        clone.highlight = this.highlight;
        clone.inScope = this.inScope;

        // Deep copy headers
        clone.requestHeaders = new LinkedHashMap<>();
        if (this.requestHeaders != null) {
            for (var entry : this.requestHeaders.entrySet()) {
                clone.requestHeaders.put(entry.getKey(), new ArrayList<>(entry.getValue()));
            }
        }
        clone.responseHeaders = new LinkedHashMap<>();
        if (this.responseHeaders != null) {
            for (var entry : this.responseHeaders.entrySet()) {
                clone.responseHeaders.put(entry.getKey(), new ArrayList<>(entry.getValue()));
            }
        }

        // Deep copy byte arrays
        clone.requestBody = this.requestBody != null ? this.requestBody.clone() : new byte[0];
        clone.responseBody = this.responseBody != null ? this.responseBody.clone() : new byte[0];

        return clone;
    }

    // ========== Getters & Setters ==========

    public long getId() { return id; }
    public void setId(long id) { this.id = id; }

    /**
     * Raises the auto-generated ID counter so the next constructed exchange cannot reuse an ID
     * already stored in a reopened project. {@code HttpRequestResponse} hands out IDs from a
     * process-local counter that starts at 1 on every launch; without this, the first request
     * proxied in a fresh session would carry id 1 and {@link ProjectDatabase#saveRequest} would
     * silently overwrite the persisted row with id 1 instead of appending.
     * <p>
     * Only ever moves the counter forward; calling it with a smaller value is a no-op.
     */
    public static void advanceIdPast(long existingId) {
        long target = existingId + 1;
        long current;
        do {
            current = ID_COUNTER.get();
        } while (target > current && !ID_COUNTER.compareAndSet(current, target));
    }

    public String getMethod() { return method; }
    public void setMethod(String method) { this.method = method; }

    public String getUrl() { return url; }
    public void setUrl(String url) { this.url = url; }

    /**
     * Reparses the current URL to refresh host, port and request-target. Call this after
     * building a request field-by-field (method, url, headers, body) so that
     * {@link #getRawRequest()} renders the request-target the URL actually names. Sending is
     * unaffected: {@code IronHttpClient} derives its connection target from the URL directly.
     */
    public void refreshTargetFromUrl() {
        if (url != null) {
            extractFromUrl(url);
        }
    }

    public String getHost() { return host; }
    public void setHost(String host) { this.host = host; }

    public int getPort() { return port; }
    public void setPort(int port) { this.port = port; }

    public String getPath() { return path; }
    public void setPath(String path) { this.path = path; }

    public String getProtocol() { return protocol; }
    public void setProtocol(String protocol) { this.protocol = protocol; }

    public Map<String, List<String>> getRequestHeaders() { return copyHeaders(requestHeaders); }
    public void setRequestHeaders(Map<String, List<String>> requestHeaders) { this.requestHeaders = copyHeaders(requestHeaders); }

    public byte[] getRequestBody() { return requestBody != null ? requestBody.clone() : new byte[0]; }
    public void setRequestBody(byte[] requestBody) { this.requestBody = requestBody != null ? requestBody.clone() : new byte[0]; }

    public int getStatusCode() { return statusCode; }
    public void setStatusCode(int statusCode) { this.statusCode = statusCode; }

    public String getStatusReason() { return statusReason; }
    public void setStatusReason(String statusReason) { this.statusReason = statusReason; }

    public Map<String, List<String>> getResponseHeaders() { return copyHeaders(responseHeaders); }
    public void setResponseHeaders(Map<String, List<String>> responseHeaders) { this.responseHeaders = copyHeaders(responseHeaders); }

    public byte[] getResponseBody() { return responseBody != null ? responseBody.clone() : new byte[0]; }
    public void setResponseBody(byte[] responseBody) { this.responseBody = responseBody != null ? responseBody.clone() : new byte[0]; }

    public String getMimeType() { return mimeType; }
    public void setMimeType(String mimeType) { this.mimeType = mimeType; }

    public long getContentLength() { return contentLength; }
    public void setContentLength(long contentLength) { this.contentLength = contentLength; }

    public Instant getTimestamp() { return timestamp; }
    public void setTimestamp(Instant timestamp) { this.timestamp = timestamp; }

    public long getDuration() { return duration; }
    public void setDuration(long duration) { this.duration = duration; }

    public String getComment() { return comment; }
    public void setComment(String comment) { this.comment = comment; }

    public Color getHighlight() { return highlight; }
    public void setHighlight(Color highlight) { this.highlight = highlight; }

    public boolean isInScope() { return inScope; }
    public void setInScope(boolean inScope) { this.inScope = inScope; }

    // ========== Utility ==========

    /**
     * Case-insensitive header lookup helper.
     */
    public static List<String> getHeaderCaseInsensitive(Map<String, List<String>> headers, String name) {
        if (headers == null || name == null) return Collections.emptyList();
        for (var entry : headers.entrySet()) {
            if (entry.getKey().equalsIgnoreCase(name)) {
                return entry.getValue() == null
                        ? Collections.emptyList()
                        : Collections.unmodifiableList(new ArrayList<>(entry.getValue()));
            }
        }
        return Collections.emptyList();
    }

    private static Map<String, List<String>> copyHeaders(Map<String, List<String>> headers) {
        Map<String, List<String>> copy = new LinkedHashMap<>();
        if (headers != null) {
            for (var entry : headers.entrySet()) {
                if (entry.getKey() != null) {
                    copy.put(entry.getKey(), entry.getValue() == null
                            ? new ArrayList<>()
                            : new ArrayList<>(entry.getValue()));
                }
            }
        }
        return copy;
    }

    private static String getDefaultReasonPhrase(int statusCode) {
        return switch (statusCode) {
            case 100 -> "Continue";
            case 200 -> "OK";
            case 201 -> "Created";
            case 204 -> "No Content";
            case 301 -> "Moved Permanently";
            case 302 -> "Found";
            case 304 -> "Not Modified";
            case 400 -> "Bad Request";
            case 401 -> "Unauthorized";
            case 403 -> "Forbidden";
            case 404 -> "Not Found";
            case 405 -> "Method Not Allowed";
            case 500 -> "Internal Server Error";
            case 502 -> "Bad Gateway";
            case 503 -> "Service Unavailable";
            default -> "Unknown";
        };
    }

    @Override
    public String toString() {
        return "HttpRequestResponse{id=%d, method='%s', url='%s', status=%d, size=%d}"
                .formatted(id, method, url, statusCode,
                        responseBody != null ? responseBody.length : 0);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        HttpRequestResponse that = (HttpRequestResponse) o;
        return id == that.id;
    }

    @Override
    public int hashCode() {
        return Long.hashCode(id);
    }
}

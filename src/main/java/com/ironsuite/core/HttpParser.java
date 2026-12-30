package com.ironsuite.core;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.logging.Logger;

/**
 * Static utility class for parsing and building raw HTTP messages.
 * Provides methods for URL decomposition, header parsing, cookie extraction,
 * and raw message reconstruction.
 */
public final class HttpParser {

    private static final Logger LOG = Logger.getLogger(HttpParser.class.getName());

    private HttpParser() {
        // Non-instantiable utility class
    }

    // ========== Request/Response Parsing ==========

    /**
     * Parse raw HTTP request bytes into an HttpRequestResponse object.
     *
     * @param rawRequest the raw request bytes
     * @return a populated HttpRequestResponse, or an empty one if parsing fails
     */
    public static HttpRequestResponse parseRequest(byte[] rawRequest) {
        if (rawRequest == null || rawRequest.length == 0) {
            return new HttpRequestResponse();
        }
        return new HttpRequestResponse(rawRequest);
    }

    /**
     * Parse raw HTTP response bytes and populate the response fields of the target object.
     *
     * @param rawResponse the raw response bytes
     * @param target the HttpRequestResponse to populate with response data
     */
    public static void parseResponse(byte[] rawResponse, HttpRequestResponse target) {
        if (rawResponse == null || rawResponse.length == 0 || target == null) return;

        String rawStr = new String(rawResponse, StandardCharsets.UTF_8);
        int headerEnd = rawStr.indexOf("\r\n\r\n");
        int delimLen = 4;
        if (headerEnd == -1) {
            headerEnd = rawStr.indexOf("\n\n");
            delimLen = 2;
        }

        String headerSection;
        if (headerEnd != -1) {
            headerSection = rawStr.substring(0, headerEnd);
            int bodyStartByte = headerSection.getBytes(StandardCharsets.UTF_8).length + delimLen;
            if (bodyStartByte < rawResponse.length) {
                target.setResponseBody(Arrays.copyOfRange(rawResponse, bodyStartByte, rawResponse.length));
            } else {
                target.setResponseBody(new byte[0]);
            }
        } else {
            headerSection = rawStr;
            target.setResponseBody(new byte[0]);
        }

        String[] lines = headerSection.split("\\r?\\n");
        if (lines.length == 0) return;

        // Parse status line
        String statusLine = lines[0];
        String[] parts = statusLine.split("\\s+", 3);
        if (parts.length >= 2) {
            try {
                target.setStatusCode(Integer.parseInt(parts[1]));
            } catch (NumberFormatException e) {
                target.setStatusCode(0);
            }
        }
        if (parts.length >= 3) {
            target.setStatusReason(parts[2]);
        }

        // Parse headers
        Map<String, List<String>> headers = new LinkedHashMap<>();
        for (int i = 1; i < lines.length; i++) {
            int colonIdx = lines[i].indexOf(':');
            if (colonIdx > 0) {
                String name = lines[i].substring(0, colonIdx).trim();
                String value = lines[i].substring(colonIdx + 1).trim();
                headers.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
            }
        }
        target.setResponseHeaders(headers);

        // Extract MIME type
        List<String> ctValues = HttpRequestResponse.getHeaderCaseInsensitive(headers, "Content-Type");
        if (!ctValues.isEmpty()) {
            String ct = ctValues.get(0);
            int semiIdx = ct.indexOf(';');
            target.setMimeType(semiIdx > 0 ? ct.substring(0, semiIdx).trim() : ct.trim());
        }

        // Extract content length
        List<String> clValues = HttpRequestResponse.getHeaderCaseInsensitive(headers, "Content-Length");
        if (!clValues.isEmpty()) {
            try {
                target.setContentLength(Long.parseLong(clValues.get(0).trim()));
            } catch (NumberFormatException e) {
                target.setContentLength(target.getResponseBody() != null ? target.getResponseBody().length : 0);
            }
        } else {
            target.setContentLength(target.getResponseBody() != null ? target.getResponseBody().length : 0);
        }
    }

    // ========== Parameter & Cookie Extraction ==========

    /**
     * Extract query parameters from a URL.
     *
     * @param url the URL string
     * @return a map of parameter names to their values (multiple values per key supported)
     */
    public static Map<String, List<String>> extractParameters(String url) {
        Map<String, List<String>> params = new LinkedHashMap<>();
        if (url == null || url.isEmpty()) return params;

        String query;
        int qIdx = url.indexOf('?');
        if (qIdx == -1) return params;
        query = url.substring(qIdx + 1);

        // Remove fragment
        int hashIdx = query.indexOf('#');
        if (hashIdx != -1) {
            query = query.substring(0, hashIdx);
        }

        for (String pair : query.split("&")) {
            if (pair.isEmpty()) continue;
            int eqIdx = pair.indexOf('=');
            String key, value;
            if (eqIdx > 0) {
                key = urlDecode(pair.substring(0, eqIdx));
                value = urlDecode(pair.substring(eqIdx + 1));
            } else {
                key = urlDecode(pair);
                value = "";
            }
            params.computeIfAbsent(key, k -> new ArrayList<>()).add(value);
        }
        return params;
    }

    /**
     * Parse a Cookie header value into name-value pairs.
     *
     * @param cookieHeaderValue the Cookie header value (e.g., "name1=val1; name2=val2")
     * @return a map of cookie name to value
     */
    public static Map<String, String> extractCookies(String cookieHeaderValue) {
        Map<String, String> cookies = new LinkedHashMap<>();
        if (cookieHeaderValue == null || cookieHeaderValue.isEmpty()) return cookies;

        for (String part : cookieHeaderValue.split(";")) {
            String trimmed = part.trim();
            if (trimmed.isEmpty()) continue;
            int eqIdx = trimmed.indexOf('=');
            if (eqIdx > 0) {
                cookies.put(trimmed.substring(0, eqIdx).trim(), trimmed.substring(eqIdx + 1).trim());
            } else {
                cookies.put(trimmed, "");
            }
        }
        return cookies;
    }

    // ========== URL Utilities ==========

    /**
     * Normalize a URL: lowercase scheme and host, remove default ports,
     * remove fragment, sort query parameters.
     *
     * @param url the URL to normalize
     * @return the normalized URL, or the original if parsing fails
     */
    public static String normalizeUrl(String url) {
        if (url == null || url.isEmpty()) return url;
        try {
            URI uri = URI.create(url);
            String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase() : "http";
            String host = uri.getHost() != null ? uri.getHost().toLowerCase() : "";
            int port = uri.getPort();
            String path = uri.getRawPath();
            String query = uri.getRawQuery();

            // Remove default ports
            if ((scheme.equals("http") && port == 80) || (scheme.equals("https") && port == 443)) {
                port = -1;
            }

            // Normalize path
            if (path == null || path.isEmpty()) path = "/";

            StringBuilder sb = new StringBuilder();
            sb.append(scheme).append("://").append(host);
            if (port > 0) sb.append(':').append(port);
            sb.append(path);

            // Sort query parameters for canonical form
            if (query != null && !query.isEmpty()) {
                String[] pairs = query.split("&");
                Arrays.sort(pairs);
                sb.append('?').append(String.join("&", pairs));
            }

            return sb.toString();
        } catch (IllegalArgumentException e) {
            LOG.fine("Failed to normalize URL: " + url);
            return url;
        }
    }

    /**
     * Extract the hostname from a URL.
     */
    public static String extractHost(String url) {
        if (url == null || url.isEmpty()) return "";
        try {
            URI uri = URI.create(url);
            return uri.getHost() != null ? uri.getHost() : "";
        } catch (IllegalArgumentException e) {
            // Fallback: manual parsing
            String working = url;
            int schemeEnd = working.indexOf("://");
            if (schemeEnd > 0) working = working.substring(schemeEnd + 3);
            int slashIdx = working.indexOf('/');
            if (slashIdx > 0) working = working.substring(0, slashIdx);
            int colonIdx = working.indexOf(':');
            if (colonIdx > 0) working = working.substring(0, colonIdx);
            int atIdx = working.indexOf('@');
            if (atIdx > 0) working = working.substring(atIdx + 1);
            return working;
        }
    }

    /**
     * Extract the port from a URL. Returns default port (80/443) if not specified.
     */
    public static int extractPort(String url) {
        if (url == null || url.isEmpty()) return 80;
        try {
            URI uri = URI.create(url);
            int port = uri.getPort();
            if (port > 0) return port;
            return "https".equalsIgnoreCase(uri.getScheme()) ? 443 : 80;
        } catch (IllegalArgumentException e) {
            return url.toLowerCase().startsWith("https") ? 443 : 80;
        }
    }

    /**
     * Extract the path (with query string) from a URL.
     */
    public static String extractPath(String url) {
        if (url == null || url.isEmpty()) return "/";
        try {
            URI uri = URI.create(url);
            String path = uri.getRawPath();
            if (path == null || path.isEmpty()) path = "/";
            if (uri.getRawQuery() != null) {
                path += "?" + uri.getRawQuery();
            }
            return path;
        } catch (IllegalArgumentException e) {
            int schemeEnd = url.indexOf("://");
            if (schemeEnd < 0) return url;
            int pathStart = url.indexOf('/', schemeEnd + 3);
            return pathStart >= 0 ? url.substring(pathStart) : "/";
        }
    }

    /**
     * Extract the protocol/scheme from a URL ("http" or "https").
     */
    public static String extractProtocol(String url) {
        if (url == null || url.isEmpty()) return "http";
        try {
            URI uri = URI.create(url);
            return uri.getScheme() != null ? uri.getScheme().toLowerCase() : "http";
        } catch (IllegalArgumentException e) {
            return url.toLowerCase().startsWith("https") ? "https" : "http";
        }
    }

    // ========== Header Parsing ==========

    /**
     * Parse a raw header block string into a map.
     * The header block should NOT include the request/status line.
     *
     * @param headerBlock multi-line string of headers
     * @return map of header names to list of values
     */
    public static Map<String, List<String>> parseHeaders(String headerBlock) {
        Map<String, List<String>> headers = new LinkedHashMap<>();
        if (headerBlock == null || headerBlock.isEmpty()) return headers;

        for (String line : headerBlock.split("\\r?\\n")) {
            if (line.isEmpty()) continue;
            // Handle header continuation (lines starting with whitespace)
            if (line.startsWith(" ") || line.startsWith("\t")) {
                // Append to last header value (obsolete folding per RFC 7230)
                if (!headers.isEmpty()) {
                    var lastEntry = new ArrayList<>(headers.entrySet());
                    var entry = lastEntry.get(lastEntry.size() - 1);
                    List<String> vals = entry.getValue();
                    if (!vals.isEmpty()) {
                        vals.set(vals.size() - 1, vals.get(vals.size() - 1) + " " + line.trim());
                    }
                }
                continue;
            }

            int colonIdx = line.indexOf(':');
            if (colonIdx > 0) {
                String name = line.substring(0, colonIdx).trim();
                String value = line.substring(colonIdx + 1).trim();
                headers.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
            }
        }
        return headers;
    }

    // ========== Raw Message Building ==========

    /**
     * Build a raw HTTP request byte array from components.
     */
    public static byte[] buildRawRequest(String method, String path, String protocol,
                                          Map<String, List<String>> headers, byte[] body) {
        StringBuilder sb = new StringBuilder();
        sb.append(method != null ? method : "GET").append(' ')
          .append(path != null ? path : "/").append(' ')
          .append(protocol != null ? protocol : "HTTP/1.1")
          .append("\r\n");

        if (headers != null) {
            for (var entry : headers.entrySet()) {
                for (String val : entry.getValue()) {
                    sb.append(entry.getKey()).append(": ").append(val).append("\r\n");
                }
            }
        }
        sb.append("\r\n");

        byte[] headerBytes = sb.toString().getBytes(StandardCharsets.UTF_8);
        if (body != null && body.length > 0) {
            byte[] result = new byte[headerBytes.length + body.length];
            System.arraycopy(headerBytes, 0, result, 0, headerBytes.length);
            System.arraycopy(body, 0, result, headerBytes.length, body.length);
            return result;
        }
        return headerBytes;
    }

    /**
     * Build a raw HTTP response byte array from components.
     */
    public static byte[] buildRawResponse(int statusCode, String reasonPhrase, String protocol,
                                           Map<String, List<String>> headers, byte[] body) {
        StringBuilder sb = new StringBuilder();
        sb.append(protocol != null ? protocol : "HTTP/1.1").append(' ')
          .append(statusCode).append(' ')
          .append(reasonPhrase != null ? reasonPhrase : "OK")
          .append("\r\n");

        if (headers != null) {
            for (var entry : headers.entrySet()) {
                for (String val : entry.getValue()) {
                    sb.append(entry.getKey()).append(": ").append(val).append("\r\n");
                }
            }
        }
        sb.append("\r\n");

        byte[] headerBytes = sb.toString().getBytes(StandardCharsets.UTF_8);
        if (body != null && body.length > 0) {
            byte[] result = new byte[headerBytes.length + body.length];
            System.arraycopy(headerBytes, 0, result, 0, headerBytes.length);
            System.arraycopy(body, 0, result, headerBytes.length, body.length);
            return result;
        }
        return headerBytes;
    }

    /**
     * Extract POST body parameters (application/x-www-form-urlencoded).
     *
     * @param body the raw body string
     * @return map of parameter names to list of values
     */
    public static Map<String, List<String>> extractBodyParameters(String body) {
        Map<String, List<String>> params = new LinkedHashMap<>();
        if (body == null || body.isEmpty()) return params;

        for (String pair : body.split("&")) {
            if (pair.isEmpty()) continue;
            int eqIdx = pair.indexOf('=');
            String key, value;
            if (eqIdx > 0) {
                key = urlDecode(pair.substring(0, eqIdx));
                value = urlDecode(pair.substring(eqIdx + 1));
            } else {
                key = urlDecode(pair);
                value = "";
            }
            params.computeIfAbsent(key, k -> new ArrayList<>()).add(value);
        }
        return params;
    }

    /**
     * Detect if a Content-Type indicates a form-encoded body.
     */
    public static boolean isFormUrlEncoded(String contentType) {
        return contentType != null && contentType.toLowerCase().contains("application/x-www-form-urlencoded");
    }

    /**
     * Detect if a Content-Type indicates JSON.
     */
    public static boolean isJson(String contentType) {
        return contentType != null && contentType.toLowerCase().contains("application/json");
    }

    /**
     * Detect if a Content-Type indicates XML.
     */
    public static boolean isXml(String contentType) {
        if (contentType == null) return false;
        String lower = contentType.toLowerCase();
        return lower.contains("application/xml") || lower.contains("text/xml");
    }

    // ========== Private Helpers ==========

    private static String urlDecode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return value;
        }
    }
}

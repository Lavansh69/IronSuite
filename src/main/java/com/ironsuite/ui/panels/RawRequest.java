package com.ironsuite.ui.panels;

import com.ironsuite.core.HttpRequestResponse;

import java.nio.charset.StandardCharsets;

/**
 * Shared parsing of an operator-pasted raw HTTP request into an {@link HttpRequestResponse},
 * used by the Sequencer and Race Condition panels.
 */
final class RawRequest {

    private RawRequest() {}

    /**
     * Parses raw request text (request line + headers, optionally a blank line and body) into an
     * {@link HttpRequestResponse}.
     *
     * <p>ISO-8859-1 is used deliberately: it maps text to bytes 1:1, so the pasted characters
     * become the exact bytes on the wire and {@code Content-Length} stays consistent with what the
     * operator typed. When {@code https} is set the scheme and port are forced to TLS, because
     * {@link HttpRequestResponse} otherwise only infers {@code https} from port 443 — and both the
     * shared sender and {@code RaceConditionEngine} derive the scheme from the URL.
     *
     * @throws IllegalArgumentException if the text is blank or carries no {@code Host} header
     */
    static HttpRequestResponse parse(String raw, boolean https) {
        if (raw == null || raw.isBlank()) {
            throw new IllegalArgumentException("request is empty");
        }
        HttpRequestResponse r = new HttpRequestResponse(raw.getBytes(StandardCharsets.ISO_8859_1));
        if (r.getHost() == null || r.getHost().isBlank()) {
            throw new IllegalArgumentException("request has no Host header");
        }
        if (https) {
            if (r.getPort() <= 0 || r.getPort() == 80) {
                r.setPort(443);
            }
            String u = r.getUrl();
            if (u != null && u.regionMatches(true, 0, "http://", 0, 7)) {
                r.setUrl("https://" + u.substring(7));
            }
        }
        return r;
    }
}

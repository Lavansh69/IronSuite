package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;
import java.util.regex.Pattern;

/**
 * CRLF Injection scanner.
 * Active: injects CRLF sequences into parameters, checks for injected response headers.
 * CWE-93: Improper Neutralization of CRLF Sequences.
 */
public class CrlfInjectionCheck implements ScanCheck {

    private boolean enabled = true;

    private static final String MARKER_HEADER = "Injected-Header";
    private static final String MARKER_VALUE = "IronSuiteCanary";
    private static final String COOKIE_MARKER = "ironsuite=crlftest";

    private static final String[] PAYLOADS = {
            "%0d%0a" + MARKER_HEADER + ":" + MARKER_VALUE,
            "%0d%0aSet-Cookie:" + COOKIE_MARKER,
            "\r\n" + MARKER_HEADER + ":" + MARKER_VALUE,
            "%0D%0A" + MARKER_HEADER + ":" + MARKER_VALUE,
            "%E5%98%8A%E5%98%8D" + MARKER_HEADER + ":" + MARKER_VALUE  // UTF-8 CRLF variant
    };

    @Override public String getName() { return "CRLF Injection"; }
    @Override public String getDescription() { return "Detects CRLF injection by injecting line terminators into parameters"; }
    @Override public String getCweId() { return "CWE-93"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
        return Collections.emptyList();
    }

    @Override
    public List<ScanIssue> doActiveScan(HttpRequestResponse baseReq, IScanCallback callback) {
        List<ScanIssue> issues = new ArrayList<>();
        Map<String, String> params = extractParams(baseReq);
        if (params.isEmpty()) return issues;

        for (String paramName : params.keySet()) {
            if (callback.isAborted()) break;
            for (String payload : PAYLOADS) {
                if (callback.isAborted()) break;
                HttpRequestResponse req = injectParam(baseReq, paramName, params.get(paramName) + payload);
                HttpRequestResponse resp = callback.sendRequest(req);
                if (resp == null) continue;

                Map<String, List<String>> respHeaders = resp.getResponseHeaders();
                if (respHeaders == null) continue;

                // Check if injected header appears in response
                List<String> injected = HttpRequestResponse.getHeaderCaseInsensitive(
                        respHeaders, MARKER_HEADER);
                if (!injected.isEmpty()) {
                    issues.add(new ScanIssue("CRLF Injection — Header Injection",
                            "Parameter '" + paramName + "' allows CRLF header injection. " +
                                    "Injected header '" + MARKER_HEADER + "' found in response. Payload: " + payload,
                            baseReq.getUrl(), Severity.MEDIUM, Confidence.CERTAIN,
                            "Strip or encode CRLF characters from user input before use in HTTP headers.",
                            "CWE-93", resp));
                    break;
                }

                // Check for Set-Cookie injection
                List<String> cookies = HttpRequestResponse.getHeaderCaseInsensitive(
                        respHeaders, "Set-Cookie");
                for (String cookie : cookies) {
                    if (cookie.contains(COOKIE_MARKER)) {
                        issues.add(new ScanIssue("CRLF Injection — Cookie Injection",
                                "Parameter '" + paramName + "' allows cookie injection via CRLF. " +
                                        "Injected cookie found in Set-Cookie header. Payload: " + payload,
                                baseReq.getUrl(), Severity.HIGH, Confidence.CERTAIN,
                                "Strip or encode CRLF characters. Validate all header values.",
                                "CWE-93", resp));
                        break;
                    }
                }
            }
        }
        return issues;
    }

    private Map<String, String> extractParams(HttpRequestResponse req) {
        Map<String, String> params = new LinkedHashMap<>();
        String url = req.getUrl();
        if (url != null && url.contains("?")) {
            for (String pair : url.substring(url.indexOf('?') + 1).split("&")) {
                String[] kv = pair.split("=", 2);
                if (kv.length == 2) params.putIfAbsent(kv[0], kv[1]);
            }
        }
        return params;
    }

    private HttpRequestResponse injectParam(HttpRequestResponse base, String paramName, String value) {
        HttpRequestResponse clone = base.copy();
        String url = clone.getUrl();
        if (url != null && url.contains(paramName + "=")) {
            clone.setUrl(url.replaceAll(Pattern.quote(paramName) + "=[^&]*", paramName + "=" + value));
        }
        return clone;
    }
}

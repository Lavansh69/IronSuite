package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Host Header Injection scanner.
 * Active: sends requests with manipulated Host/X-Forwarded-Host headers,
 * checks for reflection in response (password reset poisoning).
 * CWE-644: Improper Neutralization of HTTP Headers for Scripting Syntax.
 */
public class HostHeaderCheck implements ScanCheck {

    private boolean enabled = true;
    private static final String EVIL_HOST = "evil.ironsuite-canary.com";

    @Override public String getName() { return "Host Header Injection"; }
    @Override public String getDescription() { return "Detects host header injection by sending manipulated Host/X-Forwarded-Host headers"; }
    @Override public String getCweId() { return "CWE-644"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
        return Collections.emptyList();
    }

    @Override
    public List<ScanIssue> doActiveScan(HttpRequestResponse baseReq, IScanCallback callback) {
        List<ScanIssue> issues = new ArrayList<>();

        // Test 1: Replace Host header with evil host
        if (!callback.isAborted()) {
            HttpRequestResponse req1 = baseReq.copy();
            setRequestHeader(req1, "Host", EVIL_HOST);
            HttpRequestResponse resp1 = callback.sendRequest(req1);
            if (resp1 != null && isReflected(resp1, EVIL_HOST)) {
                issues.add(new ScanIssue("Host Header Injection",
                        "The application reflects the Host header value '" + EVIL_HOST +
                                "' in the response body. This can enable password reset poisoning or cache poisoning.",
                        baseReq.getUrl(), Severity.HIGH, Confidence.CERTAIN,
                        "Validate the Host header against a whitelist. Never use Host header to construct URLs.",
                        "CWE-644", resp1));
            }
        }

        // Test 2: X-Forwarded-Host header
        if (!callback.isAborted()) {
            HttpRequestResponse req2 = baseReq.copy();
            addRequestHeader(req2, "X-Forwarded-Host", EVIL_HOST);
            HttpRequestResponse resp2 = callback.sendRequest(req2);
            if (resp2 != null && isReflected(resp2, EVIL_HOST)) {
                issues.add(new ScanIssue("Host Header Injection (X-Forwarded-Host)",
                        "The application reflects X-Forwarded-Host header value '" + EVIL_HOST +
                                "' in the response. This may allow password reset poisoning.",
                        baseReq.getUrl(), Severity.HIGH, Confidence.FIRM,
                        "Ignore X-Forwarded-Host or validate against trusted proxies only.",
                        "CWE-644", resp2));
            }
        }

        // Test 3: X-Host header
        if (!callback.isAborted()) {
            HttpRequestResponse req3 = baseReq.copy();
            addRequestHeader(req3, "X-Host", EVIL_HOST);
            HttpRequestResponse resp3 = callback.sendRequest(req3);
            if (resp3 != null && isReflected(resp3, EVIL_HOST)) {
                issues.add(new ScanIssue("Host Header Injection (X-Host)",
                        "The application reflects X-Host header '" + EVIL_HOST + "' in the response.",
                        baseReq.getUrl(), Severity.MEDIUM, Confidence.FIRM,
                        "Do not trust X-Host or similar non-standard headers for URL construction.",
                        "CWE-644", resp3));
            }
        }

        // Test 4: Duplicate Host header
        if (!callback.isAborted()) {
            HttpRequestResponse req4 = baseReq.copy();
            addRequestHeader(req4, "Host", EVIL_HOST);
            HttpRequestResponse resp4 = callback.sendRequest(req4);
            if (resp4 != null && isReflected(resp4, EVIL_HOST)) {
                issues.add(new ScanIssue("Host Header Injection (Duplicate Host)",
                        "Duplicate Host header with '" + EVIL_HOST + "' is reflected in the response.",
                        baseReq.getUrl(), Severity.MEDIUM, Confidence.TENTATIVE,
                        "Reject requests with duplicate Host headers.",
                        "CWE-644", resp4));
            }
        }

        return issues;
    }

    private boolean isReflected(HttpRequestResponse resp, String marker) {
        byte[] body = resp.getResponseBody();
        if (body == null) return false;
        return new String(body, StandardCharsets.UTF_8).contains(marker);
    }

    private void setRequestHeader(HttpRequestResponse request, String name, String value) {
        Map<String, List<String>> headers = request.getRequestHeaders();
        headers.entrySet().removeIf(e -> e.getKey().equalsIgnoreCase(name));
        headers.put(name, new ArrayList<>(List.of(value)));
        request.setRequestHeaders(headers);
    }

    private void addRequestHeader(HttpRequestResponse request, String name, String value) {
        Map<String, List<String>> headers = request.getRequestHeaders();
        headers.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
        request.setRequestHeaders(headers);
    }
}

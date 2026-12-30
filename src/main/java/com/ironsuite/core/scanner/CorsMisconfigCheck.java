package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;

/**
 * CORS Misconfiguration scanner.
 * Active: sends requests with Origin headers, checks for permissive CORS policies.
 * CWE-942: Permissive Cross-domain Policy with Untrusted Domains.
 */
public class CorsMisconfigCheck implements ScanCheck {

    private boolean enabled = true;

    @Override public String getName() { return "CORS Misconfiguration"; }
    @Override public String getDescription() { return "Detects overly permissive CORS policies including origin reflection and wildcard credentials"; }
    @Override public String getCweId() { return "CWE-942"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
        return Collections.emptyList();
    }

    @Override
    public List<ScanIssue> doActiveScan(HttpRequestResponse baseReq, IScanCallback callback) {
        List<ScanIssue> issues = new ArrayList<>();

        // Test 1: Arbitrary origin reflection
        if (!callback.isAborted()) {
            HttpRequestResponse req = baseReq.copy();
            addRequestHeader(req, "Origin", "https://evil.com");
            HttpRequestResponse resp = callback.sendRequest(req);
            if (resp != null) {
                String acao = getAcao(resp);
                boolean acac = hasCredentials(resp);

                if ("https://evil.com".equals(acao)) {
                    Severity sev = acac ? Severity.HIGH : Severity.MEDIUM;
                    issues.add(new ScanIssue("CORS Misconfiguration — Origin Reflection",
                            "The server reflects arbitrary Origin 'https://evil.com' in Access-Control-Allow-Origin" +
                                    (acac ? " WITH Access-Control-Allow-Credentials: true. " +
                                            "This allows full credential-based cross-origin access." : "."),
                            baseReq.getUrl(), sev, Confidence.CERTAIN,
                            "Validate Origin against a whitelist. Never reflect arbitrary origins with credentials.",
                            "CWE-942", resp));
                }
            }
        }

        // Test 2: Null origin
        if (!callback.isAborted()) {
            HttpRequestResponse req2 = baseReq.copy();
            addRequestHeader(req2, "Origin", "null");
            HttpRequestResponse resp2 = callback.sendRequest(req2);
            if (resp2 != null) {
                String acao = getAcao(resp2);
                if ("null".equals(acao)) {
                    issues.add(new ScanIssue("CORS Misconfiguration — Null Origin Accepted",
                            "The server accepts 'null' as a valid Origin. Sandboxed iframes and " +
                                    "data: URIs send 'null' origin, enabling cross-origin attacks.",
                            baseReq.getUrl(), Severity.MEDIUM, Confidence.CERTAIN,
                            "Do not whitelist the 'null' origin value.",
                            "CWE-942", resp2));
                }
            }
        }

        // Test 3: Wildcard with credentials
        if (!callback.isAborted()) {
            HttpRequestResponse req3 = baseReq.copy();
            HttpRequestResponse resp3 = callback.sendRequest(req3);
            if (resp3 != null) {
                String acao = getAcao(resp3);
                boolean acac = hasCredentials(resp3);
                if ("*".equals(acao) && acac) {
                    issues.add(new ScanIssue("CORS Misconfiguration — Wildcard with Credentials",
                            "Access-Control-Allow-Origin: * combined with Allow-Credentials: true. " +
                                    "Although browsers block this, it indicates a misconfigured CORS policy.",
                            baseReq.getUrl(), Severity.LOW, Confidence.CERTAIN,
                            "Do not use wildcard origin with credentials. Specify explicit allowed origins.",
                            "CWE-942", resp3));
                }
            }
        }

        // Test 4: Subdomain matching bypass (e.g., evil.com.attacker.com)
        if (!callback.isAborted()) {
            String host = baseReq.getHost();
            String bypass = "https://" + host + ".evil.com";
            HttpRequestResponse req4 = baseReq.copy();
            addRequestHeader(req4, "Origin", bypass);
            HttpRequestResponse resp4 = callback.sendRequest(req4);
            if (resp4 != null) {
                String acao = getAcao(resp4);
                if (bypass.equals(acao)) {
                    issues.add(new ScanIssue("CORS Misconfiguration — Subdomain Bypass",
                            "Origin '" + bypass + "' was accepted. The server may use prefix/suffix " +
                                    "matching instead of exact origin validation.",
                            baseReq.getUrl(), Severity.HIGH, Confidence.FIRM,
                            "Use exact origin matching. Do not use regex or suffix-based origin checks.",
                            "CWE-942", resp4));
                }
            }
        }

        return issues;
    }

    private String getAcao(HttpRequestResponse resp) {
        List<String> values = HttpRequestResponse.getHeaderCaseInsensitive(
                resp.getResponseHeaders(), "Access-Control-Allow-Origin");
        return values.isEmpty() ? null : values.get(0).trim();
    }

    private boolean hasCredentials(HttpRequestResponse resp) {
        List<String> values = HttpRequestResponse.getHeaderCaseInsensitive(
                resp.getResponseHeaders(), "Access-Control-Allow-Credentials");
        return values.stream().anyMatch(v -> "true".equalsIgnoreCase(v.trim()));
    }

    private void addRequestHeader(HttpRequestResponse request, String name, String value) {
        Map<String, List<String>> headers = request.getRequestHeaders();
        headers.computeIfAbsent(name, k -> new ArrayList<>()).add(value);
        request.setRequestHeaders(headers);
    }
}

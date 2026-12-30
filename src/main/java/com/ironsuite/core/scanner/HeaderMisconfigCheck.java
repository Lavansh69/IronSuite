package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;
import java.util.regex.*;

/** Security header misconfiguration scanner. CWE-693. */
public class HeaderMisconfigCheck implements ScanCheck {
    private boolean enabled = true;

    private record HeaderCheck(String header, String description, Severity severity, String remediation) {}

    private static final List<HeaderCheck> REQUIRED_HEADERS = List.of(
        new HeaderCheck("Strict-Transport-Security", "Missing HSTS header. The site does not enforce HTTPS via HSTS, allowing downgrade attacks.", Severity.MEDIUM, "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' header."),
        new HeaderCheck("Content-Security-Policy", "Missing CSP header. No Content-Security-Policy restricts resource loading, increasing XSS risk.", Severity.MEDIUM, "Implement a strict Content-Security-Policy header."),
        new HeaderCheck("X-Content-Type-Options", "Missing X-Content-Type-Options header. Browser may MIME-sniff responses, enabling XSS via content type confusion.", Severity.LOW, "Add 'X-Content-Type-Options: nosniff' header."),
        new HeaderCheck("X-Frame-Options", "Missing X-Frame-Options header. Page can be framed, enabling clickjacking attacks.", Severity.LOW, "Add 'X-Frame-Options: DENY' or 'SAMEORIGIN' header."),
        new HeaderCheck("Referrer-Policy", "Missing Referrer-Policy header. Referrer information may leak sensitive data in URLs.", Severity.LOW, "Add 'Referrer-Policy: strict-origin-when-cross-origin' header."),
        new HeaderCheck("Permissions-Policy", "Missing Permissions-Policy header. Browser features (camera, mic, geolocation) are not restricted.", Severity.LOW, "Add Permissions-Policy header to restrict unnecessary browser features."),
        new HeaderCheck("X-XSS-Protection", "Missing X-XSS-Protection header. Legacy XSS filter not explicitly configured.", Severity.INFO, "Add 'X-XSS-Protection: 0' (modern sites should rely on CSP instead)."),
        new HeaderCheck("Cross-Origin-Opener-Policy", "Missing COOP header. Cross-origin window references not restricted.", Severity.INFO, "Add 'Cross-Origin-Opener-Policy: same-origin' header."),
        new HeaderCheck("Cross-Origin-Resource-Policy", "Missing CORP header. Cross-origin resource loading not restricted.", Severity.INFO, "Add 'Cross-Origin-Resource-Policy: same-origin' header."),
        new HeaderCheck("Cross-Origin-Embedder-Policy", "Missing COEP header. Cross-origin isolation not enforced.", Severity.INFO, "Add 'Cross-Origin-Embedder-Policy: require-corp' header.")
    );

    @Override public String getName() { return "Security Header Misconfiguration"; }
    @Override public String getDescription() { return "Checks for 10+ missing or misconfigured security headers"; }
    @Override public String getCweId() { return "CWE-693"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
        List<ScanIssue> issues = new ArrayList<>();
        Map<String, List<String>> headers = reqResp.getResponseHeaders();
        if (headers == null) return issues;
        String mime = reqResp.getMimeType();
        if (mime == null || (!mime.contains("html") && !mime.contains("json"))) return issues;

        Map<String, String> headerMap = new HashMap<>();
        for (Map.Entry<String, List<String>> e : headers.entrySet()) {
            if (e.getKey() != null) headerMap.put(e.getKey().toLowerCase(), String.join(", ", e.getValue()));
        }

        for (HeaderCheck check : REQUIRED_HEADERS) {
            if (!headerMap.containsKey(check.header().toLowerCase())) {
                issues.add(new ScanIssue(check.header() + " Header Missing", check.description(),
                    reqResp.getUrl(), check.severity(), Confidence.CERTAIN, check.remediation(), "CWE-693", reqResp));
            }
        }

        // Check for insecure header values
        String csp = headerMap.get("content-security-policy");
        if (csp != null && csp.contains("unsafe-inline") && csp.contains("unsafe-eval")) {
            issues.add(new ScanIssue("Weak Content-Security-Policy",
                "CSP allows both 'unsafe-inline' and 'unsafe-eval', significantly reducing XSS protection.",
                reqResp.getUrl(), Severity.MEDIUM, Confidence.CERTAIN,
                "Remove 'unsafe-inline' and 'unsafe-eval' from CSP. Use nonces or hashes instead.", "CWE-693", reqResp));
        }

        String hsts = headerMap.get("strict-transport-security");
        if (hsts != null) {
            Matcher m = Pattern.compile("max-age=(\\d+)").matcher(hsts);
            if (m.find()) {
                long maxAge = Long.parseLong(m.group(1));
                if (maxAge < 15768000) { // Less than 6 months
                    issues.add(new ScanIssue("HSTS Max-Age Too Short",
                        "HSTS max-age is " + maxAge + "s (less than 6 months). Recommended: at least 1 year (31536000s).",
                        reqResp.getUrl(), Severity.LOW, Confidence.CERTAIN,
                        "Set max-age to at least 31536000 (1 year).", "CWE-693", reqResp));
                }
            }
        }

        // Server header disclosure
        String server = headerMap.get("server");
        if (server != null && Pattern.compile("\\d+\\.\\d+").matcher(server).find()) {
            issues.add(new ScanIssue("Server Version Disclosed",
                "The Server header discloses version information: '" + server + "'",
                reqResp.getUrl(), Severity.INFO, Confidence.CERTAIN,
                "Remove or generalize the Server header to avoid revealing version details.", "CWE-200", reqResp));
        }

        String xPowered = headerMap.get("x-powered-by");
        if (xPowered != null) {
            issues.add(new ScanIssue("X-Powered-By Header Present",
                "The X-Powered-By header reveals technology: '" + xPowered + "'",
                reqResp.getUrl(), Severity.INFO, Confidence.CERTAIN,
                "Remove the X-Powered-By header.", "CWE-200", reqResp));
        }

        return issues;
    }

    @Override
    public List<ScanIssue> doActiveScan(HttpRequestResponse base, IScanCallback cb) { return List.of(); }
}

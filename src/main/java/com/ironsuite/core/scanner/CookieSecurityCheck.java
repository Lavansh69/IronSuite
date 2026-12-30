package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;

/**
 * Cookie Security scanner (passive only).
 * Checks Set-Cookie headers for missing security flags and weak configurations.
 * CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute.
 */
public class CookieSecurityCheck implements ScanCheck {

    private boolean enabled = true;

    @Override public String getName() { return "Cookie Security Flags"; }
    @Override public String getDescription() { return "Detects cookies missing Secure, HttpOnly, SameSite flags and weak configurations"; }
    @Override public String getCweId() { return "CWE-614"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
        List<ScanIssue> issues = new ArrayList<>();
        Map<String, List<String>> headers = reqResp.getResponseHeaders();
        if (headers == null) return issues;

        List<String> cookies = HttpRequestResponse.getHeaderCaseInsensitive(headers, "Set-Cookie");
        boolean isHttps = reqResp.getUrl() != null && reqResp.getUrl().startsWith("https");

        for (String cookie : cookies) {
            String cookieLower = cookie.toLowerCase();
            String cookieName = cookie.contains("=") ? cookie.substring(0, cookie.indexOf('=')).trim() : cookie;
            List<String> missing = new ArrayList<>();

            // Check Secure flag
            if (isHttps && !cookieLower.contains("secure")) {
                missing.add("Secure");
            }

            // Check HttpOnly flag (for session-like cookies)
            if (!cookieLower.contains("httponly")) {
                missing.add("HttpOnly");
            }

            // Check SameSite attribute
            if (!cookieLower.contains("samesite")) {
                missing.add("SameSite");
            }

            if (!missing.isEmpty()) {
                issues.add(new ScanIssue("Cookie Missing Security Flags",
                        "Cookie '" + cookieName + "' is missing: " + String.join(", ", missing) +
                                ". Cookie: " + truncate(cookie, 100),
                        reqResp.getUrl(), Severity.LOW, Confidence.CERTAIN,
                        "Set 'Secure', 'HttpOnly', and 'SameSite=Lax' (or Strict) on all sensitive cookies.",
                        "CWE-614", reqResp));
            }

            // Check __Host- prefix requirements
            if (cookieName.startsWith("__Host-")) {
                boolean valid = cookieLower.contains("secure") && cookieLower.contains("path=/")
                        && !cookieLower.contains("domain=");
                if (!valid) {
                    issues.add(new ScanIssue("Cookie __Host- Prefix Violation",
                            "Cookie '" + cookieName + "' uses __Host- prefix but doesn't meet requirements: " +
                                    "must have Secure, Path=/, and no Domain attribute.",
                            reqResp.getUrl(), Severity.MEDIUM, Confidence.CERTAIN,
                            "Ensure __Host- prefixed cookies set Secure, Path=/, and omit Domain.",
                            "CWE-614", reqResp));
                }
            }

            // Check __Secure- prefix requirements
            if (cookieName.startsWith("__Secure-") && !cookieLower.contains("secure")) {
                issues.add(new ScanIssue("Cookie __Secure- Prefix Violation",
                        "Cookie '" + cookieName + "' uses __Secure- prefix without Secure flag.",
                        reqResp.getUrl(), Severity.MEDIUM, Confidence.CERTAIN,
                        "Ensure __Secure- prefixed cookies always include the Secure attribute.",
                        "CWE-614", reqResp));
            }

            // Check overly broad Domain
            if (cookieLower.contains("domain=")) {
                int domIdx = cookieLower.indexOf("domain=");
                String domVal = cookieLower.substring(domIdx + 7).split(";")[0].trim();
                if (domVal.startsWith(".") && domVal.chars().filter(c -> c == '.').count() <= 1) {
                    issues.add(new ScanIssue("Cookie — Overly Broad Domain",
                            "Cookie '" + cookieName + "' has overly broad domain: '" + domVal +
                                    "'. This exposes the cookie to all subdomains.",
                            reqResp.getUrl(), Severity.LOW, Confidence.FIRM,
                            "Set the most specific Domain possible, or omit Domain to default to exact host.",
                            "CWE-614", reqResp));
                }
            }
        }
        return issues;
    }

    @Override
    public List<ScanIssue> doActiveScan(HttpRequestResponse baseReqResp, IScanCallback callback) {
        return Collections.emptyList();
    }

    private String truncate(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max) + "...";
    }
}

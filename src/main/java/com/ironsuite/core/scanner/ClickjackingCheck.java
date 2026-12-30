package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;

/**
 * Clickjacking vulnerability scanner (passive only).
 * Checks for missing X-Frame-Options AND missing CSP frame-ancestors directive.
 * CWE-1021: Improper Restriction of Rendered UI Layers or Frames.
 */
public class ClickjackingCheck implements ScanCheck {

    private boolean enabled = true;

    @Override public String getName() { return "Clickjacking"; }
    @Override public String getDescription() { return "Detects missing frame protection headers (X-Frame-Options and CSP frame-ancestors)"; }
    @Override public String getCweId() { return "CWE-1021"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
        List<ScanIssue> issues = new ArrayList<>();
        Map<String, List<String>> headers = reqResp.getResponseHeaders();
        if (headers == null) return issues;

        // Only check HTML responses
        String mime = reqResp.getMimeType();
        if (mime != null && !mime.contains("html")) return issues;

        boolean hasXfo = !HttpRequestResponse.getHeaderCaseInsensitive(headers, "X-Frame-Options").isEmpty();
        boolean hasCspFrameAncestors = false;

        List<String> cspValues = HttpRequestResponse.getHeaderCaseInsensitive(headers, "Content-Security-Policy");
        for (String csp : cspValues) {
            if (csp.toLowerCase().contains("frame-ancestors")) {
                hasCspFrameAncestors = true;
                break;
            }
        }

        if (!hasXfo && !hasCspFrameAncestors) {
            issues.add(new ScanIssue("Clickjacking — Missing Frame Protection",
                    "The response lacks both X-Frame-Options header and CSP frame-ancestors directive. " +
                            "The page can be embedded in iframes on attacker-controlled sites, " +
                            "enabling clickjacking attacks.",
                    reqResp.getUrl(), Severity.MEDIUM, Confidence.CERTAIN,
                    "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN'. Use CSP 'frame-ancestors' directive.",
                    "CWE-1021", reqResp));
        } else if (hasXfo) {
            // Check for weak X-Frame-Options values
            List<String> xfoValues = HttpRequestResponse.getHeaderCaseInsensitive(headers, "X-Frame-Options");
            for (String xfo : xfoValues) {
                String val = xfo.trim().toUpperCase();
                if (val.startsWith("ALLOW-FROM")) {
                    issues.add(new ScanIssue("Clickjacking — Weak X-Frame-Options",
                            "X-Frame-Options uses deprecated 'ALLOW-FROM' directive: '" + xfo +
                                    "'. This is not supported by modern browsers.",
                            reqResp.getUrl(), Severity.LOW, Confidence.FIRM,
                            "Use CSP frame-ancestors instead of X-Frame-Options ALLOW-FROM.",
                            "CWE-1021", reqResp));
                }
            }
        }

        return issues;
    }

    @Override
    public List<ScanIssue> doActiveScan(HttpRequestResponse baseReqResp, IScanCallback callback) {
        return Collections.emptyList();
    }
}

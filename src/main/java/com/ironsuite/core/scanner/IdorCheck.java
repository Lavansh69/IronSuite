package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;
import java.util.regex.*;

/**
 * Insecure Direct Object Reference (IDOR) passive scanner.
 * Flags sequential numeric IDs in URL paths and query parameters.
 * CWE-639: Authorization Bypass Through User-Controlled Key.
 */
public class IdorCheck implements ScanCheck {

    private boolean enabled = true;

    /** URL path patterns with sequential numeric IDs */
    private static final Pattern PATH_ID_PATTERN = Pattern.compile(
            "/(?:user|account|profile|order|invoice|document|file|message|admin|api/v\\d+)/([0-9]+)(?:/|$|\\?)");

    /** Common parameter names likely to contain object references */
    private static final Set<String> IDOR_PARAM_NAMES = Set.of(
            "id", "uid", "user_id", "userId", "account_id", "accountId",
            "order_id", "orderId", "doc_id", "docId", "file_id", "fileId",
            "profile_id", "profileId", "invoice_id", "invoiceId",
            "msg_id", "messageId", "item_id", "itemId", "record_id"
    );

    @Override public String getName() { return "Insecure Direct Object Reference (IDOR)"; }
    @Override public String getDescription() { return "Flags sequential numeric IDs in URLs and parameters that may be vulnerable to IDOR"; }
    @Override public String getCweId() { return "CWE-639"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
        List<ScanIssue> issues = new ArrayList<>();
        String url = reqResp.getUrl();
        if (url == null) return issues;

        // Check URL path for sequential numeric IDs
        Matcher pathMatcher = PATH_ID_PATTERN.matcher(url);
        if (pathMatcher.find()) {
            String idValue = pathMatcher.group(1);
            if (isLikelySequentialId(idValue)) {
                issues.add(new ScanIssue("Potential IDOR — Sequential ID in Path",
                        "URL path contains a sequential numeric ID: '" + idValue +
                                "' at: " + pathMatcher.group() +
                                ". Verify that access control checks are enforced server-side.",
                        url, Severity.MEDIUM, Confidence.TENTATIVE,
                        "Implement server-side authorization checks. Use UUIDs instead of sequential IDs.",
                        "CWE-639", reqResp));
            }
        }

        // Check query parameters for IDOR-prone names with numeric values
        if (url.contains("?")) {
            String query = url.substring(url.indexOf('?') + 1);
            for (String pair : query.split("&")) {
                String[] kv = pair.split("=", 2);
                if (kv.length != 2) continue;
                String paramName = kv[0].trim();
                String paramValue = kv[1].trim();

                if (IDOR_PARAM_NAMES.contains(paramName) && isLikelySequentialId(paramValue)) {
                    issues.add(new ScanIssue("Potential IDOR — Enumerable Parameter",
                            "Parameter '" + paramName + "=" + paramValue +
                                    "' uses a sequential numeric ID. An attacker could enumerate other objects.",
                            url, Severity.MEDIUM, Confidence.TENTATIVE,
                            "Use server-side authorization for every object access. Prefer UUIDs over sequential IDs.",
                            "CWE-639", reqResp));
                }
            }
        }

        return issues;
    }

    @Override
    public List<ScanIssue> doActiveScan(HttpRequestResponse baseReqResp, IScanCallback callback) {
        return Collections.emptyList();
    }

    /** Returns true if the value looks like a sequential integer ID (1-9 digits, not a year or port). */
    private boolean isLikelySequentialId(String value) {
        if (value == null || value.isEmpty()) return false;
        if (!value.matches("\\d{1,9}")) return false;
        try {
            long id = Long.parseLong(value);
            // Exclude common non-ID numbers (years, ports, HTTP status codes)
            if (id == 0 || (id >= 1900 && id <= 2100)) return false;
            if (id == 80 || id == 443 || id == 8080 || id == 8443) return false;
            return true;
        } catch (NumberFormatException e) {
            return false;
        }
    }
}

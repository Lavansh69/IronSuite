package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;

/**
 * Sensitive Data Exposure / Mass Assignment detection. CWE-213 / CWE-915.
 * Passive check for PII, sensitive fields, and mass assignment patterns.
 */
public class SensitiveDataCheck implements ScanCheck {
    private boolean enabled = true;
    @Override public String getName() { return "Sensitive Data Exposure"; }
    @Override public String getDescription() { return "Detects PII, credentials, and mass assignment patterns in responses"; }
    @Override public String getCweId() { return "CWE-213"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    private static final java.util.regex.Pattern SSN_PATTERN = java.util.regex.Pattern.compile("\\b\\d{3}-\\d{2}-\\d{4}\\b");
    private static final java.util.regex.Pattern CREDIT_CARD = java.util.regex.Pattern.compile("\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6(?:011|5[0-9]{2})[0-9]{12})\\b");
    private static final java.util.regex.Pattern PHONE_PATTERN = java.util.regex.Pattern.compile("\\b\\+?1?[-. ]?\\(?\\d{3}\\)?[-. ]?\\d{3}[-. ]?\\d{4}\\b");
    private static final Set<String> SENSITIVE_FIELDS = Set.of(
            "password", "passwd", "pwd", "secret", "ssn", "social_security",
            "credit_card", "card_number", "cvv", "private_key", "access_key",
            "secret_key", "aws_secret", "github_token", "api_secret", "db_password",
            "is_admin", "role", "permission", "isAdmin", "isSuperUser"
    );

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse req) {
        List<ScanIssue> issues = new ArrayList<>();
        if (req.getResponseBody() == null) return issues;
        String body = new String(req.getResponseBody());
        String mime = req.getMimeType();
        if (body.length() > 1_000_000) return issues; // Skip huge responses

        // SSN
        if (SSN_PATTERN.matcher(body).find()) {
            issues.add(new ScanIssue("SSN Exposed in Response", "Response contains Social Security Number patterns.",
                    req.getUrl(), Severity.CRITICAL, Confidence.FIRM,
                    "Never include SSNs in API responses. Mask or redact sensitive PII.", "CWE-359", req));
        }

        // Credit card
        if (CREDIT_CARD.matcher(body).find()) {
            issues.add(new ScanIssue("Credit Card Number Exposed", "Response contains credit card number patterns.",
                    req.getUrl(), Severity.CRITICAL, Confidence.FIRM,
                    "Mask credit card numbers (show last 4 digits only). Ensure PCI DSS compliance.", "CWE-359", req));
        }

        // Sensitive JSON fields
        if (mime != null && mime.toLowerCase().contains("json")) {
            String bodyLower = body.toLowerCase();
            for (String field : SENSITIVE_FIELDS) {
                if (bodyLower.contains("\"" + field + "\"")) {
                    // Mass assignment — check if admin/role fields are exposed
                    if (field.equals("is_admin") || field.equals("isAdmin") || field.equals("role") || field.equals("permission")) {
                        issues.add(new ScanIssue("Mass Assignment Risk",
                                "Response contains privilege-related field '" + field + "' which may be mass-assignable via parameter pollution.",
                                req.getUrl(), Severity.MEDIUM, Confidence.TENTATIVE,
                                "Use allowlists for bindable parameters. Never expose role/permission fields in public API responses.", "CWE-915", req));
                    } else {
                        issues.add(new ScanIssue("Sensitive Field in Response: " + field,
                                "Response JSON contains sensitive field '" + field + "' which should not be exposed.",
                                req.getUrl(), Severity.MEDIUM, Confidence.TENTATIVE,
                                "Use DTOs to control which fields are serialized. Never expose secrets in API responses.", "CWE-213", req));
                    }
                    break; // Report once per response
                }
            }
        }

        // Check for verbose error with stack trace containing file paths
        if (body.contains("\\src\\") || body.contains("/src/") || body.contains("C:\\Users\\") || body.contains("/home/")) {
            if (body.contains("Exception") || body.contains("Traceback") || body.contains("error")) {
                issues.add(new ScanIssue("Internal Path Disclosure", "Response reveals internal file system paths.",
                        req.getUrl(), Severity.LOW, Confidence.FIRM,
                        "Configure error handling to suppress internal paths in production.", "CWE-200", req));
            }
        }

        return issues;
    }

    @Override public List<ScanIssue> doActiveScan(HttpRequestResponse b, IScanCallback c) { return List.of(); }
}

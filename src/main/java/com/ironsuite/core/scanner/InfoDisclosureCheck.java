package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.*;

/**
 * Information Disclosure scanner (passive only).
 * Detects stack traces, internal IPs, emails, AWS keys, debug endpoints, and sensitive file exposure.
 * CWE-200: Exposure of Sensitive Information to an Unauthorized Actor.
 */
public class InfoDisclosureCheck implements ScanCheck {

    private boolean enabled = true;

    private static final Pattern INTERNAL_IP = Pattern.compile(
            "\\b(10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3}|172\\.(1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3})\\b");

    private static final Pattern EMAIL = Pattern.compile(
            "[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}");

    private static final Pattern AWS_KEY = Pattern.compile("AKIA[0-9A-Z]{16}");

    private static final Pattern PRIVATE_KEY = Pattern.compile(
            "-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----");

    private static final String[] STACK_TRACE_INDICATORS = {
            "at com.", "at java.", "at org.", "at sun.",
            "Traceback (most recent call last)", "File \"",
            "Exception in thread", "NullPointerException",
            "StackOverflowError", "at System.", "at Microsoft."
    };

    private static final String[] DEBUG_INDICATORS = {
            "phpinfo()", "DOCUMENT_ROOT", "SERVER_SOFTWARE",
            "X-Debug-Token", "X-Debug-Token-Link"
    };

    private static final String[] SENSITIVE_PATH_INDICATORS = {
            ".env", ".git/config", ".git/HEAD", ".htaccess",
            ".DS_Store", "wp-config.php", "web.config"
    };

    @Override public String getName() { return "Information Disclosure"; }
    @Override public String getDescription() { return "Detects stack traces, internal IPs, credentials, and sensitive file exposure"; }
    @Override public String getCweId() { return "CWE-200"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
        List<ScanIssue> issues = new ArrayList<>();
        byte[] respBytes = reqResp.getResponseBody();
        if (respBytes == null || respBytes.length == 0) return issues;
        String body = new String(respBytes, StandardCharsets.UTF_8);

        // Stack trace detection
        for (String indicator : STACK_TRACE_INDICATORS) {
            if (body.contains(indicator)) {
                issues.add(new ScanIssue("Information Disclosure — Stack Trace",
                        "Response contains a stack trace indicator: '" + indicator + "'",
                        reqResp.getUrl(), Severity.MEDIUM, Confidence.FIRM,
                        "Disable verbose error messages in production. Implement custom error pages.",
                        "CWE-200", reqResp));
                break;
            }
        }

        // Internal IP detection
        Matcher ipMatcher = INTERNAL_IP.matcher(body);
        if (ipMatcher.find()) {
            issues.add(new ScanIssue("Information Disclosure — Internal IP Address",
                    "Response contains an internal IP address: '" + ipMatcher.group() + "'",
                    reqResp.getUrl(), Severity.LOW, Confidence.FIRM,
                    "Remove internal IP addresses from responses. Use reverse proxies to mask internal infrastructure.",
                    "CWE-200", reqResp));
        }

        // Email detection
        Matcher emailMatcher = EMAIL.matcher(body);
        if (emailMatcher.find()) {
            String email = emailMatcher.group();
            if (!email.contains("example.com") && !email.contains("test.com")) {
                issues.add(new ScanIssue("Information Disclosure — Email Address",
                        "Response contains an email address: '" + email + "'",
                        reqResp.getUrl(), Severity.INFO, Confidence.CERTAIN,
                        "Review whether email addresses should be exposed in this context.",
                        "CWE-200", reqResp));
            }
        }

        // AWS key detection
        Matcher awsMatcher = AWS_KEY.matcher(body);
        if (awsMatcher.find()) {
            issues.add(new ScanIssue("Information Disclosure — AWS Access Key",
                    "Response contains an AWS access key: '" + awsMatcher.group().substring(0, 8) + "...'",
                    reqResp.getUrl(), Severity.CRITICAL, Confidence.FIRM,
                    "Rotate the exposed AWS key immediately. Use environment variables or secrets managers.",
                    "CWE-200", reqResp));
        }

        // Private key detection
        if (PRIVATE_KEY.matcher(body).find()) {
            issues.add(new ScanIssue("Information Disclosure — Private Key Exposure",
                    "Response contains a private key (PEM format).",
                    reqResp.getUrl(), Severity.CRITICAL, Confidence.CERTAIN,
                    "Revoke the exposed key immediately. Never serve private keys from web endpoints.",
                    "CWE-200", reqResp));
        }

        // Debug endpoint indicators
        for (String dbg : DEBUG_INDICATORS) {
            if (body.contains(dbg)) {
                issues.add(new ScanIssue("Information Disclosure — Debug Information",
                        "Response contains debug indicator: '" + dbg + "'",
                        reqResp.getUrl(), Severity.MEDIUM, Confidence.FIRM,
                        "Disable debug mode and diagnostic pages in production.",
                        "CWE-200", reqResp));
                break;
            }
        }

        // Sensitive file exposure via URL path
        String path = reqResp.getPath();
        if (path != null) {
            for (String sensitive : SENSITIVE_PATH_INDICATORS) {
                if (path.contains(sensitive) && reqResp.getStatusCode() == 200) {
                    issues.add(new ScanIssue("Information Disclosure — Sensitive File Accessible",
                            "Sensitive file '" + sensitive + "' is accessible at: " + path,
                            reqResp.getUrl(), Severity.HIGH, Confidence.CERTAIN,
                            "Block access to sensitive files via web server configuration.",
                            "CWE-200", reqResp));
                    break;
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

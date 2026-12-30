package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;

/**
 * Broken Authentication & Session Management checks. CWE-287.
 * Passive detection of weak session tokens, insecure cookie attributes,
 * exposed credentials, and default login pages.
 */
public class AuthenticationCheck implements ScanCheck {
    private boolean enabled = true;
    @Override public String getName() { return "Authentication Issues"; }
    @Override public String getDescription() { return "Detects broken authentication patterns and session management issues"; }
    @Override public String getCweId() { return "CWE-287"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    private static final java.util.regex.Pattern CREDENTIALS_PATTERN =
            java.util.regex.Pattern.compile("(?i)(password|passwd|pwd|secret|token|api_key|apikey|auth_token|access_token|private_key)\\s*[:=]\\s*[\"']?([^\"'\\s,}{\\]]+)");

    private static final Set<String> DEFAULT_CREDS = Set.of(
            "admin:admin", "admin:password", "admin:123456", "root:root",
            "test:test", "user:user", "admin:admin123", "administrator:password"
    );

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse req) {
        List<ScanIssue> issues = new ArrayList<>();
        if (req.getResponseBody() == null) return issues;
        String body = new String(req.getResponseBody());
        String url = req.getUrl() != null ? req.getUrl().toLowerCase() : "";
        Map<String, List<String>> respHeaders = req.getResponseHeaders();

        // 1. Check for credentials in response
        var m = CREDENTIALS_PATTERN.matcher(body);
        if (m.find() && body.length() < 500000) {
            issues.add(new ScanIssue("Credentials Exposed in Response",
                    "The response body appears to contain credentials or secrets: " + m.group(1) + " = " + m.group(2).substring(0, Math.min(10, m.group(2).length())) + "...",
                    req.getUrl(), Severity.HIGH, Confidence.TENTATIVE,
                    "Never include credentials or secrets in API responses. Use redaction.", "CWE-200", req));
        }

        // 2. Check session cookie attributes
        if (respHeaders != null) {
            List<String> setCookies = respHeaders.getOrDefault("Set-Cookie",
                    respHeaders.getOrDefault("set-cookie", List.of()));
            for (String cookie : setCookies) {
                String cookieLower = cookie.toLowerCase();
                boolean isSession = cookieLower.contains("session") || cookieLower.contains("jsessionid")
                        || cookieLower.contains("phpsessid") || cookieLower.contains("asp.net_sessionid")
                        || cookieLower.contains("token") || cookieLower.contains("auth");

                if (isSession) {
                    if (!cookieLower.contains("httponly")) {
                        issues.add(new ScanIssue("Session Cookie Missing HttpOnly",
                                "Session cookie lacks HttpOnly flag, making it accessible to JavaScript (XSS exploitation).",
                                req.getUrl(), Severity.MEDIUM, Confidence.CERTAIN,
                                "Set the HttpOnly flag on all session cookies.", "CWE-1004", req));
                    }
                    if (!cookieLower.contains("secure")) {
                        issues.add(new ScanIssue("Session Cookie Missing Secure Flag",
                                "Session cookie lacks Secure flag, allowing transmission over unencrypted HTTP.",
                                req.getUrl(), Severity.MEDIUM, Confidence.CERTAIN,
                                "Set the Secure flag on all session cookies.", "CWE-614", req));
                    }
                    if (!cookieLower.contains("samesite")) {
                        issues.add(new ScanIssue("Session Cookie Missing SameSite",
                                "Session cookie lacks SameSite attribute, increasing CSRF attack surface.",
                                req.getUrl(), Severity.LOW, Confidence.CERTAIN,
                                "Set SameSite=Strict or SameSite=Lax on session cookies.", "CWE-1275", req));
                    }
                    // Check token entropy (rough check: < 16 chars)
                    String[] parts = cookie.split("=", 2);
                    if (parts.length == 2) {
                        String value = parts[1].split(";")[0].trim();
                        if (value.length() < 16 && !value.isEmpty()) {
                            issues.add(new ScanIssue("Weak Session Token",
                                    "Session token appears to be short (" + value.length() + " chars), suggesting low entropy.",
                                    req.getUrl(), Severity.HIGH, Confidence.TENTATIVE,
                                    "Use cryptographically secure session tokens with at least 128 bits of entropy.", "CWE-330", req));
                        }
                    }
                }
            }
        }

        // 3. Check for login page with insecure form action
        if (body.contains("<form") && (body.contains("password") || body.contains("login"))) {
            if (url.startsWith("http://")) {
                issues.add(new ScanIssue("Login Form Over HTTP",
                        "Login form is served over unencrypted HTTP, exposing credentials to interception.",
                        req.getUrl(), Severity.HIGH, Confidence.CERTAIN,
                        "Serve all login pages exclusively over HTTPS.", "CWE-319", req));
            }
            if (body.toLowerCase().contains("autocomplete=\"on\"") || !body.toLowerCase().contains("autocomplete")) {
                issues.add(new ScanIssue("Password Autocomplete Enabled",
                        "Password field does not disable autocomplete, allowing browsers to store credentials.",
                        req.getUrl(), Severity.LOW, Confidence.FIRM,
                        "Add autocomplete='off' to password input fields.", "CWE-522", req));
            }
        }

        return issues;
    }

    @Override public List<ScanIssue> doActiveScan(HttpRequestResponse b, IScanCallback c) { return List.of(); }
}

package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;

/** JWT vulnerability scanner — passive detection of weak JWT tokens. CWE-345. */
public class JwtVulnCheck implements ScanCheck {
    private boolean enabled = true;
    private static final java.util.regex.Pattern JWT_PATTERN = java.util.regex.Pattern.compile("eyJ[A-Za-z0-9_-]+\\.eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*");

    @Override public String getName() { return "JWT Vulnerability"; }
    @Override public String getDescription() { return "Detects weak, expired, or misconfigured JWT tokens"; }
    @Override public String getCweId() { return "CWE-345"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse req) {
        List<ScanIssue> issues = new ArrayList<>();
        String body = req.getResponseBody() != null ? new String(req.getResponseBody()) : "";
        Map<String, List<String>> headers = req.getResponseHeaders();

        // Scan response body and Set-Cookie headers for JWTs
        List<String> tokens = new ArrayList<>();
        var m = JWT_PATTERN.matcher(body);
        while (m.find()) tokens.add(m.group());
        if (headers != null) {
            List<String> cookies = headers.getOrDefault("Set-Cookie", headers.getOrDefault("set-cookie", List.of()));
            for (String cookie : cookies) {
                var cm = JWT_PATTERN.matcher(cookie);
                while (cm.find()) tokens.add(cm.group());
            }
        }

        for (String token : tokens) {
            try {
                String[] parts = token.split("\\.");
                String headerJson = new String(Base64.getUrlDecoder().decode(parts[0]));
                String payloadJson = new String(Base64.getUrlDecoder().decode(parts[1]));

                // Check for 'none' algorithm
                if (headerJson.toLowerCase().contains("\"alg\":\"none\"") || headerJson.toLowerCase().contains("\"alg\": \"none\"")) {
                    issues.add(new ScanIssue("JWT None Algorithm", "JWT uses 'none' algorithm — signature not verified.",
                            req.getUrl(), Severity.CRITICAL, Confidence.CERTAIN,
                            "Never accept 'none' algorithm. Always validate signatures.", "CWE-345", req));
                }
                // Check for weak algorithms
                if (headerJson.contains("\"HS256\"") && parts[2].length() < 20) {
                    issues.add(new ScanIssue("JWT Weak Signature", "JWT uses HS256 with potentially weak secret (short signature).",
                            req.getUrl(), Severity.MEDIUM, Confidence.TENTATIVE,
                            "Use RS256 or strong secrets (256+ bits).", "CWE-345", req));
                }
                // Check for expired tokens
                if (payloadJson.contains("\"exp\"")) {
                    var expM = java.util.regex.Pattern.compile("\"exp\"\\s*:\\s*(\\d+)").matcher(payloadJson);
                    if (expM.find()) {
                        long exp = Long.parseLong(expM.group(1));
                        if (exp < System.currentTimeMillis() / 1000) {
                            issues.add(new ScanIssue("Expired JWT Token", "Response contains an expired JWT token.",
                                    req.getUrl(), Severity.LOW, Confidence.CERTAIN,
                                    "Ensure tokens are not served after expiration.", "CWE-613", req));
                        }
                    }
                }
                // Check for sensitive data in payload
                for (String sensitive : List.of("password", "secret", "ssn", "credit_card", "card_number")) {
                    if (payloadJson.toLowerCase().contains("\"" + sensitive + "\"")) {
                        issues.add(new ScanIssue("Sensitive Data in JWT", "JWT payload contains sensitive field: " + sensitive,
                                req.getUrl(), Severity.HIGH, Confidence.FIRM,
                                "Never store sensitive data in JWT payloads as they are Base64-encoded, not encrypted.", "CWE-311", req));
                        break;
                    }
                }
            } catch (Exception ignored) {}
        }
        return issues;
    }

    @Override public List<ScanIssue> doActiveScan(HttpRequestResponse b, IScanCallback c) { return List.of(); }
}

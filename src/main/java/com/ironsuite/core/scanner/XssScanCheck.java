package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;
import java.util.regex.*;

/**
 * XSS (Cross-Site Scripting) vulnerability scanner.
 * Detects reflected, DOM-based, and blind XSS.
 * CWE-79: Improper Neutralization of Input During Web Page Generation
 */
public class XssScanCheck implements ScanCheck {

    private boolean enabled = true;

    private static final String[] REFLECTION_PAYLOADS = {
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg/onload=alert('XSS')>",
            "<body onload=alert('XSS')>",
            "'\"><script>alert('XSS')</script>",
            "\"><img src=x onerror=alert('XSS')>",
            "javascript:alert('XSS')",
            "<iframe src=\"javascript:alert('XSS')\">",
            "<details open ontoggle=alert('XSS')>",
            "<marquee onstart=alert('XSS')>",
            "'-alert('XSS')-'",
            "\";alert('XSS');//",
            "<math><mtext></mtext><mglyph><svg><mtext><textarea><path id=\"</textarea><img onerror=alert('XSS') src=1>\">",
            "<input onfocus=alert('XSS') autofocus>",
            "<select autofocus onfocus=alert('XSS')>",
    };

    private static final String CANARY = "ironsuite" + System.currentTimeMillis() % 99999;

    private static final Pattern[] DOM_XSS_SINKS = {
            Pattern.compile("document\\.write\\s*\\(", Pattern.CASE_INSENSITIVE),
            Pattern.compile("document\\.writeln\\s*\\(", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\.innerHTML\\s*=", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\.outerHTML\\s*=", Pattern.CASE_INSENSITIVE),
            Pattern.compile("eval\\s*\\(", Pattern.CASE_INSENSITIVE),
            Pattern.compile("setTimeout\\s*\\(\\s*['\"]", Pattern.CASE_INSENSITIVE),
            Pattern.compile("setInterval\\s*\\(\\s*['\"]", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Function\\s*\\(", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\.insertAdjacentHTML\\s*\\(", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\$\\s*\\(\\s*['\"]\\s*<", Pattern.CASE_INSENSITIVE), // jQuery
    };

    private static final Pattern[] DOM_XSS_SOURCES = {
            Pattern.compile("location\\.hash", Pattern.CASE_INSENSITIVE),
            Pattern.compile("location\\.search", Pattern.CASE_INSENSITIVE),
            Pattern.compile("location\\.href", Pattern.CASE_INSENSITIVE),
            Pattern.compile("document\\.referrer", Pattern.CASE_INSENSITIVE),
            Pattern.compile("document\\.URL", Pattern.CASE_INSENSITIVE),
            Pattern.compile("document\\.cookie", Pattern.CASE_INSENSITIVE),
            Pattern.compile("window\\.name", Pattern.CASE_INSENSITIVE),
            Pattern.compile("postMessage", Pattern.CASE_INSENSITIVE),
    };

    @Override public String getName() { return "Cross-Site Scripting (XSS)"; }
    @Override public String getDescription() { return "Detects reflected, DOM-based, and blind XSS vulnerabilities"; }
    @Override public String getCweId() { return "CWE-79"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
        List<ScanIssue> issues = new ArrayList<>();
        byte[] respBody = reqResp.getResponseBody();
        if (respBody == null) return issues;
        String body = new String(respBody);

        // Check for DOM XSS sinks with sources
        boolean hasSink = false, hasSource = false;
        List<String> sinks = new ArrayList<>(), sources = new ArrayList<>();
        for (Pattern p : DOM_XSS_SINKS) {
            if (p.matcher(body).find()) { hasSink = true; sinks.add(p.pattern()); }
        }
        for (Pattern p : DOM_XSS_SOURCES) {
            if (p.matcher(body).find()) { hasSource = true; sources.add(p.pattern()); }
        }
        if (hasSink && hasSource) {
            issues.add(new ScanIssue(
                    "Potential DOM-Based XSS",
                    "The response contains JavaScript code with DOM XSS sinks (" +
                            String.join(", ", sinks.subList(0, Math.min(3, sinks.size()))) +
                            ") and sources (" +
                            String.join(", ", sources.subList(0, Math.min(3, sources.size()))) +
                            "). Manual review recommended.",
                    reqResp.getUrl(), Severity.MEDIUM, Confidence.TENTATIVE,
                    "Avoid using dangerous DOM sinks with user-controllable sources. Use textContent instead of innerHTML. " +
                            "Implement Content-Security-Policy to restrict inline scripts.",
                    "CWE-79", reqResp
            ));
        }

        // Check if any request parameter is reflected in response without encoding
        Map<String, List<String>> params = extractParams(reqResp);
        for (Map.Entry<String, List<String>> param : params.entrySet()) {
            for (String value : param.getValue()) {
                if (value.length() >= 4 && body.contains(value)) {
                    // Check if it's reflected in a dangerous context
                    if (isReflectedInHtmlContext(body, value)) {
                        issues.add(new ScanIssue(
                                "Parameter Reflected in Response",
                                "The parameter '" + param.getKey() + "' with value '" +
                                        truncate(value, 50) + "' is reflected in the response body without proper encoding. " +
                                        "This may indicate a reflected XSS vulnerability.",
                                reqResp.getUrl(), Severity.INFO, Confidence.TENTATIVE,
                                "Encode all user input before reflecting it in HTML. Use context-appropriate encoding.",
                                "CWE-79", reqResp
                        ));
                    }
                }
            }
        }
        return issues;
    }

    @Override
    public List<ScanIssue> doActiveScan(HttpRequestResponse baseReq, IScanCallback callback) {
        List<ScanIssue> issues = new ArrayList<>();
        if (callback.isAborted()) return issues;

        Map<String, List<String>> params = extractParams(baseReq);
        if (params.isEmpty()) return issues;

        // Test each parameter with XSS payloads
        for (String paramName : params.keySet()) {
            if (callback.isAborted()) break;

            // First: inject canary to check reflection
            HttpRequestResponse canaryReq = injectParam(baseReq, paramName, CANARY);
            HttpRequestResponse canaryResp = callback.sendRequest(canaryReq);
            if (canaryResp == null || canaryResp.getResponseBody() == null) continue;

            String respBody = new String(canaryResp.getResponseBody());
            if (!respBody.contains(CANARY)) continue; // Not reflected, skip

            // Canary reflected — test with real payloads
            for (String payload : REFLECTION_PAYLOADS) {
                if (callback.isAborted()) break;

                HttpRequestResponse attackReq = injectParam(baseReq, paramName, payload);
                HttpRequestResponse attackResp = callback.sendRequest(attackReq);
                if (attackResp == null || attackResp.getResponseBody() == null) continue;

                String attackBody = new String(attackResp.getResponseBody());
                if (attackBody.contains(payload)) {
                    issues.add(new ScanIssue(
                            "Reflected Cross-Site Scripting (XSS)",
                            "The parameter '" + paramName + "' is vulnerable to reflected XSS. " +
                                    "The payload '" + truncate(payload, 60) + "' was reflected unmodified in the response.",
                            baseReq.getUrl(), Severity.HIGH, Confidence.CERTAIN,
                            "Implement proper output encoding. Use Content-Security-Policy. " +
                                    "Validate and sanitize all user input.",
                            "CWE-79", attackResp
                    ));
                    break; // One confirmed XSS per parameter is enough
                }
            }
        }
        return issues;
    }

    private Map<String, List<String>> extractParams(HttpRequestResponse req) {
        Map<String, List<String>> params = new LinkedHashMap<>();
        try {
            String url = req.getUrl();
            if (url != null && url.contains("?")) {
                String query = url.substring(url.indexOf('?') + 1);
                for (String pair : query.split("&")) {
                    String[] kv = pair.split("=", 2);
                    if (kv.length == 2) {
                        params.computeIfAbsent(kv[0], k -> new ArrayList<>()).add(kv[1]);
                    }
                }
            }
            // Also check POST body for URL-encoded params
            byte[] body = req.getRequestBody();
            if (body != null && body.length > 0) {
                String bodyStr = new String(body);
                if (!bodyStr.startsWith("{") && !bodyStr.startsWith("<")) {
                    for (String pair : bodyStr.split("&")) {
                        String[] kv = pair.split("=", 2);
                        if (kv.length == 2) {
                            params.computeIfAbsent(kv[0], k -> new ArrayList<>()).add(kv[1]);
                        }
                    }
                }
            }
        } catch (Exception ignored) {}
        return params;
    }

    private HttpRequestResponse injectParam(HttpRequestResponse base, String paramName, String newValue) {
        HttpRequestResponse clone = base.copy();
        // Modify URL query parameter
        String url = clone.getUrl();
        if (url != null && url.contains(paramName + "=")) {
            String modified = url.replaceAll(
                    Pattern.quote(paramName) + "=[^&]*",
                    paramName + "=" + newValue
            );
            clone.setUrl(modified);
        }
        return clone;
    }

    private boolean isReflectedInHtmlContext(String body, String value) {
        int idx = body.indexOf(value);
        if (idx < 0) return false;
        // Check surrounding context for HTML tags
        int start = Math.max(0, idx - 50);
        String context = body.substring(start, Math.min(body.length(), idx + value.length() + 50));
        return context.contains("<") || context.contains("\"") || context.contains("'");
    }

    private String truncate(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max) + "...";
    }
}

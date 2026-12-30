package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Open Redirect scanner.
 * Active: injects redirect payloads into common redirect parameters, checks for 3xx to evil domain.
 * CWE-601: URL Redirection to Untrusted Site.
 */
public class OpenRedirectCheck implements ScanCheck {

    private boolean enabled = true;

    private static final String[] REDIRECT_PARAMS = {
            "url", "redirect", "next", "return", "goto",
            "dest", "redir", "target", "returnUrl", "redirect_uri",
            "continue", "return_to", "forward", "out"
    };

    private static final String[] PAYLOADS = {
            "//evil.com", "https://evil.com", "/\\evil.com",
            "//evil.com/%2f..", "https://evil.com/",
            "////evil.com", "https:evil.com",
            "javascript:alert(1)"
    };

    @Override public String getName() { return "Open Redirect"; }
    @Override public String getDescription() { return "Detects open redirect by injecting external URLs into redirect parameters"; }
    @Override public String getCweId() { return "CWE-601"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
        return Collections.emptyList();
    }

    @Override
    public List<ScanIssue> doActiveScan(HttpRequestResponse baseReq, IScanCallback callback) {
        List<ScanIssue> issues = new ArrayList<>();
        Map<String, String> params = extractParams(baseReq);
        if (params.isEmpty()) return issues;

        for (String paramName : params.keySet()) {
            if (callback.isAborted()) break;
            boolean isRedirectParam = false;
            for (String rp : REDIRECT_PARAMS) {
                if (paramName.equalsIgnoreCase(rp)) { isRedirectParam = true; break; }
            }
            if (!isRedirectParam) continue;

            for (String payload : PAYLOADS) {
                if (callback.isAborted()) break;
                HttpRequestResponse req = injectParam(baseReq, paramName, payload);
                HttpRequestResponse resp = callback.sendRequest(req);
                if (resp == null) continue;

                int status = resp.getStatusCode();
                // Check for 3xx redirect
                if (status >= 300 && status < 400) {
                    List<String> locations = HttpRequestResponse.getHeaderCaseInsensitive(
                            resp.getResponseHeaders(), "Location");
                    for (String loc : locations) {
                        if (loc.contains("evil.com")) {
                            issues.add(new ScanIssue("Open Redirect",
                                    "Parameter '" + paramName + "' redirects to external domain. " +
                                            "Location: " + loc + ". Payload: " + payload,
                                    baseReq.getUrl(), Severity.MEDIUM, Confidence.CERTAIN,
                                    "Validate redirect targets against an allowlist. Use relative paths only.",
                                    "CWE-601", resp));
                            break;
                        }
                    }
                }

                // Check for javascript: scheme in response body (XSS via redirect)
                if (payload.startsWith("javascript:") && resp.getResponseBody() != null) {
                    String body = new String(resp.getResponseBody());
                    if (body.contains("javascript:alert")) {
                        issues.add(new ScanIssue("Open Redirect — JavaScript Scheme",
                                "Parameter '" + paramName + "' accepts javascript: scheme. " +
                                        "This may enable XSS. Payload: " + payload,
                                baseReq.getUrl(), Severity.HIGH, Confidence.FIRM,
                                "Block javascript: and data: URI schemes in redirect parameters.",
                                "CWE-601", resp));
                    }
                }
            }
        }
        return issues;
    }

    private Map<String, String> extractParams(HttpRequestResponse req) {
        Map<String, String> params = new LinkedHashMap<>();
        String url = req.getUrl();
        if (url != null && url.contains("?")) {
            for (String pair : url.substring(url.indexOf('?') + 1).split("&")) {
                String[] kv = pair.split("=", 2);
                if (kv.length == 2) params.putIfAbsent(kv[0], kv[1]);
            }
        }
        byte[] body = req.getRequestBody();
        if (body != null && body.length > 0) {
            String b = new String(body);
            if (!b.startsWith("{") && !b.startsWith("<")) {
                for (String pair : b.split("&")) {
                    String[] kv = pair.split("=", 2);
                    if (kv.length == 2) params.putIfAbsent(kv[0], kv[1]);
                }
            }
        }
        return params;
    }

    private HttpRequestResponse injectParam(HttpRequestResponse base, String paramName, String value) {
        HttpRequestResponse clone = base.copy();
        String url = clone.getUrl();
        if (url != null && url.contains(paramName + "=")) {
            clone.setUrl(url.replaceAll(Pattern.quote(paramName) + "=[^&]*", paramName + "=" + value));
        }
        byte[] body = base.getRequestBody();
        if (body != null && body.length > 0) {
            String b = new String(body);
            if (b.contains(paramName + "=")) {
                clone.setRequestBody(b.replaceAll(Pattern.quote(paramName) + "=[^&]*",
                        paramName + "=" + value).getBytes());
            }
        }
        return clone;
    }
}

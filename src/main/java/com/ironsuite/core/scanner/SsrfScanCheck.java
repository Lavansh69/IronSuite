package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Server-Side Request Forgery (SSRF) scanner.
 * Active: injects internal/cloud-metadata URLs, detects information leakage.
 * CWE-918: Server-Side Request Forgery.
 */
public class SsrfScanCheck implements ScanCheck {

    private boolean enabled = true;

    private static final String[] SSRF_PAYLOADS = {
            "http://127.0.0.1",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1",
            "http://[::1]",
            "http://0177.0.0.1",
            "http://2130706433",
            "http://169.254.169.254/latest/api/token"
    };

    private static final String[] METADATA_INDICATORS = {
            "ami-id", "instance-id", "instance-type", "iam",
            "meta-data", "security-credentials", "hostname"
    };

    private static final String[] INTERNAL_PATTERNS = {
            "10.", "192.168.", "172.16.", "172.17.", "172.18.",
            "127.0.0.1", "localhost"
    };

    @Override public String getName() { return "Server-Side Request Forgery (SSRF)"; }
    @Override public String getDescription() { return "Detects SSRF by injecting internal and cloud metadata URLs"; }
    @Override public String getCweId() { return "CWE-918"; }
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

        // Get baseline response length for comparison
        HttpRequestResponse baseline = callback.sendRequest(baseReq);
        int baselineLen = (baseline != null && baseline.getResponseBody() != null)
                ? baseline.getResponseBody().length : 0;

        for (String paramName : params.keySet()) {
            if (callback.isAborted()) break;
            for (String payload : SSRF_PAYLOADS) {
                if (callback.isAborted()) break;
                HttpRequestResponse req = injectParam(baseReq, paramName, payload);
                HttpRequestResponse resp = callback.sendRequest(req);
                if (resp == null || resp.getResponseBody() == null) continue;

                String body = new String(resp.getResponseBody());

                // Check for cloud metadata indicators
                if (payload.contains("169.254.169.254")) {
                    for (String indicator : METADATA_INDICATORS) {
                        if (body.toLowerCase().contains(indicator)) {
                            issues.add(new ScanIssue("SSRF — Cloud Metadata Access",
                                    "Parameter '" + paramName + "' accessed cloud metadata with payload: " +
                                            payload + ". Found indicator: '" + indicator + "'",
                                    baseReq.getUrl(), Severity.CRITICAL, Confidence.CERTAIN,
                                    "Validate and sanitize URLs. Block internal/metadata IPs. Use allowlists.",
                                    "CWE-918", resp));
                            return issues;
                        }
                    }
                }

                // Check for internal content leakage
                for (String pattern : INTERNAL_PATTERNS) {
                    if (body.contains(pattern) && !baselineBodyContains(baseline, pattern)) {
                        issues.add(new ScanIssue("SSRF — Internal Network Access",
                                "Parameter '" + paramName + "' leaked internal content with payload: " +
                                        payload + ". Found internal indicator: '" + pattern + "'",
                                baseReq.getUrl(), Severity.HIGH, Confidence.FIRM,
                                "Validate and sanitize URLs. Block requests to internal network ranges.",
                                "CWE-918", resp));
                        break;
                    }
                }

                // Check for significant response size change
                int respLen = resp.getResponseBody().length;
                if (baselineLen > 0 && Math.abs(respLen - baselineLen) > baselineLen * 0.3) {
                    issues.add(new ScanIssue("SSRF — Suspicious Response Change",
                            "Parameter '" + paramName + "' caused significant response size change (" +
                                    baselineLen + " → " + respLen + ") with payload: " + payload,
                            baseReq.getUrl(), Severity.MEDIUM, Confidence.TENTATIVE,
                            "Validate and sanitize URLs server-side. Use URL allowlists.",
                            "CWE-918", resp));
                }
            }
        }
        return issues;
    }

    private boolean baselineBodyContains(HttpRequestResponse baseline, String text) {
        if (baseline == null || baseline.getResponseBody() == null) return false;
        return new String(baseline.getResponseBody()).contains(text);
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

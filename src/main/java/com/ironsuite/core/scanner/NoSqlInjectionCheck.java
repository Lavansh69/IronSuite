package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

/**
 * NoSQL Injection scanner.
 * Active: injects NoSQL operator payloads, detects injection via response length differentials.
 * CWE-943: Improper Neutralization of Special Elements in Data Query Logic.
 */
public class NoSqlInjectionCheck implements ScanCheck {

    private boolean enabled = true;

    /** Payloads for query parameter injection */
    private static final String[] QUERY_PAYLOADS = {
            "{\"$gt\":\"\"}", "{\"$ne\":\"\"}", "{\"$regex\":\".*\"}",
            "' || '1'=='1", "'; return true; var x='",
            "{\"$where\":\"return true\"}"
    };

    /** Payloads for JSON body injection */
    private static final String[] JSON_PAYLOADS = {
            "\"$gt\":\"\"", "\"$ne\":\"\"", "\"$regex\":\".*\"",
            "\"$where\":\"return true\""
    };

    @Override public String getName() { return "NoSQL Injection"; }
    @Override public String getDescription() { return "Detects NoSQL injection via operator injection and response differential analysis"; }
    @Override public String getCweId() { return "CWE-943"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
        return Collections.emptyList();
    }

    @Override
    public List<ScanIssue> doActiveScan(HttpRequestResponse baseReq, IScanCallback callback) {
        List<ScanIssue> issues = new ArrayList<>();

        // Get baseline
        HttpRequestResponse baseline = callback.sendRequest(baseReq);
        if (baseline == null || baseline.getResponseBody() == null) return issues;
        int baselineLen = baseline.getResponseBody().length;

        Map<String, String> params = extractParams(baseReq);

        // Test URL/body parameter injection
        for (String paramName : params.keySet()) {
            if (callback.isAborted()) break;
            for (String payload : QUERY_PAYLOADS) {
                if (callback.isAborted()) break;
                HttpRequestResponse req = injectParam(baseReq, paramName, payload);
                HttpRequestResponse resp = callback.sendRequest(req);
                if (resp == null || resp.getResponseBody() == null) continue;

                int respLen = resp.getResponseBody().length;

                // Significant response length increase suggests data leakage
                if (respLen > baselineLen * 1.5 && respLen - baselineLen > 200) {
                    issues.add(new ScanIssue("NoSQL Injection",
                            "Parameter '" + paramName + "' shows significant response increase " +
                                    "(" + baselineLen + " → " + respLen + " bytes) with payload: " + payload,
                            baseReq.getUrl(), Severity.HIGH, Confidence.FIRM,
                            "Use parameterized queries. Validate and sanitize input types. Reject JSON operators.",
                            "CWE-943", resp));
                    break;
                }

                // Check for MongoDB error messages
                String body = new String(resp.getResponseBody(), StandardCharsets.UTF_8);
                if (body.contains("MongoError") || body.contains("$where") ||
                        body.contains("SyntaxError") || body.contains("ReferenceError")) {
                    issues.add(new ScanIssue("NoSQL Injection (Error-Based)",
                            "Parameter '" + paramName + "' triggered a NoSQL error with payload: " + payload,
                            baseReq.getUrl(), Severity.HIGH, Confidence.CERTAIN,
                            "Use parameterized queries. Never concatenate user input into query operators.",
                            "CWE-943", resp));
                    break;
                }
            }
        }

        // Test JSON body injection
        byte[] body = baseReq.getRequestBody();
        if (body != null && body.length > 0) {
            String bodyStr = new String(body, StandardCharsets.UTF_8);
            if (bodyStr.trim().startsWith("{")) {
                for (String payload : JSON_PAYLOADS) {
                    if (callback.isAborted()) break;
                    // Try injecting operators into JSON values
                    String injected = bodyStr.replaceFirst("\":\\s*\"[^\"]*\"", "\":{" + payload + "}");
                    if (injected.equals(bodyStr)) continue;

                    HttpRequestResponse req = baseReq.copy();
                    req.setRequestBody(injected.getBytes(StandardCharsets.UTF_8));
                    HttpRequestResponse resp = callback.sendRequest(req);
                    if (resp == null || resp.getResponseBody() == null) continue;

                    int respLen = resp.getResponseBody().length;
                    if (respLen > baselineLen * 1.5 && respLen - baselineLen > 200) {
                        issues.add(new ScanIssue("NoSQL Injection (JSON Body)",
                                "JSON body operator injection caused response increase (" +
                                        baselineLen + " → " + respLen + ") with payload: " + payload,
                                baseReq.getUrl(), Severity.HIGH, Confidence.FIRM,
                                "Sanitize JSON input. Reject NoSQL operators in user-supplied data.",
                                "CWE-943", resp));
                        break;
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

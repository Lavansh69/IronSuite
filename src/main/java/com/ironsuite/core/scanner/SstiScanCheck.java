package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Server-Side Template Injection (SSTI) scanner.
 * Active: injects template math expressions, detects computed results in responses.
 * CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine.
 */
public class SstiScanCheck implements ScanCheck {

    private boolean enabled = true;

    /** Each entry: { payload, expected_output, template_engine_hint } */
    private static final String[][] PAYLOADS = {
            {"{{7*7}}", "49", "Jinja2/Twig"},
            {"${7*7}", "49", "Freemarker/Velocity/Mako"},
            {"#{7*7}", "49", "Thymeleaf/EL"},
            {"{{7*'7'}}", "7777777", "Jinja2 (string multiplication)"},
            {"<#assign x=7*7>${x}", "49", "Freemarker"},
            {"<%= 7*7 %>", "49", "ERB/JSP"},
            {"${T(java.lang.Math).random()}", "0.", "Spring EL"}
    };

    @Override public String getName() { return "Server-Side Template Injection (SSTI)"; }
    @Override public String getDescription() { return "Detects SSTI by injecting template math expressions and checking for computed results"; }
    @Override public String getCweId() { return "CWE-1336"; }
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

        // Get baseline to check if expected output already exists
        HttpRequestResponse baseline = callback.sendRequest(baseReq);
        String baselineBody = (baseline != null && baseline.getResponseBody() != null)
                ? new String(baseline.getResponseBody()) : "";

        for (String paramName : params.keySet()) {
            if (callback.isAborted()) break;
            for (String[] entry : PAYLOADS) {
                if (callback.isAborted()) break;
                String payload = entry[0];
                String expected = entry[1];
                String engine = entry[2];

                // Skip if expected output already in baseline (false positive)
                if (baselineBody.contains(expected) && expected.length() < 4) continue;

                HttpRequestResponse req = injectParam(baseReq, paramName, payload);
                HttpRequestResponse resp = callback.sendRequest(req);
                if (resp == null || resp.getResponseBody() == null) continue;

                String body = new String(resp.getResponseBody());
                if (body.contains(expected)) {
                    Confidence conf = expected.equals("49") ? Confidence.FIRM : Confidence.CERTAIN;
                    if (expected.equals("7777777")) conf = Confidence.CERTAIN;

                    issues.add(new ScanIssue("Server-Side Template Injection",
                            "Parameter '" + paramName + "' evaluated template expression. Payload: " +
                                    payload + " → found '" + expected + "'. Engine hint: " + engine,
                            baseReq.getUrl(), Severity.HIGH, Confidence.CERTAIN,
                            "Never render user input inside template expressions. Use sandboxed templates.",
                            "CWE-1336", resp));
                    break; // One confirmed SSTI per param is sufficient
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

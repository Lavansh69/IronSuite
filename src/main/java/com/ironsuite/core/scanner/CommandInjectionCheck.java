package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;
import java.util.regex.Pattern;

/**
 * OS Command Injection scanner.
 * Active: injects shell metacharacter payloads, detects command output and timing delays.
 * CWE-78: Improper Neutralization of Special Elements used in an OS Command.
 */
public class CommandInjectionCheck implements ScanCheck {

    private boolean enabled = true;

    private static final String[] PAYLOADS = {
            ";id", "|id", "`id`", "$(id)",
            ";sleep 5", "|ping -c 5 127.0.0.1", "&timeout 5"
    };

    private static final String[] OUTPUT_INDICATORS = {
            "uid=", "root:", "Windows IP Config", "TTL="
    };

    private static final long TIMING_THRESHOLD_MS = 4500;

    @Override public String getName() { return "OS Command Injection"; }
    @Override public String getDescription() { return "Detects OS command injection via shell metacharacters and timing analysis"; }
    @Override public String getCweId() { return "CWE-78"; }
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
            for (String payload : PAYLOADS) {
                if (callback.isAborted()) break;
                HttpRequestResponse req = injectParam(baseReq, paramName, payload);
                long start = System.currentTimeMillis();
                HttpRequestResponse resp = callback.sendRequest(req);
                long elapsed = System.currentTimeMillis() - start;
                if (resp == null || resp.getResponseBody() == null) continue;

                String body = new String(resp.getResponseBody());

                // Check for command output in response
                for (String indicator : OUTPUT_INDICATORS) {
                    if (body.contains(indicator)) {
                        issues.add(new ScanIssue("OS Command Injection",
                                "Parameter '" + paramName + "' returned command output with payload: " +
                                        payload + ". Indicator found: '" + indicator + "'",
                                baseReq.getUrl(), Severity.CRITICAL, Confidence.CERTAIN,
                                "Never pass user input to OS commands. Use safe APIs and allowlists.",
                                "CWE-78", resp));
                        break;
                    }
                }

                // Check for timing-based detection (sleep/ping payloads)
                if (payload.contains("sleep") || payload.contains("ping") || payload.contains("timeout")) {
                    if (elapsed >= TIMING_THRESHOLD_MS) {
                        issues.add(new ScanIssue("OS Command Injection (Time-Based)",
                                "Parameter '" + paramName + "' caused a " + elapsed +
                                        "ms delay with payload: " + payload,
                                baseReq.getUrl(), Severity.HIGH, Confidence.FIRM,
                                "Never pass user input to OS commands. Use safe APIs and allowlists.",
                                "CWE-78", resp));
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

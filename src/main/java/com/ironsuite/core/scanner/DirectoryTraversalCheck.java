package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Directory/Path Traversal scanner.
 * Active: injects path traversal sequences, detects OS file contents in response.
 * CWE-22: Improper Limitation of a Pathname to a Restricted Directory.
 */
public class DirectoryTraversalCheck implements ScanCheck {

    private boolean enabled = true;

    private static final String[][] PAYLOADS_AND_INDICATORS = {
            {"../../../etc/passwd", "root:x:", "root:*:"},
            {"..\\..\\..\\windows\\win.ini", "[fonts]", "[extensions]"},
            {"....//....//....//etc/passwd", "root:x:", "root:*:"},
            {"..%2f..%2f..%2fetc%2fpasswd", "root:x:", "root:*:"},
            {"..%5c..%5c..%5cwindows%5cwin.ini", "[fonts]", "[extensions]"},
            {"....%2f....%2f....%2fetc%2fpasswd", "root:x:", null},
            {"/..%252f..%252f..%252fetc/passwd", "root:x:", null},
            {"..\\..\\..\\..\\..\\..\\windows\\system32\\drivers\\etc\\hosts", "localhost", null}
    };

    @Override public String getName() { return "Directory Traversal"; }
    @Override public String getDescription() { return "Detects path traversal by injecting directory traversal sequences and checking for OS file contents"; }
    @Override public String getCweId() { return "CWE-22"; }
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
            for (String[] entry : PAYLOADS_AND_INDICATORS) {
                if (callback.isAborted()) break;
                String payload = entry[0];
                HttpRequestResponse req = injectParam(baseReq, paramName, payload);
                HttpRequestResponse resp = callback.sendRequest(req);
                if (resp == null || resp.getResponseBody() == null) continue;

                String body = new String(resp.getResponseBody(), StandardCharsets.UTF_8);

                for (int i = 1; i < entry.length; i++) {
                    if (entry[i] != null && body.contains(entry[i])) {
                        issues.add(new ScanIssue("Directory Traversal",
                                "Parameter '" + paramName + "' allows path traversal. Payload: " +
                                        payload + ". File content indicator found: '" + entry[i] + "'",
                                baseReq.getUrl(), Severity.HIGH, Confidence.CERTAIN,
                                "Validate and canonicalize file paths. Use allowlists for permitted file access.",
                                "CWE-22", resp));
                        return issues; // One confirmed traversal is sufficient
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

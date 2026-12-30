package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;

/** Cache poisoning active scanner. CWE-349. */
public class CachePoisoningCheck implements ScanCheck {
    private boolean enabled = true;
    @Override public String getName() { return "Web Cache Poisoning"; }
    @Override public String getDescription() { return "Detects cache poisoning via unkeyed header injection"; }
    @Override public String getCweId() { return "CWE-349"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    private static final String[][] UNKEYED_HEADERS = {
        {"X-Forwarded-Host", "ironsuite-poison.evil.com"},
        {"X-Original-URL", "/ironsuite-poison-test"},
        {"X-Rewrite-URL", "/ironsuite-poison-test"},
        {"X-Forwarded-Scheme", "nothttps"},
        {"X-Forwarded-Proto", "nothttps"},
    };

    @Override public List<ScanIssue> doPassiveScan(HttpRequestResponse r) { return List.of(); }

    @Override
    public List<ScanIssue> doActiveScan(HttpRequestResponse base, IScanCallback cb) {
        List<ScanIssue> issues = new ArrayList<>();
        for (String[] hdr : UNKEYED_HEADERS) {
            if (cb.isAborted()) break;
            HttpRequestResponse req = base.copy();
            Map<String, List<String>> headers = new LinkedHashMap<>(req.getRequestHeaders() != null ? req.getRequestHeaders() : Map.of());
            headers.put(hdr[0], List.of(hdr[1]));
            req.setRequestHeaders(headers);
            HttpRequestResponse resp = cb.sendRequest(req);
            if (resp == null || resp.getResponseBody() == null) continue;
            String body = new String(resp.getResponseBody());
            if (body.contains(hdr[1])) {
                issues.add(new ScanIssue("Cache Poisoning via " + hdr[0],
                    "The unkeyed header '" + hdr[0] + "' with value '" + hdr[1] + "' was reflected in the response. If the response is cached, this enables cache poisoning.",
                    base.getUrl(), Severity.HIGH, Confidence.FIRM,
                    "Include all user-controllable headers in the cache key or reject unknown forwarding headers.", "CWE-349", resp));
                break;
            }
        }
        return issues;
    }
}

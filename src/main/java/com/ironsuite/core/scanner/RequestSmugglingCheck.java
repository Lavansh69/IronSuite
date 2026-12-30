package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;

/** HTTP Request Smuggling passive detection. CWE-444. */
public class RequestSmugglingCheck implements ScanCheck {
    private boolean enabled = true;
    @Override public String getName() { return "HTTP Request Smuggling"; }
    @Override public String getDescription() { return "Detects ambiguous CL/TE headers indicating potential request smuggling"; }
    @Override public String getCweId() { return "CWE-444"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse req) {
        List<ScanIssue> issues = new ArrayList<>();
        Map<String, List<String>> reqHeaders = req.getRequestHeaders();
        Map<String, List<String>> respHeaders = req.getResponseHeaders();
        if (reqHeaders == null) return issues;

        boolean hasCL = false, hasTE = false;
        for (String key : reqHeaders.keySet()) {
            if (key.equalsIgnoreCase("Content-Length")) hasCL = true;
            if (key.equalsIgnoreCase("Transfer-Encoding")) hasTE = true;
        }
        if (hasCL && hasTE) {
            issues.add(new ScanIssue("Ambiguous CL+TE Headers",
                    "Request contains both Content-Length and Transfer-Encoding headers, which may cause HTTP desync.",
                    req.getUrl(), Severity.HIGH, Confidence.FIRM,
                    "Front-end and back-end servers must agree on request parsing. Remove ambiguous headers.", "CWE-444", req));
        }

        // Check response for HTTP/1.0 downgrade
        if (respHeaders != null) {
            for (String key : respHeaders.keySet()) {
                if (key.equalsIgnoreCase("Transfer-Encoding")) {
                    List<String> values = respHeaders.get(key);
                    for (String v : values) {
                        if (v.toLowerCase().contains("chunked") && v.contains(",")) {
                            issues.add(new ScanIssue("Obfuscated Transfer-Encoding",
                                    "Response contains obfuscated Transfer-Encoding: " + v,
                                    req.getUrl(), Severity.MEDIUM, Confidence.FIRM,
                                    "Normalize Transfer-Encoding header handling.", "CWE-444", req));
                        }
                    }
                }
            }
        }
        return issues;
    }

    @Override public List<ScanIssue> doActiveScan(HttpRequestResponse b, IScanCallback c) { return List.of(); }
}

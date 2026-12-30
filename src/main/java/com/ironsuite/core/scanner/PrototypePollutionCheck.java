package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;

/** Prototype pollution active scanner. CWE-1321. */
public class PrototypePollutionCheck implements ScanCheck {
    private boolean enabled = true;
    @Override public String getName() { return "Prototype Pollution"; }
    @Override public String getDescription() { return "Detects JavaScript prototype pollution via __proto__ injection"; }
    @Override public String getCweId() { return "CWE-1321"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    private static final String[][] PAYLOADS = {
        {"{\"__proto__\":{\"ironsuite\":\"polluted\"}}", "ironsuite"},
        {"{\"constructor\":{\"prototype\":{\"ironsuite\":\"polluted\"}}}", "ironsuite"},
        {"__proto__[ironsuite]=polluted", "ironsuite"},
        {"__proto__.ironsuite=polluted", "ironsuite"},
    };

    @Override public List<ScanIssue> doPassiveScan(HttpRequestResponse r) {
        List<ScanIssue> issues = new ArrayList<>();
        if (r.getResponseBody() == null) return issues;
        String body = new String(r.getResponseBody());
        // Check for error messages revealing prototype pollution
        if (body.contains("__proto__") && body.contains("polluted")) {
            issues.add(new ScanIssue("Prototype Pollution Evidence", "Response contains __proto__ references with pollution indicators.",
                r.getUrl(), Severity.MEDIUM, Confidence.TENTATIVE,
                "Sanitize user input, use Object.create(null), or use Map instead of plain objects.", "CWE-1321", r));
        }
        return issues;
    }

    @Override
    public List<ScanIssue> doActiveScan(HttpRequestResponse base, IScanCallback cb) {
        List<ScanIssue> issues = new ArrayList<>();
        String mime = base.getMimeType();
        if (mime == null || !mime.toLowerCase().contains("json")) return issues;

        for (String[] payload : PAYLOADS) {
            if (cb.isAborted()) break;
            HttpRequestResponse req = base.copy();
            req.setRequestBody(payload[0].getBytes());
            HttpRequestResponse resp = cb.sendRequest(req);
            if (resp == null || resp.getResponseBody() == null) continue;
            String body = new String(resp.getResponseBody());
            if (body.contains(payload[1])) {
                issues.add(new ScanIssue("Prototype Pollution", "Injected __proto__ payload was reflected in response. Payload: " + payload[0],
                    base.getUrl(), Severity.HIGH, Confidence.FIRM,
                    "Use Object.create(null), freeze prototypes, or sanitize recursive object merge operations.", "CWE-1321", resp));
                break;
            }
        }
        return issues;
    }
}

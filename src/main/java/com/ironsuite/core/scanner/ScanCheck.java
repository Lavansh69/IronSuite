package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.List;

/**
 * Base interface for all vulnerability scan checks.
 * Each implementation provides passive and/or active scanning logic.
 */
public interface ScanCheck {

    /** Unique name of this check */
    String getName();

    /** Human-readable description */
    String getDescription();

    /** CWE ID (e.g., "CWE-79") */
    String getCweId();

    /** Run passive analysis on an existing request/response pair (no additional requests) */
    List<ScanIssue> doPassiveScan(HttpRequestResponse reqResp);

    /** Run active scanning by sending modified requests via callback */
    List<ScanIssue> doActiveScan(HttpRequestResponse baseReqResp, IScanCallback callback);

    boolean isEnabled();
    void setEnabled(boolean enabled);

    // ── Inner Types ──

    enum Severity { CRITICAL, HIGH, MEDIUM, LOW, INFO }
    enum Confidence { CERTAIN, FIRM, TENTATIVE }

    record ScanIssue(
            String name,
            String detail,
            String url,
            Severity severity,
            Confidence confidence,
            String remediation,
            String cweId,
            HttpRequestResponse evidence
    ) {
        public String severityLabel() { return severity.name(); }
        public String confidenceLabel() { return confidence.name(); }
    }

    interface IScanCallback {
        /** Send a request and return the response */
        HttpRequestResponse sendRequest(HttpRequestResponse request);
        /** Check if scanning was aborted */
        boolean isAborted();
    }
}

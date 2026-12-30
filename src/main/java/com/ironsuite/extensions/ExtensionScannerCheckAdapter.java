package com.ironsuite.extensions;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.ScannerEngine;
import com.ironsuite.core.scanner.ScanCheck;

import java.util.ArrayList;
import java.util.List;

/**
 * Adapts an extension-supplied {@link ExtensionAPI.ScannerCheck} onto the engine's internal
 * {@link ScanCheck} type.
 * <p>
 * The two types are deliberately separate: the public API speaks the engine's own
 * {@link ScannerEngine.ScanIssue} (which extensions already understand from the UI), while the
 * scheduler speaks the {@link ScanCheck.ScanIssue} record it maps internally. This adapter is the
 * single place where the shapes are reconciled.
 * <p>
 * Extension checks are passive-only: active scanning sends attacker-controlled payloads, so it is
 * not exposed to untrusted extension code through this path.
 */
class ExtensionScannerCheckAdapter implements ScanCheck {

    private final ExtensionAPI.ScannerCheck delegate;
    private final String sourceName;
    private volatile boolean enabled = true;

    ExtensionScannerCheckAdapter(ExtensionAPI.ScannerCheck delegate, String sourceName) {
        this.delegate = delegate;
        this.sourceName = sourceName;
    }

    @Override
    public String getName() {
        try {
            String name = delegate.getCheckName();
            return name != null ? name : sourceName;
        } catch (Exception e) {
            return sourceName;
        }
    }

    @Override
    public String getDescription() {
        return "Extension check contributed by " + sourceName;
    }

    @Override
    public String getCweId() {
        return "";
    }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
        List<ScannerEngine.ScanIssue> extensionIssues;
        try {
            extensionIssues = delegate.doPassiveScan(reqResp);
        } catch (Exception e) {
            // The engine logs this too, but returning empty keeps a broken check from aborting
            // the rest of the passive scan.
            return List.of();
        }
        if (extensionIssues == null || extensionIssues.isEmpty()) return List.of();

        List<ScanIssue> mapped = new ArrayList<>(extensionIssues.size());
        for (ScannerEngine.ScanIssue issue : extensionIssues) {
            if (issue == null) continue;
            mapped.add(new ScanIssue(
                    issue.getName(),
                    issue.getDetail() != null ? issue.getDetail() : issue.getDescription(),
                    issue.getUrl(),
                    mapSeverity(issue.getSeverity()),
                    mapConfidence(issue.getConfidence()),
                    issue.getRemediation(),
                    issue.getCweId(),
                    issue.getRequest()));
        }
        return mapped;
    }

    @Override
    public List<ScanIssue> doActiveScan(HttpRequestResponse baseReqResp, ScanCheck.IScanCallback callback) {
        return List.of();
    }

    @Override
    public boolean isEnabled() {
        return enabled;
    }

    @Override
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    private static ScanCheck.Severity mapSeverity(ScannerEngine.Severity s) {
        if (s == null) return ScanCheck.Severity.INFO;
        return switch (s) {
            case HIGH -> ScanCheck.Severity.HIGH;
            case MEDIUM -> ScanCheck.Severity.MEDIUM;
            case LOW -> ScanCheck.Severity.LOW;
            case INFO -> ScanCheck.Severity.INFO;
        };
    }

    private static ScanCheck.Confidence mapConfidence(ScannerEngine.Confidence c) {
        if (c == null) return ScanCheck.Confidence.TENTATIVE;
        return switch (c) {
            case CERTAIN -> ScanCheck.Confidence.CERTAIN;
            case FIRM -> ScanCheck.Confidence.FIRM;
            case TENTATIVE -> ScanCheck.Confidence.TENTATIVE;
        };
    }
}

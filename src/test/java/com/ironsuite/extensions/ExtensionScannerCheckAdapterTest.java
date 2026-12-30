package com.ironsuite.extensions;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.ScannerEngine;
import com.ironsuite.core.scanner.ScanCheck;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for the adapter that maps an extension's {@link ExtensionAPI.ScannerCheck} onto the
 * engine's internal {@link ScanCheck}.
 * <p>
 * The adapter is the only place where the two shapes are reconciled, so the guarantees under
 * test are that severity/confidence map faithfully, that the extension's exceptions never escape
 * into the scan, and that active scanning never delegates to untrusted extension code.
 */
class ExtensionScannerCheckAdapterTest {

    private static final String NAME = "Test Extension Check";

    /** A check that always reports one issue, in every severity field the API allows. */
    private static final class ReportingCheck implements ExtensionAPI.ScannerCheck {
        @Override
        public List<ScannerEngine.ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
            HttpRequestResponse evidence = new HttpRequestResponse();
            evidence.setUrl("https://target.example/page");
            return List.of(new ScannerEngine.ScanIssue(
                    "Sensitive Token In Response",
                    "the response body contains a credential",
                    "https://target.example/page",
                    ScannerEngine.Severity.HIGH,
                    ScannerEngine.Confidence.FIRM,
                    "Return tokens only over a scoped, short-lived cookie.",
                    evidence));
        }

        @Override
        public String getCheckName() {
            return NAME;
        }
    }

    private HttpRequestResponse sampleRequest() {
        HttpRequestResponse req = new HttpRequestResponse();
        req.setUrl("https://target.example/page");
        req.setMethod("GET");
        req.setResponseHeaders(Map.of("Content-Type", List.of("text/html")));
        req.setStatusCode(200);
        return req;
    }

    @Test
    void nameIsTheExtensionsCheckName() {
        ExtensionScannerCheckAdapter adapter =
                new ExtensionScannerCheckAdapter(new ReportingCheck(), "source jar");

        assertEquals(NAME, adapter.getName());
    }

    @Test
    void nameFallsBackToSourceWhenTheCheckMisbehaves() {
        ExtensionScannerCheckAdapter adapter = new ExtensionScannerCheckAdapter(
                new ExtensionAPI.ScannerCheck() {
                    @Override public List<ScannerEngine.ScanIssue> doPassiveScan(HttpRequestResponse r) {
                        return List.of();
                    }
                    @Override public String getCheckName() {
                        throw new IllegalStateException("extension is broken");
                    }
                }, "myext.jar");

        assertEquals("myext.jar", adapter.getName());
    }

    @Test
    void nullCheckNameFallsBackToSource() {
        ExtensionScannerCheckAdapter adapter = new ExtensionScannerCheckAdapter(
                new ExtensionAPI.ScannerCheck() {
                    @Override public List<ScannerEngine.ScanIssue> doPassiveScan(HttpRequestResponse r) {
                        return List.of();
                    }
                    @Override public String getCheckName() {
                        return null;
                    }
                }, "myext.jar");

        assertEquals("myext.jar", adapter.getName());
    }

    @Test
    void descriptionIdentifiesTheContributingSource() {
        ExtensionScannerCheckAdapter adapter =
                new ExtensionScannerCheckAdapter(new ReportingCheck(), "vendor.jar");

        assertEquals("Extension check contributed by vendor.jar", adapter.getDescription());
    }

    @Test
    void passiveIssuesAreMappedToEngineIssues() {
        ExtensionScannerCheckAdapter adapter =
                new ExtensionScannerCheckAdapter(new ReportingCheck(), "vendor.jar");

        List<ScanCheck.ScanIssue> mapped = adapter.doPassiveScan(sampleRequest());

        assertEquals(1, mapped.size());
        ScanCheck.ScanIssue issue = mapped.get(0);
        assertEquals("Sensitive Token In Response", issue.name());
        assertEquals("https://target.example/page", issue.url());
        assertEquals(ScanCheck.Severity.HIGH, issue.severity());
        assertEquals(ScanCheck.Confidence.FIRM, issue.confidence());
        assertEquals("Return tokens only over a scoped, short-lived cookie.",
                issue.remediation());
        assertNotNull(issue.evidence());
        assertEquals("the response body contains a credential", issue.detail());
    }

    @Test
    void anEmptyResultIsEmpty() {
        ExtensionScannerCheckAdapter adapter = new ExtensionScannerCheckAdapter(
                new ExtensionAPI.ScannerCheck() {
                    @Override public List<ScannerEngine.ScanIssue> doPassiveScan(HttpRequestResponse r) {
                        return List.of();
                    }
                    @Override public String getCheckName() { return NAME; }
                }, "vendor.jar");

        assertTrue(adapter.doPassiveScan(sampleRequest()).isEmpty());
    }

    @Test
    void aCheckReturningNullIsEmptyNotAnException() {
        ExtensionScannerCheckAdapter adapter = new ExtensionScannerCheckAdapter(
                new ExtensionAPI.ScannerCheck() {
                    @Override public List<ScannerEngine.ScanIssue> doPassiveScan(HttpRequestResponse r) {
                        return null;
                    }
                    @Override public String getCheckName() { return NAME; }
                }, "vendor.jar");

        assertTrue(adapter.doPassiveScan(sampleRequest()).isEmpty());
    }

    @Test
    void aThrowingCheckYieldsNoIssuesRatherThanPropagating() {
        ExtensionScannerCheckAdapter adapter = new ExtensionScannerCheckAdapter(
                new ExtensionAPI.ScannerCheck() {
                    @Override public List<ScannerEngine.ScanIssue> doPassiveScan(HttpRequestResponse r) {
                        throw new IllegalStateException("extension blew up mid-scan");
                    }
                    @Override public String getCheckName() { return NAME; }
                }, "vendor.jar");

        // A broken extension must not abort the rest of the passive scan.
        assertTrue(adapter.doPassiveScan(sampleRequest()).isEmpty());
    }

    @Test
    void nullIssuesInAResultAreSkipped() {
        ExtensionScannerCheckAdapter adapter = new ExtensionScannerCheckAdapter(
                new ExtensionAPI.ScannerCheck() {
                    @Override public List<ScannerEngine.ScanIssue> doPassiveScan(HttpRequestResponse r) {
                        return List.of((ScannerEngine.ScanIssue) null);
                    }
                    @Override public String getCheckName() { return NAME; }
                }, "vendor.jar");

        assertTrue(adapter.doPassiveScan(sampleRequest()).isEmpty());
    }

    @Test
    void missingDetailFallsBackToDescription() {
        HttpRequestResponse evidence = new HttpRequestResponse();
        ExtensionScannerCheckAdapter adapter = new ExtensionScannerCheckAdapter(
                new ExtensionAPI.ScannerCheck() {
                    @Override public List<ScannerEngine.ScanIssue> doPassiveScan(HttpRequestResponse r) {
                        return List.of(new ScannerEngine.ScanIssue(
                                "Name Only", "description text", "https://t.example/",
                                ScannerEngine.Severity.LOW, ScannerEngine.Confidence.TENTATIVE,
                                "fix it", evidence));
                    }
                    @Override public String getCheckName() { return NAME; }
                }, "vendor.jar");

        assertEquals("description text", adapter.doPassiveScan(sampleRequest()).get(0).detail());
    }

    @Test
    void everySeverityAndConfidenceMapsAcross() {
        for (ScannerEngine.Severity s : ScannerEngine.Severity.values()) {
            for (ScannerEngine.Confidence c : ScannerEngine.Confidence.values()) {
                HttpRequestResponse evidence = new HttpRequestResponse();
                ExtensionScannerCheckAdapter adapter = new ExtensionScannerCheckAdapter(
                        new ExtensionAPI.ScannerCheck() {
                            @Override public List<ScannerEngine.ScanIssue> doPassiveScan(HttpRequestResponse r) {
                                return List.of(new ScannerEngine.ScanIssue(
                                        "n", "d", "https://t.example/", s, c, "r", evidence));
                            }
                            @Override public String getCheckName() { return NAME + "-" + s + "-" + c; }
                        }, "vendor.jar");

                ScanCheck.ScanIssue mapped = adapter.doPassiveScan(sampleRequest()).get(0);
                assertEquals(ScanCheck.Severity.valueOf(s.name()), mapped.severity(),
                        "severity " + s + " did not map");
                assertEquals(ScanCheck.Confidence.valueOf(c.name()), mapped.confidence(),
                        "confidence " + c + " did not map");
            }
        }
    }

    @Test
    void activeScanningIsNeverDelegatedToExtensionCode() {
        ExtensionScannerCheckAdapter adapter =
                new ExtensionScannerCheckAdapter(new ReportingCheck(), "vendor.jar");

        // Active scanning sends attacker-controlled payloads, so this path must be a no-op
        // regardless of what the extension's check would do.
        List<ScanCheck.ScanIssue> result = adapter.doActiveScan(sampleRequest(),
                new ScanCheck.IScanCallback() {
                    @Override public HttpRequestResponse sendRequest(HttpRequestResponse r) { return r; }
                    @Override public boolean isAborted() { return false; }
                });

        assertNotNull(result);
        assertTrue(result.isEmpty());
    }

    @Test
    void enabledStartsTrueAndCanBeToggled() {
        ExtensionScannerCheckAdapter adapter =
                new ExtensionScannerCheckAdapter(new ReportingCheck(), "vendor.jar");

        assertTrue(adapter.isEnabled());
        adapter.setEnabled(false);
        assertFalse(adapter.isEnabled());
    }
}

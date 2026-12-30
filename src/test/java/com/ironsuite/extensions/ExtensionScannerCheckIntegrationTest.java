package com.ironsuite.extensions;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.ScannerEngine;
import com.ironsuite.core.scanner.ScanCheck;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end tests for the extension scanner-check path: a check contributed by an approved
 * extension must actually run inside the real {@link ScannerEngine}, and its findings must reach
 * the issue list the operator sees.
 * <p>
 * These are deliberately not unit tests of the adapter in isolation — the point under test is the
 * wiring from loader → context → engine, which is where a wrong type or a missed call site would
 * silently make every extension check a no-op.
 */
class ExtensionScannerCheckIntegrationTest {

    @TempDir
    Path tmp;

    private ScannerEngine engine;
    private ExtensionService service;

    @BeforeEach
    void setUp() {
        System.clearProperty(ScannerCheckTestExtension.REGISTERED_PROPERTY);
        engine = new ScannerEngine();
        service = new ExtensionService(engine, null, tmp,
                // Stand in for the Swing dialog: this is the "operator approved" case.
                request -> OperatorApprovalTrustPolicy.Decision.APPROVE_AND_REMEMBER);
    }

    @AfterEach
    void tearDown() {
        service.stop();
    }

    private HttpRequestResponse responseWith(String body) {
        HttpRequestResponse req = new HttpRequestResponse();
        req.setUrl("https://target.example/secret");
        req.setMethod("GET");
        req.setStatusCode(200);
        req.setResponseHeaders(new java.util.HashMap<>());
        req.setResponseBody(body.getBytes(StandardCharsets.UTF_8));
        return req;
    }

    private File extensionsDir() {
        return new File(tmp.toFile(), "extensions");
    }

    private File approvedJar() throws IOException {
        // start() scans the extensions subdirectory, so the fixture has to live there.
        extensionsDir().mkdirs();
        File jar = TestExtensionJarBuilder.buildJar(extensionsDir(), "scanner-check-ext.jar",
                ScannerCheckTestExtension.class.getName(), true);
        service.getTrustStore().approve(ExtensionLoader.sha256(jar), "test fixture");
        return jar;
    }

    // ── Registration through the engine API ──

    @Test
    void anApprovedExtensionRegistersAWorkingCheckOnTheEngine() throws IOException {
        File jar = approvedJar();
        service.start();

        assertTrue(Boolean.parseBoolean(System.getProperty(
                ScannerCheckTestExtension.REGISTERED_PROPERTY)),
                "initialize() must have run and registered the check");
        List<ScanCheck> registered = engine.getExtensionChecks();
        assertEquals(1, registered.size());
        assertEquals(ScannerCheckTestExtension.CHECK_NAME, registered.get(0).getName());
        // The store now records the approval, so a later load would not need to ask.
        assertTrue(service.getTrustStore().isApproved(ExtensionLoader.sha256(jar)));
    }

    @Test
    void unregisteredCheckProducesNoFindings() {
        HttpRequestResponse clean = responseWith("<html>nothing to see</html>");
        List<ScannerEngine.ScanIssue> issues = engine.scanPassive(clean);

        assertTrue(issues.stream().noneMatch(i ->
                ScannerCheckTestExtension.CHECK_NAME.equals(i.getName())));
    }

    @Test
    void aContributedCheckReportsItsFindingThroughTheRealEngine() throws IOException {
        approvedJar();
        service.start();
        engine.getExtensionChecks().get(0).setEnabled(true);

        HttpRequestResponse leaking = responseWith(
                "<html>token=" + "AKIAIOSFODNN7EXAMPLE" + "</html>");
        List<ScannerEngine.ScanIssue> issues = engine.scanPassive(leaking);

        ScannerEngine.ScanIssue found = issues.stream()
                .filter(i -> ScannerCheckTestExtension.CHECK_NAME.equals(i.getName()))
                .findFirst()
                .orElse(null);
        assertNotNull(found, "the extension check's finding must reach the engine's issue list");
        assertEquals(ScannerEngine.Severity.HIGH, found.getSeverity());
        assertEquals(ScannerEngine.Confidence.CERTAIN, found.getConfidence());
        assertEquals("https://target.example/secret", found.getUrl());
        // The engine keeps the check's generic description and the instance-specific explanation
        // in separate fields; the marker the extension reported lives in the detail.
        assertTrue(found.getDetail().contains("AKIAIOSFODNN7EXAMPLE"));
    }

    @Test
    void aContributedCheckStaysSilentOnUnrelatedTraffic() throws IOException {
        approvedJar();
        service.start();

        HttpRequestResponse clean = responseWith("<html>just a normal page</html>");
        List<ScannerEngine.ScanIssue> issues = engine.scanPassive(clean);

        // The built-in passive checks still run; the contributed one must simply stay quiet.
        assertTrue(issues.stream().noneMatch(i ->
                ScannerCheckTestExtension.CHECK_NAME.equals(i.getName())));
    }

    @Test
    void disablingAContributedCheckRemovesItsFindings() throws IOException {
        approvedJar();
        service.start();
        ScanCheck check = engine.getExtensionChecks().get(0);
        check.setEnabled(false);

        List<ScannerEngine.ScanIssue> issues = engine.scanPassive(
                responseWith("<html>AKIAIOSFODNN7EXAMPLE</html>"));

        assertTrue(issues.stream().noneMatch(i ->
                ScannerCheckTestExtension.CHECK_NAME.equals(i.getName())));
    }

    // ── Lifecycle of the contributed list ──

    @Test
    void duplicateNamesAreRejectedSoTwoExtensionsCannotShadowEachOther() {
        engine.addExtensionCheck(stubCheck("Dup", "one"));
        assertFalse(engine.addExtensionCheck(stubCheck("Dup", "two")),
                "a second check with the same name must not be registered");
        assertEquals(1, engine.getExtensionChecks().size());
    }

    @Test
    void nullAndNamelessChecksAreRejected() {
        assertFalse(engine.addExtensionCheck(null));
        assertFalse(engine.addExtensionCheck(stubCheck(null, "nameless")));
        assertTrue(engine.getExtensionChecks().isEmpty());
    }

    @Test
    void removeExtensionCheckUnregistersByName() {
        engine.addExtensionCheck(stubCheck("Removable", "a"));
        assertTrue(engine.removeExtensionCheck("Removable"));
        assertTrue(engine.getExtensionChecks().isEmpty());
        assertFalse(engine.removeExtensionCheck("Removable"));
        assertFalse(engine.removeExtensionCheck(null));
    }

    @Test
    void aBrokenCheckCannotKillThePassiveScan() {
        engine.addExtensionCheck(new ScanCheck() {
            @Override public String getName() { return "Crasher"; }
            @Override public String getDescription() { return "throws on every call"; }
            @Override public String getCweId() { return ""; }
            @Override public List<ScanCheck.ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
                throw new IllegalStateException("extension check blew up");
            }
            @Override public List<ScanCheck.ScanIssue> doActiveScan(
                    HttpRequestResponse b, ScanCheck.IScanCallback c) { return List.of(); }
            @Override public boolean isEnabled() { return true; }
            @Override public void setEnabled(boolean e) {}
        });

        // A failing extension check must not stop the built-in checks from reporting.
        List<ScannerEngine.ScanIssue> issues = engine.scanPassive(
                responseWith("<html>AKIAIOSFODNN7EXAMPLE</html>"));
        assertFalse(issues.isEmpty());
        assertTrue(issues.stream().noneMatch(i -> "Crasher".equals(i.getName())));
    }

    @Test
    void reloadingAnExtensionReRegistersItsCheckUnderTheSameName() throws IOException {
        File jar = approvedJar();
        service.start();
        assertEquals(1, engine.getExtensionChecks().size());

        ExtensionLoader.LoadedExtension loaded = service.getLoader().getExtensions().get(0);
        service.reloadExtension(loaded);

        assertEquals(1, service.getLoader().getExtensionCount());
        // The reload must not leave a stale duplicate behind under the same name.
        assertEquals(1, engine.getExtensionChecks().size());
        assertEquals(ScannerCheckTestExtension.CHECK_NAME,
                engine.getExtensionChecks().get(0).getName());
    }

    @Test
    void unloadingAnExtensionsClassLoaderRemovesItsCheckFromTheEngine() throws IOException {
        approvedJar();
        service.start();
        assertEquals(1, engine.getExtensionChecks().size());

        ExtensionLoader.LoadedExtension loaded = service.getLoader().getExtensions().get(0);
        assertTrue(service.unloadExtension(loaded));

        assertEquals(0, service.getLoader().getExtensionCount());
        assertTrue(engine.getExtensionChecks().isEmpty(),
                "unloading an extension must unregister its check");
    }

    @Test
    void anUnapprovedExtensionNeverRegistersACheck() throws IOException {
        extensionsDir().mkdirs();
        File jar = TestExtensionJarBuilder.buildJar(extensionsDir(), "refused.jar",
                ScannerCheckTestExtension.class.getName(), true);
        // No stored approval, and the "operator" refuses.
        service = new ExtensionService(engine, null, tmp,
                request -> OperatorApprovalTrustPolicy.Decision.DENY);
        service.start();

        assertNull(System.getProperty(ScannerCheckTestExtension.REGISTERED_PROPERTY),
                "a refused JAR must not have run any code");
        assertTrue(engine.getExtensionChecks().isEmpty());
        // The refusal was recorded in the output log the Extender panel shows.
        assertTrue(service.getOutputLog().getLines().stream()
                .anyMatch(l -> l.getMessage().contains("refused.jar")
                        && l.getMessage().contains("not approved")));
    }

    @Test
    void startupReportsExtensionActivityInTheOutputLog() throws IOException {
        approvedJar();
        service.start();

        List<ExtensionOutputLog.Line> lines = service.getOutputLog().getLines();
        assertTrue(lines.stream().anyMatch(l -> l.getMessage().contains("Loading extensions")));
        assertTrue(lines.stream().anyMatch(l -> l.getMessage().contains("Scanner Check Test Extension")
                && l.getMessage().contains("0.1.0")));
        assertTrue(lines.stream().anyMatch(l -> l.getMessage().contains("Startup complete")
                && l.getMessage().contains("1 of 1")));
    }

    @Test
    void activeScanningIncludesContributedChecksWhenEnabled() {
        // An engine whose scope predicate admits the target, so the scope gate lets it through.
        engine = new ScannerEngine(new com.ironsuite.core.net.IronHttpClient(),
                new com.ironsuite.core.scanner.ScanCheckRegistry(), url -> true);
        service = new ExtensionService(engine, null, tmp,
                request -> OperatorApprovalTrustPolicy.Decision.APPROVE_AND_REMEMBER);
        service.start();

        AtomicBoolean ran = new AtomicBoolean();
        ScanCheck activeOnly = new ScanCheck() {
            @Override public String getName() { return "ActiveProbe"; }
            @Override public String getDescription() { return "records that it ran"; }
            @Override public String getCweId() { return ""; }
            @Override public List<ScanCheck.ScanIssue> doPassiveScan(HttpRequestResponse r) {
                return List.of();
            }
            @Override public List<ScanCheck.ScanIssue> doActiveScan(
                    HttpRequestResponse base, ScanCheck.IScanCallback cb) {
                ran.set(true);
                return List.of(new ScanCheck.ScanIssue("ActiveProbe", "probed",
                        base.getUrl(), ScanCheck.Severity.INFO, ScanCheck.Confidence.TENTATIVE,
                        "none", "", base));
            }
            @Override public boolean isEnabled() { return true; }
            @Override public void setEnabled(boolean e) {}
        };
        engine.addExtensionCheck(activeOnly);

        java.util.concurrent.CountDownLatch finished =
                new java.util.concurrent.CountDownLatch(1);
        engine.addListener(new ScannerEngine.ScannerListener() {
            @Override public void onIssueFound(ScannerEngine.ScanIssue issue) {}
            @Override public void onScanProgress(int checked, int total) {}
            @Override public void onScanComplete(java.util.List<ScannerEngine.ScanIssue> issues) {
                finished.countDown();
            }
        });

        engine.scanActive(responseWith("<html>x</html>"));
        try {
            assertTrue(finished.await(30, java.util.concurrent.TimeUnit.SECONDS),
                    "the active scan never completed");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            fail("interrupted waiting for the active scan");
        }

        assertTrue(ran.get(), "an enabled contributed check must be driven by the active scan");
        assertTrue(engine.getIssues().stream().anyMatch(i -> "ActiveProbe".equals(i.getName())));
    }

    private static ScanCheck stubCheck(String name, String description) {
        return new ScanCheck() {
            @Override public String getName() { return name; }
            @Override public String getDescription() { return description; }
            @Override public String getCweId() { return ""; }
            @Override public List<ScanCheck.ScanIssue> doPassiveScan(HttpRequestResponse r) {
                return List.of();
            }
            @Override public List<ScanCheck.ScanIssue> doActiveScan(
                    HttpRequestResponse b, ScanCheck.IScanCallback c) { return List.of(); }
            @Override public boolean isEnabled() { return true; }
            @Override public void setEnabled(boolean e) {}
        };
    }
}

package com.ironsuite.core;

import com.ironsuite.core.net.IronHttpClient;
import com.ironsuite.core.scanner.ScanCheck;
import com.ironsuite.core.scanner.ScanCheckRegistry;
import com.ironsuite.core.scanner.SqliScanCheck;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * End-to-end tests for {@link ScannerEngine#scanActive} — the active-scan scheduler that drives
 * the registered {@link ScanCheck}s through a real {@link com.ironsuite.core.scanner.HttpScanCallback}.
 * <p>
 * A real loopback HTTP server on an ephemeral port stands in for the target, so the scan sends
 * genuine requests without needing network access. These tests cover: a real check detecting a
 * real vulnerability over the wire; the CRITICAL→HIGH severity fold and CWE carry-through; the
 * scope gate refusing to scan an out-of-scope target (while still signalling completion); and
 * cancellation via {@link ScannerEngine#stop()}.
 */
class ScannerEngineActiveScanTest {

    private HttpServer server;

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
    }

    private String start(String context, HttpHandler handler) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext(context, handler);
        server.start();
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private static void writeBody(HttpExchange ex, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(200, b.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(b); }
    }

    private static HttpRequestResponse get(String url) {
        HttpRequestResponse r = new HttpRequestResponse();
        r.setMethod("GET");
        r.setUrl(url);
        return r;
    }

    /** Records issues and progress and releases a latch when the scan completes. */
    private static final class CollectingListener implements ScannerEngine.ScannerListener {
        final List<ScannerEngine.ScanIssue> issues = new CopyOnWriteArrayList<>();
        final CountDownLatch done = new CountDownLatch(1);
        volatile int lastChecked = -1;
        volatile int lastTotal = -1;

        @Override public void onIssueFound(ScannerEngine.ScanIssue issue) { issues.add(issue); }
        @Override public void onScanProgress(int checked, int total) { lastChecked = checked; lastTotal = total; }
        @Override public void onScanComplete(List<ScannerEngine.ScanIssue> all) { done.countDown(); }
    }

    @Test
    void realSqliCheckDetectsErrorBasedInjectionOverTheWire() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        // Vulnerable endpoint: leaks a SQL error whenever the query carries a quote.
        String base = start("/vuln", exchange -> {
            hits.incrementAndGet();
            String q = exchange.getRequestURI().getRawQuery();
            boolean injected = q != null && (q.contains("'") || q.contains("%27"));
            writeBody(exchange, injected
                    ? "You have an error in your SQL syntax; check the manual near ''"
                    : "OK");
        });

        ScannerEngine engine = new ScannerEngine(
                new IronHttpClient(),
                new ScanCheckRegistry(List.<ScanCheck>of(new SqliScanCheck())),
                url -> true);
        CollectingListener listener = new CollectingListener();
        engine.addListener(listener);

        engine.scanActive(get(base + "/vuln?id=1"));

        assertTrue(listener.done.await(20, TimeUnit.SECONDS), "scan did not complete in time");
        assertTrue(hits.get() >= 1, "the check must have sent at least one real request");
        assertEquals(1, listener.issues.size(), "expected exactly one error-based SQLi finding");

        ScannerEngine.ScanIssue issue = listener.issues.get(0);
        assertTrue(issue.getName().startsWith("SQL Injection"), "unexpected issue: " + issue.getName());
        assertEquals(ScannerEngine.Severity.HIGH, issue.getSeverity());
        assertEquals(ScannerEngine.Confidence.CERTAIN, issue.getConfidence());
        assertEquals(1, listener.lastTotal, "progress total should equal the number of enabled checks");
        assertEquals(1, listener.lastChecked, "the single check should have been reported complete");
        assertFalse(engine.isActiveScanning(), "engine should be idle after completion");
    }

    @Test
    void criticalSeverityFromCheckIsFoldedToHighAndCweStoredInDetail() throws Exception {
        ScanCheck custom = new ScanCheck() {
            @Override public String getName() { return "Critical Custom"; }
            @Override public String getDescription() { return "test"; }
            @Override public String getCweId() { return "CWE-999"; }
            @Override public List<ScanCheck.ScanIssue> doPassiveScan(HttpRequestResponse r) { return new ArrayList<>(); }
            @Override public List<ScanCheck.ScanIssue> doActiveScan(HttpRequestResponse b, ScanCheck.IScanCallback cb) {
                List<ScanCheck.ScanIssue> out = new ArrayList<>();
                out.add(new ScanCheck.ScanIssue("Critical Finding", "the detail", "http://example.com/",
                        ScanCheck.Severity.CRITICAL, ScanCheck.Confidence.TENTATIVE, "fix it", "CWE-999", null));
                return out;
            }
            @Override public boolean isEnabled() { return true; }
            @Override public void setEnabled(boolean e) { }
        };

        ScannerEngine engine = new ScannerEngine(
                new IronHttpClient(),
                new ScanCheckRegistry(List.of(custom)),
                url -> true);
        CollectingListener listener = new CollectingListener();
        engine.addListener(listener);

        engine.scanActive(get("http://example.com/"));

        assertTrue(listener.done.await(10, TimeUnit.SECONDS));
        assertEquals(1, listener.issues.size());
        ScannerEngine.ScanIssue issue = listener.issues.get(0);
        assertEquals("Critical Finding", issue.getName());
        assertEquals(ScannerEngine.Severity.HIGH, issue.getSeverity(),
                "the engine's severity scale has no CRITICAL, so it must fold to HIGH");
        assertEquals(ScannerEngine.Confidence.TENTATIVE, issue.getConfidence());
        assertEquals("the detail", issue.getDetail(),
                "the check's human-readable detail must survive into the engine issue");
        assertEquals("CWE-999", issue.getCweId(),
                "the CWE id belongs in its own field, not overwriting the detail");
    }

    @Test
    void outOfScopeBaseTargetIsNotScannedButCompletionStillFires() throws Exception {
        AtomicInteger checkRan = new AtomicInteger();
        ScanCheck custom = new ScanCheck() {
            @Override public String getName() { return "Should Not Run"; }
            @Override public String getDescription() { return "test"; }
            @Override public String getCweId() { return "CWE-0"; }
            @Override public List<ScanCheck.ScanIssue> doPassiveScan(HttpRequestResponse r) { return new ArrayList<>(); }
            @Override public List<ScanCheck.ScanIssue> doActiveScan(HttpRequestResponse b, ScanCheck.IScanCallback cb) {
                checkRan.incrementAndGet();
                List<ScanCheck.ScanIssue> out = new ArrayList<>();
                out.add(new ScanCheck.ScanIssue("x", "x", "http://x/",
                        ScanCheck.Severity.LOW, ScanCheck.Confidence.FIRM, "x", "CWE-0", null));
                return out;
            }
            @Override public boolean isEnabled() { return true; }
            @Override public void setEnabled(boolean e) { }
        };

        ScannerEngine engine = new ScannerEngine(
                new IronHttpClient(),
                new ScanCheckRegistry(List.of(custom)),
                url -> false); // nothing is in scope
        CollectingListener listener = new CollectingListener();
        engine.addListener(listener);

        engine.scanActive(get("http://blocked.example/"));

        assertTrue(listener.done.await(10, TimeUnit.SECONDS),
                "onScanComplete must fire even when the target is scope-gated out");
        assertEquals(0, checkRan.get(), "no check may run against an out-of-scope target");
        assertTrue(listener.issues.isEmpty());
        assertFalse(engine.isActiveScanning());
    }

    @Test
    void stopHaltsAScanAfterTheInFlightRequest() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        AtomicReference<ScannerEngine> engineRef = new AtomicReference<>();
        // The server cancels the scan the instant the first request lands.
        String base = start("/c", exchange -> {
            hits.incrementAndGet();
            engineRef.get().stop();
            writeBody(exchange, "stopped");
        });

        ScanCheck looping = new ScanCheck() {
            @Override public String getName() { return "Looping Sender"; }
            @Override public String getDescription() { return "test"; }
            @Override public String getCweId() { return "CWE-0"; }
            @Override public List<ScanCheck.ScanIssue> doPassiveScan(HttpRequestResponse r) { return new ArrayList<>(); }
            @Override public List<ScanCheck.ScanIssue> doActiveScan(HttpRequestResponse b, ScanCheck.IScanCallback cb) {
                // Would send five requests, but must stop once the abort flag is raised.
                for (int i = 0; i < 5; i++) {
                    if (cb.isAborted()) break;
                    cb.sendRequest(b.copy());
                }
                return new ArrayList<>();
            }
            @Override public boolean isEnabled() { return true; }
            @Override public void setEnabled(boolean e) { }
        };

        ScannerEngine engine = new ScannerEngine(
                new IronHttpClient(),
                new ScanCheckRegistry(List.of(looping)),
                url -> true);
        engineRef.set(engine);
        CollectingListener listener = new CollectingListener();
        engine.addListener(listener);

        engine.scanActive(get(base + "/c?x=1"));

        assertTrue(listener.done.await(15, TimeUnit.SECONDS), "scan should finish shortly after stop()");
        assertEquals(1, hits.get(),
                "exactly one request should reach the server before cancellation takes effect");
        assertFalse(engine.isActiveScanning());
    }

    @Test
    void concurrentScanActiveIsRejectedAtomically() throws Exception {
        // A slow check that takes long enough for a second scanActive() call to arrive
        AtomicInteger checkRuns = new AtomicInteger();
        ScanCheck slowCheck = new ScanCheck() {
            @Override public String getName() { return "SlowCheck"; }
            @Override public String getDescription() { return "test"; }
            @Override public String getCweId() { return "CWE-0"; }
            @Override public List<ScanCheck.ScanIssue> doPassiveScan(HttpRequestResponse r) { return List.of(); }
            @Override public List<ScanCheck.ScanIssue> doActiveScan(HttpRequestResponse r, ScanCheck.IScanCallback cb) {
                checkRuns.incrementAndGet();
                try { Thread.sleep(2000); } catch (InterruptedException ignored) {}
                return List.of();
            }
            @Override public boolean isEnabled() { return true; }
            @Override public void setEnabled(boolean e) {}
        };

        String base = start("/dup", exchange -> writeBody(exchange, "ok"));

        ScannerEngine engine = new ScannerEngine(
                new IronHttpClient(),
                new ScanCheckRegistry(List.<ScanCheck>of(slowCheck)),
                url -> true);
        CollectingListener listener = new CollectingListener();
        engine.addListener(listener);

        engine.scanActive(get(base + "/dup?x=1"));
        assertTrue(engine.isActiveScanning(), "first scan should be running");

        // Second call while first is still active — must be silently rejected
        engine.scanActive(get(base + "/dup?x=2"));

        assertTrue(listener.done.await(15, TimeUnit.SECONDS), "first scan should complete");
        // The slow check should have run exactly once (the second call was rejected)
        assertEquals(1, checkRuns.get(), "second scanActive must be rejected, not create a duplicate");
    }
}

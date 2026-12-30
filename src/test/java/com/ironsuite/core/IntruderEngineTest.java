package com.ironsuite.core;

import com.ironsuite.core.net.IronHttpClient;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests that the Intruder engine actually puts requests on the wire and records the real
 * responses — the behaviour that replaced the old "simulate a blank response" stub.
 * <p>
 * A loopback {@link HttpServer} on an ephemeral port stands in for the target, so the
 * suite needs no network access.
 */
class IntruderEngineTest {

    private HttpServer server;
    private int port;
    private final AtomicInteger requestsReceived = new AtomicInteger();
    private final ConcurrentLinkedQueue<String> receivedQueries = new ConcurrentLinkedQueue<>();

    @BeforeEach
    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/echo", exchange -> {
            requestsReceived.incrementAndGet();
            String query = exchange.getRequestURI().getRawQuery();
            receivedQueries.add(query == null ? "" : query);
            byte[] body = ("query=" + (query == null ? "" : query)).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();
        port = server.getAddress().getPort();
    }

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
    }

    /** Collects results and signals when the attack finishes. */
    private static final class CapturingListener implements IntruderEngine.IntruderListener {
        final List<IntruderEngine.IntruderResult> results = new CopyOnWriteArrayList<>();
        final CountDownLatch done = new CountDownLatch(1);
        volatile List<IntruderEngine.IntruderResult> completedWith;
        volatile String error;

        @Override public void onResult(IntruderEngine.IntruderResult result) { results.add(result); }
        @Override public void onProgress(int completed, int total) { }
        @Override public void onAttackComplete(List<IntruderEngine.IntruderResult> allResults) {
            completedWith = allResults;
            done.countDown();
        }
        @Override public void onError(String message) {
            error = message;
            done.countDown();
        }
    }

    private IntruderEngine.IntruderConfig sniperConfig(List<String> payloads) {
        // A byte-exact raw request with a single payload position after "id=".
        String prefix = "GET /echo?id=";
        String suffix = " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n";
        String template = prefix + "@" + suffix;

        IntruderEngine.IntruderConfig config = new IntruderEngine.IntruderConfig();
        config.setRequestTemplate(template);
        config.setHost("127.0.0.1");
        config.setPort(port);
        config.setUseHttps(false);
        config.setAttackType(IntruderEngine.AttackType.SNIPER);
        config.setThreads(4);
        config.addPosition(prefix.length(), prefix.length() + 1); // the "@"
        config.addPayloadSet(payloads);
        return config;
    }

    @Test
    void sniperAttackSendsOneRealRequestPerPayloadAndCapturesResponses() throws Exception {
        List<String> payloads = List.of("foo", "bar", "baz");
        IntruderEngine engine = new IntruderEngine(new IronHttpClient(3000, 5000));
        CapturingListener listener = new CapturingListener();
        engine.addListener(listener);

        engine.start(sniperConfig(payloads));
        assertTrue(listener.done.await(20, TimeUnit.SECONDS), "attack did not complete in time");

        assertNull(listener.error, "unexpected error: " + listener.error);
        assertEquals(3, engine.getTotalRequests());
        assertEquals(3, listener.results.size(), "one result per payload");
        assertEquals(3, requestsReceived.get(), "server must have received exactly 3 requests");
        assertEquals(3, listener.completedWith.size());

        // Every request reached the server with the right payload, and the real response
        // (status + body) was captured — not a blank simulated one.
        List<String> echoedIds = new ArrayList<>();
        for (IntruderEngine.IntruderResult r : listener.results) {
            assertFalse(r.isError(), "no result should be an error");
            assertEquals(200, r.getStatusCode(), "real status code expected");
            assertTrue(r.getResponseLength() > 0, "real response body length expected");
            assertTrue(r.getResponseBody().startsWith("query=id="),
                    "response body should echo the query: " + r.getResponseBody());
            echoedIds.add(r.getResponseBody());
        }
        assertTrue(echoedIds.contains("query=id=foo"), echoedIds.toString());
        assertTrue(echoedIds.contains("query=id=bar"), echoedIds.toString());
        assertTrue(echoedIds.contains("query=id=baz"), echoedIds.toString());
    }

    @Test
    void grepRulesRunAgainstTheRealResponseBody() throws Exception {
        IntruderEngine.IntruderConfig config = sniperConfig(List.of("alpha"));
        config.getGrepMatch().put("reflected", "query=id=alpha");
        config.getGrepMatch().put("absent", "this-string-is-not-present");
        config.getGrepExtract().put("idValue", "id=\\w+");

        IntruderEngine engine = new IntruderEngine(new IronHttpClient(3000, 5000));
        CapturingListener listener = new CapturingListener();
        engine.addListener(listener);

        engine.start(config);
        assertTrue(listener.done.await(20, TimeUnit.SECONDS), "attack did not complete");

        assertEquals(1, listener.results.size());
        IntruderEngine.IntruderResult r = listener.results.get(0);
        assertEquals(Boolean.TRUE, r.getGrepMatches().get("reflected"));
        assertEquals(Boolean.FALSE, r.getGrepMatches().get("absent"));
        assertEquals("id=alpha", r.getGrepExtracts().get("idValue"));
    }

    @Test
    void transportFailureIsRecordedAsAStatusZeroResultNotThrown() throws Exception {
        // Point at a port that is essentially always closed on loopback.
        String template = "GET /echo?id=@ HTTP/1.1\r\nHost: 127.0.0.1:1\r\nConnection: close\r\n\r\n";
        IntruderEngine.IntruderConfig config = new IntruderEngine.IntruderConfig();
        config.setRequestTemplate(template);
        config.setHost("127.0.0.1");
        config.setPort(1);
        config.setAttackType(IntruderEngine.AttackType.SNIPER);
        config.setThreads(1);
        config.addPosition("GET /echo?id=".length(), "GET /echo?id=".length() + 1);
        config.addPayloadSet(List.of("x"));

        IntruderEngine engine = new IntruderEngine(new IronHttpClient(500, 500));
        CapturingListener listener = new CapturingListener();
        engine.addListener(listener);

        engine.start(config);
        assertTrue(listener.done.await(20, TimeUnit.SECONDS), "attack did not complete");

        assertEquals(1, listener.results.size());
        IntruderEngine.IntruderResult r = listener.results.get(0);
        assertEquals(0, r.getStatusCode(), "a refused connection surfaces as status 0");
    }

    @Test
    void startRejectsIncompleteConfiguration() throws Exception {
        IntruderEngine engine = new IntruderEngine(new IronHttpClient(500, 500));
        CapturingListener listener = new CapturingListener();
        engine.addListener(listener);

        // No positions, no payloads, no template.
        engine.start(new IntruderEngine.IntruderConfig());
        assertTrue(listener.done.await(5, TimeUnit.SECONDS), "an invalid config must report an error");
        assertNotNull(listener.error);
        assertEquals(0, requestsReceived.get(), "nothing should have been sent");
    }

    @Test
    void multiPositionSniperKeepsOriginalValueAtNonTargetPositions() throws Exception {
        // Two positions with distinct original values and one payload. Sniper fires one request per
        // position, so the OTHER position must keep its original template text. The prior bug
        // blanked non-target positions; the echo server reflects the raw query, proving what
        // actually reached the wire.
        String prefix = "GET /echo?a=";
        String origA = "AAA";
        String mid = "&b=";
        String origB = "BBB";
        String suffix = " HTTP/1.1\r\nHost: 127.0.0.1:" + port + "\r\nConnection: close\r\n\r\n";
        String template = prefix + origA + mid + origB + suffix;

        int aStart = prefix.length();
        int aEnd = aStart + origA.length();
        int bStart = aEnd + mid.length();
        int bEnd = bStart + origB.length();

        IntruderEngine.IntruderConfig config = new IntruderEngine.IntruderConfig();
        config.setRequestTemplate(template);
        config.setHost("127.0.0.1");
        config.setPort(port);
        config.setAttackType(IntruderEngine.AttackType.SNIPER);
        config.setThreads(2);
        config.addPosition(aStart, aEnd);
        config.addPosition(bStart, bEnd);
        config.addPayloadSet(List.of("X"));

        IntruderEngine engine = new IntruderEngine(new IronHttpClient(3000, 5000));
        CapturingListener listener = new CapturingListener();
        engine.addListener(listener);

        engine.start(config);
        assertTrue(listener.done.await(20, TimeUnit.SECONDS), "attack did not complete");
        assertNull(listener.error, "unexpected error: " + listener.error);

        assertEquals(2, listener.results.size(), "sniper fires one request per position");
        assertTrue(receivedQueries.contains("a=X&b=BBB"),
                "non-target position B must keep its original value; got " + receivedQueries);
        assertTrue(receivedQueries.contains("a=AAA&b=X"),
                "non-target position A must keep its original value; got " + receivedQueries);
    }

    // ── Regression tests for Batch 1 fixes ──

    @Test
    void poolIsShutDownAfterNormalCompletion() throws Exception {
        IntruderEngine.IntruderConfig config = sniperConfig(List.of("A", "B"));
        IntruderEngine engine = new IntruderEngine(new IronHttpClient(3000, 5000));
        CapturingListener listener = new CapturingListener();
        engine.addListener(listener);

        engine.start(config);
        assertTrue(listener.done.await(15, TimeUnit.SECONDS), "attack did not complete");

        // After normal completion the engine must not be "running" — the pool was shut down.
        // Give the coordinator thread a moment to finish its finally block.
        Thread.sleep(200);
        assertFalse(engine.isRunning(), "engine should not be running after completion");
    }

    @Test
    void concurrentStartIsRejectedAtomically() throws Exception {
        IntruderEngine.IntruderConfig config = sniperConfig(List.of("A", "B", "C", "D", "E"));
        config.setDelayMs(200); // slow enough that the attack is still running for the second call
        IntruderEngine engine = new IntruderEngine(new IronHttpClient(3000, 5000));
        CapturingListener listener = new CapturingListener();
        engine.addListener(listener);

        engine.start(config);
        // Immediately try a second start — must be rejected
        CapturingListener secondListener = new CapturingListener();
        engine.addListener(secondListener);
        engine.start(config);

        // The second start should have reported an error, not launched a duplicate pool
        assertTrue(secondListener.done.await(2, TimeUnit.SECONDS),
                "second start should report error immediately");
        assertEquals("Attack already in progress", secondListener.error);

        // Let the first attack finish cleanly
        assertTrue(listener.done.await(30, TimeUnit.SECONDS), "first attack did not complete");
    }
}

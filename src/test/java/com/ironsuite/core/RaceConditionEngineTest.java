package com.ironsuite.core;

import com.ironsuite.core.net.IronHttpClient;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for {@link RaceConditionEngine} against a loopback {@link HttpServer}.
 *
 * <p>The load-bearing new logic is the last-byte split: the request is written in two
 * pieces (everything, then the final byte after the gate). An off-by-one there either drops
 * the last byte — so a GET's terminating {@code \n} or a POST body's final octet never
 * arrives and the server hangs until the read timeout, surfacing as status 0 — or writes it
 * twice. The GET-returns-200 and POST-body-round-trips assertions below fail if that split
 * is wrong, which is the whole point of the rewrite.
 */
class RaceConditionEngineTest {

    private HttpServer server;
    private int port;
    private String baseUrl;
    private final AtomicInteger counter = new AtomicInteger();

    @BeforeEach
    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        counter.set(0);

        // Constant response: every hit is byte-identical, so there is no anomaly.
        server.createContext("/ok", exchange -> {
            byte[] body = "pong".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });

        // Reflects the request body, proving the final body byte was released and framed.
        server.createContext("/reflectbody", exchange -> {
            byte[] in = exchange.getRequestBody().readAllBytes();
            exchange.sendResponseHeaders(200, in.length == 0 ? -1 : in.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(in);
            }
        });

        // Distinct body per hit → every response hashes differently → anomaly.
        server.createContext("/vary", exchange -> {
            byte[] body = ("resp-" + counter.getAndIncrement()).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });

        server.start();
        port = server.getAddress().getPort();
        baseUrl = "http://127.0.0.1:" + port;
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    private HttpRequestResponse request(String method, String path, byte[] body) {
        HttpRequestResponse r = new HttpRequestResponse();
        r.setMethod(method);
        r.setHost("127.0.0.1");
        r.setPort(port);
        r.setPath(path);
        r.setUrl(baseUrl + path);
        if (body != null) r.setRequestBody(body);
        return r;
    }

    private static List<RaceConditionEngine.RaceResult> run(RaceConditionEngine engine,
                                                            HttpRequestResponse req, int n) {
        List<RaceConditionEngine.RaceResult> completed = new ArrayList<>();
        List<RaceConditionEngine.RaceResult> streamed = new CopyOnWriteArrayList<>();
        engine.execute(req, n, new RaceConditionEngine.RaceListener() {
            @Override
            public void onResult(RaceConditionEngine.RaceResult result) {
                streamed.add(result);
            }

            @Override
            public void onComplete(List<RaceConditionEngine.RaceResult> results) {
                completed.addAll(results);
            }
        });
        // onComplete must deliver one result per worker, ordered by index.
        assertEquals(n, completed.size());
        for (int i = 0; i < n; i++) {
            assertEquals(i, completed.get(i).requestIndex());
        }
        return completed;
    }

    // ── Real parallel sending + last-byte framing ──────────────────────

    @Test
    void firesAllRequestsAndCapturesRealResponses() {
        RaceConditionEngine engine = new RaceConditionEngine(new IronHttpClient(2000, 4000));

        List<RaceConditionEngine.RaceResult> results = run(engine, request("GET", "/ok", null), 8);

        // 200 for every worker proves the withheld final \n was released intact; a dropped
        // last byte would leave the server waiting for the end of the request and time out.
        for (RaceConditionEngine.RaceResult r : results) {
            assertEquals(200, r.statusCode(), "worker " + r.requestIndex() + " did not complete");
            assertEquals(4, r.responseLength(), "expected 'pong'");
            assertTrue(r.responseTimeMs() >= 0);
        }
    }

    @Test
    void postBodyRoundTripsProvingTheFinalBodyByteIsReleased() {
        RaceConditionEngine engine = new RaceConditionEngine(new IronHttpClient(2000, 4000));

        List<RaceConditionEngine.RaceResult> results =
                run(engine, request("POST", "/reflectbody", "RACE".getBytes(StandardCharsets.UTF_8)), 5);

        for (RaceConditionEngine.RaceResult r : results) {
            assertEquals(200, r.statusCode());
            // Server echoes the body it received; 4 bytes means the trailing 'E' arrived.
            assertEquals(4, r.responseLength(), "final body byte was dropped or the server hung");
        }
    }

    // ── Anomaly analysis ───────────────────────────────────────────────

    @Test
    void identicalResponsesReportNoAnomaly() {
        RaceConditionEngine engine = new RaceConditionEngine(new IronHttpClient(2000, 4000));

        List<RaceConditionEngine.RaceResult> results = run(engine, request("GET", "/ok", null), 6);
        Map<String, Object> analysis = RaceConditionEngine.analyzeResults(results);

        assertEquals(6, analysis.get("totalRequests"));
        assertEquals(1, analysis.get("uniqueResponses"));
        assertEquals(Boolean.FALSE, analysis.get("anomalyDetected"));
    }

    @Test
    void differingResponsesReportAnAnomaly() {
        RaceConditionEngine engine = new RaceConditionEngine(new IronHttpClient(2000, 4000));

        List<RaceConditionEngine.RaceResult> results = run(engine, request("GET", "/vary", null), 6);
        Map<String, Object> analysis = RaceConditionEngine.analyzeResults(results);

        // Each hit returns a distinct body, so all six hashes differ.
        assertEquals(6, analysis.get("uniqueResponses"));
        assertEquals(Boolean.TRUE, analysis.get("anomalyDetected"));
    }

    // ── Failure handling ───────────────────────────────────────────────

    @Test
    void transportFailuresBecomeErrorResultsWithoutDeadlocking() throws IOException {
        int deadPort;
        try (ServerSocket probe = new ServerSocket(0, 0, InetAddress.getByName("127.0.0.1"))) {
            deadPort = probe.getLocalPort();
        }
        RaceConditionEngine engine = new RaceConditionEngine(new IronHttpClient(1000, 1000));
        HttpRequestResponse req = new HttpRequestResponse();
        req.setMethod("GET");
        req.setHost("127.0.0.1");
        req.setPort(deadPort);
        req.setPath("/");
        req.setUrl("http://127.0.0.1:" + deadPort + "/");

        List<RaceConditionEngine.RaceResult> results = run(engine, req, 4);

        for (RaceConditionEngine.RaceResult r : results) {
            assertEquals(0, r.statusCode());
            assertEquals(-1, r.responseTimeMs());
            assertTrue(r.responseBodyHash().startsWith("error:"));
        }
    }

    @Test
    void nullListenerIsTolerated() {
        RaceConditionEngine engine = new RaceConditionEngine(new IronHttpClient(2000, 4000));
        assertDoesNotThrow(() -> engine.execute(request("GET", "/ok", null), 3, null));
    }

    // ── Input validation ───────────────────────────────────────────────

    @Test
    void invalidArgumentsAreRejected() {
        RaceConditionEngine engine = new RaceConditionEngine();
        assertThrows(IllegalArgumentException.class,
                () -> engine.execute(null, 4, null));
        assertThrows(IllegalArgumentException.class,
                () -> engine.execute(request("GET", "/ok", null), 0, null));
        assertThrows(IllegalArgumentException.class,
                () -> engine.execute(request("GET", "/ok", null), -1, null));
    }

    // ── analyzeResults: pure-function known-answer vectors ─────────────

    @Test
    void analyzeResultsComputesUniquesAverageAndAnomalyFlag() {
        List<RaceConditionEngine.RaceResult> results = List.of(
                new RaceConditionEngine.RaceResult(0, 200, 4, 10, "a"),
                new RaceConditionEngine.RaceResult(1, 200, 4, 12, "a"),
                new RaceConditionEngine.RaceResult(2, 500, 4, 8, "b"));

        Map<String, Object> analysis = RaceConditionEngine.analyzeResults(results);

        assertEquals(3, analysis.get("totalRequests"));
        assertEquals(2, analysis.get("uniqueResponses"));
        assertEquals(10L, analysis.get("avgResponseTime"));
        assertEquals(Boolean.TRUE, analysis.get("anomalyDetected"));
    }

    @Test
    void analyzeResultsHandlesAnEmptyList() {
        Map<String, Object> analysis = RaceConditionEngine.analyzeResults(List.of());

        assertEquals(0, analysis.get("totalRequests"));
        // avgResponseTime is a Long even when empty: the ternary in analyzeResults promotes
        // the 0 branch to long alongside totalTime/size, so assert 0L not 0.
        assertEquals(0L, analysis.get("avgResponseTime"));
        assertEquals(Boolean.FALSE, analysis.get("anomalyDetected"));
    }
}

package com.ironsuite.core;

import com.ironsuite.core.scanner.ScanCheckRegistry;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ProxySelector;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies the passive-scanning hook on the proxy: a request proxied to a real loopback origin
 * must hand the completed request/response pair to the registered handler, off the Netty event
 * loop, and — when the handler is {@link ScannerEngine#scanPassive} — the resulting passive
 * findings must reach the engine's listeners. This is the wiring the Scanner panel relies on for
 * "passive scanning runs automatically on proxy traffic".
 */
class ProxyServerPassiveScanTest {

    private HttpServer origin;
    private final ProxyServer proxy = ProxyServer.getInstance();

    @AfterEach
    void tearDown() {
        proxy.stop();
        proxy.setPassiveScanHandler(null);
        if (origin != null) origin.stop(0);
    }

    private int startOrigin(String path, String body) throws Exception {
        origin = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        origin.createContext(path, ex -> {
            byte[] b = body.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
            ex.sendResponseHeaders(200, b.length);
            try (OutputStream os = ex.getResponseBody()) { os.write(b); }
        });
        origin.start();
        return origin.getAddress().getPort();
    }

    private HttpResponse<String> proxyGet(int originPort, String path) throws Exception {
        HttpClient client = HttpClient.newBuilder()
                .proxy(ProxySelector.of(new InetSocketAddress("127.0.0.1", proxy.getBoundPort())))
                .build();
        return client.send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + originPort + path)).GET().build(),
                HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    @Test
    void completedPairIsDeliveredToTheHandlerOffTheEventLoop() throws Exception {
        int originPort = startOrigin("/data", "<html>hello-passive</html>");

        CountDownLatch delivered = new CountDownLatch(1);
        AtomicReference<String> handlerThread = new AtomicReference<>();
        AtomicReference<HttpRequestResponse> received = new AtomicReference<>();
        proxy.setPassiveScanHandler(rr -> {
            handlerThread.set(Thread.currentThread().getName());
            received.set(rr);
            delivered.countDown();
        });

        proxy.start(0);
        int bound = proxy.getBoundPort();
        assertTrue(bound > 0, "proxy must report its OS-assigned port");

        HttpResponse<String> resp = proxyGet(originPort, "/data");
        assertEquals(200, resp.statusCode(), "the client must still receive the origin response");

        assertTrue(delivered.await(10, TimeUnit.SECONDS), "handler was never invoked");
        assertTrue(handlerThread.get().startsWith("PassiveScan"),
                "dispatch must run on the proxy's passive-scan pool, not the event loop; thread was "
                        + handlerThread.get());

        HttpRequestResponse rr = received.get();
        assertEquals("http://127.0.0.1:" + originPort + "/data", rr.getUrl());
        assertEquals(200, rr.getStatusCode());
        assertEquals("<html>hello-passive</html>",
                new String(rr.getResponseBody(), StandardCharsets.UTF_8));
    }

    @Test
    void handlerMutationCannotCorruptTheResponseDeliveredToTheClient() throws Exception {
        int originPort = startOrigin("/data", "<html>hello-passive</html>");

        CountDownLatch delivered = new CountDownLatch(1);
        proxy.setPassiveScanHandler(rr -> {
            // Passive analysis may freely mutate what it was given.
            rr.setStatusCode(999);
            rr.setResponseBody("tampered".getBytes(StandardCharsets.UTF_8));
            rr.setResponseHeaders(null);
            delivered.countDown();
        });

        proxy.start(0);
        HttpResponse<String> resp = proxyGet(originPort, "/data");

        assertTrue(delivered.await(10, TimeUnit.SECONDS));
        assertEquals(200, resp.statusCode());
        assertEquals("<html>hello-passive</html>", resp.body());
    }

    @Test
    void proxiedTrafficReachesTheScannerEngineAsPassiveFindings() throws Exception {
        int originPort = startOrigin("/app", "<html><body>fine page</body></html>");

        ScannerEngine engine = new ScannerEngine(
                new com.ironsuite.core.net.IronHttpClient(),
                new ScanCheckRegistry(List.of()),
                url -> true);

        CountDownLatch firstIssue = new CountDownLatch(1);
        AtomicReference<String> issueUrl = new AtomicReference<>();
        engine.addListener(new ScannerEngine.ScannerListener() {
            @Override public void onIssueFound(ScannerEngine.ScanIssue issue) {
                issueUrl.set(issue.getUrl());
                firstIssue.countDown();
            }
            @Override public void onScanProgress(int checked, int total) { }
            @Override public void onScanComplete(List<ScannerEngine.ScanIssue> all) { }
        });

        // This is exactly what MainFrame registers.
        proxy.setPassiveScanHandler(engine::scanPassive);
        proxy.start(0);

        HttpResponse<String> resp = proxyGet(originPort, "/app");
        assertEquals(200, resp.statusCode());

        assertTrue(firstIssue.await(10, TimeUnit.SECONDS),
                "a 200 HTML page missing its security headers must raise at least one passive issue");
        assertEquals("http://127.0.0.1:" + originPort + "/app", issueUrl.get());
    }
}

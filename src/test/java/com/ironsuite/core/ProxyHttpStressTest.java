package com.ironsuite.core;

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
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Bounded local workload for the proxy's request/response lifecycle.
 * It deliberately uses only loopback traffic and does not exercise an external service.
 */
class ProxyHttpStressTest {

    private static final int REQUESTS = 10_000;
    private static final int BATCH_SIZE = 64;

    private final ProxyServer proxy = ProxyServer.getInstance();
    private HttpServer origin;
    private ExecutorService clientExecutor;
    private ExecutorService originExecutor;

    @AfterEach
    void tearDown() {
        proxy.stop();
        if (origin != null) origin.stop(0);
        if (clientExecutor != null) clientExecutor.shutdownNow();
        if (originExecutor != null) originExecutor.shutdownNow();
    }

    @Test
    void forwardsTenThousandLoopbackRequestsWithoutLoss() throws Exception {
        AtomicInteger originRequests = new AtomicInteger();
        originExecutor = Executors.newFixedThreadPool(32);
        origin = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 1024);
        origin.setExecutor(originExecutor);
        origin.createContext("/stress", exchange -> {
            originRequests.incrementAndGet();
            byte[] body = "ok".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream output = exchange.getResponseBody()) {
                output.write(body);
            }
        });
        origin.start();

        proxy.start(0);
        clientExecutor = Executors.newFixedThreadPool(64);
        HttpClient client = HttpClient.newBuilder()
                .executor(clientExecutor)
                .proxy(ProxySelector.of(new InetSocketAddress("127.0.0.1", proxy.getBoundPort())))
                .build();
        URI endpoint = URI.create("http://127.0.0.1:" + origin.getAddress().getPort() + "/stress");

        long start = System.nanoTime();
        int successful = 0;
        for (int offset = 0; offset < REQUESTS; offset += BATCH_SIZE) {
            List<CompletableFuture<HttpResponse<String>>> batch = new ArrayList<>(BATCH_SIZE);
            int limit = Math.min(REQUESTS, offset + BATCH_SIZE);
            for (int i = offset; i < limit; i++) {
                batch.add(client.sendAsync(
                        HttpRequest.newBuilder(endpoint).header("X-Stress-Request", Integer.toString(i)).GET().build(),
                        HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)));
            }
            CompletableFuture.allOf(batch.toArray(CompletableFuture[]::new)).join();
            for (CompletableFuture<HttpResponse<String>> response : batch) {
                HttpResponse<String> result = response.join();
                assertEquals(200, result.statusCode());
                assertEquals("ok", result.body());
                successful++;
            }
        }

        long elapsedMs = (System.nanoTime() - start) / 1_000_000;
        assertEquals(REQUESTS, successful);
        assertEquals(REQUESTS, originRequests.get(), "every stress request must reach the origin");
        System.out.printf("Proxy stress: %,d requests in %,d ms (%,.1f req/s)%n",
                successful, elapsedMs, elapsedMs == 0 ? successful : successful * 1000.0 / elapsedMs);
    }
}

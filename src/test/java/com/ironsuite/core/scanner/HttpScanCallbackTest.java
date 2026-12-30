package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.net.IronHttpClient;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for {@link HttpScanCallback} — the network bridge the scan checks call into. Runs against
 * a real loopback HTTP server on an ephemeral port, so it needs no network access. These tests
 * prove the three guarantees the callback layers on top of the raw sender: real sends when in
 * scope, hard scope gating, cancellation, and rate limiting.
 */
class HttpScanCallbackTest {

    private HttpServer server;
    private String baseUrl;
    private final AtomicInteger serverHits = new AtomicInteger();

    @BeforeEach
    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        // Reflects the query back so a test can prove the request actually reached the wire.
        server.createContext("/echo", exchange -> {
            serverHits.incrementAndGet();
            String q = exchange.getRequestURI().getRawQuery();
            byte[] body = ("query=" + (q == null ? "" : q)).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) { os.write(body); }
        });
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void tearDown() {
        if (server != null) server.stop(0);
    }

    private HttpRequestResponse get(String url) {
        HttpRequestResponse r = new HttpRequestResponse();
        r.setMethod("GET");
        r.setUrl(url);
        return r;
    }

    @Test
    void sendsRealRequestAndReturnsRealResponseWhenInScope() {
        HttpScanCallback cb = new HttpScanCallback(new IronHttpClient(), () -> false, url -> true, 0);

        HttpRequestResponse resp = cb.sendRequest(get(baseUrl + "/echo?id=1"));

        assertNotNull(resp);
        assertEquals(200, resp.getStatusCode());
        assertTrue(new String(resp.getResponseBody(), StandardCharsets.UTF_8).contains("id=1"),
                "the response should reflect the query that reached the server");
        assertEquals(1, cb.getRequestsSent());
        assertEquals(0, cb.getRequestsBlockedOutOfScope());
        assertEquals(1, serverHits.get());
    }

    @Test
    void abortedCallbackSendsNothingAndReturnsNull() {
        HttpScanCallback cb = new HttpScanCallback(new IronHttpClient(), () -> true, url -> true, 0);

        assertTrue(cb.isAborted());
        assertNull(cb.sendRequest(get(baseUrl + "/echo?id=1")));
        assertEquals(0, cb.getRequestsSent());
        assertEquals(0, serverHits.get(), "an aborted scan must not touch the network");
    }

    @Test
    void outOfScopeRequestIsBlockedAndCounted() {
        HttpScanCallback cb = new HttpScanCallback(new IronHttpClient(), () -> false, url -> false, 0);

        assertNull(cb.sendRequest(get(baseUrl + "/echo?id=1")));
        assertEquals(0, cb.getRequestsSent());
        assertEquals(1, cb.getRequestsBlockedOutOfScope());
        assertEquals(0, serverHits.get(), "an out-of-scope target must never be contacted");
    }

    @Test
    void scopePredicateIsConsultedPerUrl() {
        // Allow only URLs whose query names a parameter "allow"; block the rest.
        HttpScanCallback cb = new HttpScanCallback(new IronHttpClient(), () -> false,
                url -> url.contains("allow"), 0);

        assertNotNull(cb.sendRequest(get(baseUrl + "/echo?allow=1")));
        assertNull(cb.sendRequest(get(baseUrl + "/echo?deny=1")));
        assertEquals(1, cb.getRequestsSent());
        assertEquals(1, cb.getRequestsBlockedOutOfScope());
        assertEquals(1, serverHits.get());
    }

    @Test
    void nullRequestReturnsNullWithoutSending() {
        HttpScanCallback cb = new HttpScanCallback(new IronHttpClient(), () -> false, url -> true, 0);

        assertNull(cb.sendRequest(null));
        assertEquals(0, cb.getRequestsSent());
        assertEquals(0, serverHits.get());
    }

    @Test
    void rateLimitDelaysBeforeSends() {
        long rate = 150;
        HttpScanCallback cb = new HttpScanCallback(new IronHttpClient(), () -> false, url -> true, rate);

        long start = System.currentTimeMillis();
        cb.sendRequest(get(baseUrl + "/echo?id=1"));
        cb.sendRequest(get(baseUrl + "/echo?id=2"));
        long elapsed = System.currentTimeMillis() - start;

        assertTrue(elapsed >= rate,
                "throttled sends must wait at least one rate interval; elapsed=" + elapsed + "ms");
        assertEquals(2, cb.getRequestsSent());
        assertEquals(2, serverHits.get());
    }
}

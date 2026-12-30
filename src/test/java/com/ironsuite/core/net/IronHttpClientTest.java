package com.ironsuite.core.net;

import com.ironsuite.core.HttpRequestResponse;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for {@link IronHttpClient} against a real loopback HTTP server.
 * <p>
 * Everything runs on {@code 127.0.0.1} with an ephemeral port, so the suite needs no
 * network access and no fixed port. Only plaintext HTTP is exercised here; the TLS path
 * shares all of its framing/parsing code with the plaintext path, and standing up a
 * throwaway CA per test would be slow and belongs with the SSLContextManager tests.
 */
class IronHttpClientTest {

    private HttpServer server;
    private String baseUrl;
    private final List<String> requestLines = new CopyOnWriteArrayList<>();
    private final Map<String, String> lastHeaders = new ConcurrentHashMap<>();
    private final ConcurrentLinkedQueue<byte[]> requestBodies = new ConcurrentLinkedQueue<>();

    @BeforeEach
    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());

        // Echoes back a fixed body with Content-Length; HEAD-aware so the server sends no
        // body for HEAD (matching HTTP semantics) without a version-dependent write error.
        server.createContext("/hello", exchange -> {
            record(exchange);
            byte[] body = "Hello, world!".getBytes(StandardCharsets.UTF_8);
            boolean head = "HEAD".equalsIgnoreCase(exchange.getRequestMethod());
            exchange.sendResponseHeaders(200, head ? -1 : body.length);
            if (head) {
                exchange.close();
            } else {
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(body);
                }
            }
        });

        // Reflects the query string into the body, so tests can prove the payload reached
        // the wire from the *current URL* (the scanner contract).
        server.createContext("/echo", exchange -> {
            record(exchange);
            String query = exchange.getRequestURI().getRawQuery();
            byte[] body = ("query=" + (query == null ? "" : query)).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });

        // Reflects the request body back (for POST-body assertions).
        server.createContext("/reflectbody", exchange -> {
            record(exchange);
            byte[] in = exchange.getRequestBody().readAllBytes();
            requestBodies.add(in);
            exchange.sendResponseHeaders(200, in.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(in);
            }
        });

        // Chunked transfer-encoding (responseLength 0 => chunked in HttpServer).
        server.createContext("/chunked", exchange -> {
            record(exchange);
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write("chunk-one;".getBytes(StandardCharsets.UTF_8));
                os.flush();
                os.write("chunk-two".getBytes(StandardCharsets.UTF_8));
            }
        });

        // 204: must be treated as bodyless.
        server.createContext("/nocontent", exchange -> {
            record(exchange);
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        });

        // Slow endpoint, to exercise timing and read timeout.
        server.createContext("/slow", exchange -> {
            record(exchange);
            try {
                Thread.sleep(600);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            byte[] body = "late".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });

        server.start();
        int port = server.getAddress().getPort();
        baseUrl = "http://127.0.0.1:" + port;
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    private void record(HttpExchange exchange) {
        requestLines.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
        exchange.getRequestHeaders().forEach((k, v) -> {
            if (!v.isEmpty()) lastHeaders.put(k.toLowerCase(), v.get(0));
        });
    }

    // ── sendRaw: framing ──

    @Test
    void sendRawReadsFixedLengthBody() {
        IronHttpClient client = new IronHttpClient();
        byte[] req = ("GET /hello HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.UTF_8);

        HttpRequestResponse rr = client.sendRaw(req, "127.0.0.1", server.getAddress().getPort(), false);

        assertEquals(200, rr.getStatusCode());
        assertEquals("Hello, world!", new String(rr.getResponseBody(), StandardCharsets.UTF_8));
        assertTrue(rr.getDuration() >= 0);
    }

    @Test
    void sendRawDechunksAChunkedResponse() {
        IronHttpClient client = new IronHttpClient();
        byte[] req = ("GET /chunked HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.UTF_8);

        HttpRequestResponse rr = client.sendRaw(req, "127.0.0.1", server.getAddress().getPort(), false);

        assertEquals(200, rr.getStatusCode());
        // The two writes are reassembled into one contiguous body, chunk sizes stripped.
        assertEquals("chunk-one;chunk-two", new String(rr.getResponseBody(), StandardCharsets.UTF_8));
    }

    @Test
    void sendRawTreats204AsBodyless() {
        IronHttpClient client = new IronHttpClient();
        byte[] req = ("GET /nocontent HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.UTF_8);

        HttpRequestResponse rr = client.sendRaw(req, "127.0.0.1", server.getAddress().getPort(), false);

        assertEquals(204, rr.getStatusCode());
        assertEquals(0, rr.getResponseBody().length);
    }

    @Test
    void headResponseIsReadAsBodyless() {
        IronHttpClient client = new IronHttpClient();
        // /hello sends a 13-byte body for GET; a HEAD must be read as bodyless and must
        // not block waiting for a body that will never arrive.
        byte[] req = ("HEAD /hello HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.UTF_8);

        HttpRequestResponse rr = client.sendRaw(req, "127.0.0.1", server.getAddress().getPort(), false);

        assertEquals(200, rr.getStatusCode());
        assertEquals(0, rr.getResponseBody().length);
    }

    // ── send(HttpRequestResponse): URL rebuild ──

    @Test
    void sendRebuildsRequestFromCurrentUrlSoInjectedPayloadsReachTheWire() {
        IronHttpClient client = new IronHttpClient();
        HttpRequestResponse req = new HttpRequestResponse();
        req.setMethod("GET");
        // Simulate a scan check that rewrote the URL query to inject a payload.
        req.setUrl(baseUrl + "/echo?id=1%27%20OR%20%271%27=%271");

        HttpRequestResponse rr = client.send(req);

        assertEquals(200, rr.getStatusCode());
        String body = new String(rr.getResponseBody(), StandardCharsets.UTF_8);
        assertTrue(body.contains("id=1%27"), "server did not receive the injected query: " + body);
        // The absolute URL the caller set is preserved on the result.
        assertEquals(baseUrl + "/echo?id=1%27%20OR%20%271%27=%271", rr.getUrl());
    }

    @Test
    void sendTransmitsRawUnencodedPayloadInsteadOfDroppingIt() {
        // The active scan checks (e.g. SqliScanCheck.injectParam) rewrite the URL with a
        // RAW payload containing literal spaces and quotes, e.g. "1' AND SLEEP(1)--". A
        // strict URL parser would throw on the space and the payload would be silently
        // lost. The client must instead encode only the framing-breaking octets and put
        // the payload on the wire so it reaches the application.
        IronHttpClient client = new IronHttpClient();
        HttpRequestResponse req = new HttpRequestResponse();
        req.setMethod("GET");
        req.setUrl(baseUrl + "/echo?id=1' AND SLEEP(1)--");

        HttpRequestResponse rr = client.send(req);

        assertEquals(200, rr.getStatusCode(),
                "a raw-payload request must still produce a well-formed request line");
        String body = new String(rr.getResponseBody(), StandardCharsets.UTF_8);
        // Spaces are percent-encoded so framing survives; the quote and payload text reach
        // the server intact.
        assertTrue(body.contains("id=1'%20AND%20SLEEP(1)--"),
                "raw payload was not transmitted faithfully: " + body);
    }

    @Test
    void sendDoesNotDoubleEncodeAnAlreadyEncodedPayload() {
        IronHttpClient client = new IronHttpClient();
        HttpRequestResponse req = new HttpRequestResponse();
        req.setUrl(baseUrl + "/echo?q=%3Cscript%3E");

        HttpRequestResponse rr = client.send(req);

        assertEquals(200, rr.getStatusCode());
        String body = new String(rr.getResponseBody(), StandardCharsets.UTF_8);
        // '%' must be left alone: the payload stays %3Cscript%3E, not %253C...
        assertTrue(body.contains("q=%3Cscript%3E"), "already-encoded payload was corrupted: " + body);
    }

    @Test
    void sendPostIncludesBodyAndComputedContentLength() {
        IronHttpClient client = new IronHttpClient();
        HttpRequestResponse req = new HttpRequestResponse();
        req.setMethod("POST");
        req.setUrl(baseUrl + "/reflectbody");
        req.setRequestBody("user=admin&pass=secret".getBytes(StandardCharsets.UTF_8));

        HttpRequestResponse rr = client.send(req);

        assertEquals(200, rr.getStatusCode());
        assertEquals("user=admin&pass=secret",
                new String(rr.getResponseBody(), StandardCharsets.UTF_8));
        assertEquals("22", lastHeaders.get("content-length"));
    }

    @Test
    void sendMeasuresRoundTripDuration() {
        IronHttpClient client = new IronHttpClient();
        HttpRequestResponse req = new HttpRequestResponse();
        req.setUrl(baseUrl + "/slow");

        HttpRequestResponse rr = client.send(req);

        assertEquals(200, rr.getStatusCode());
        assertTrue(rr.getDuration() >= 500,
                "duration must reflect the ~600ms server delay for time-based checks, was "
                        + rr.getDuration());
    }

    // ── transport errors ──

    @Test
    void connectionRefusedBecomesStatusZeroNotAnException() {
        IronHttpClient client = new IronHttpClient(500, 500);
        HttpRequestResponse req = new HttpRequestResponse();
        // Port 1 is essentially always closed on loopback.
        req.setUrl("http://127.0.0.1:1/nope");

        HttpRequestResponse rr = assertDoesNotThrow(() -> client.send(req));
        assertNotNull(rr);
        assertEquals(0, rr.getStatusCode());
        assertNotNull(rr.getStatusReason());
        assertTrue(rr.getStatusReason().toLowerCase().contains("transport"),
                "reason should mark a transport error: " + rr.getStatusReason());
    }

    @Test
    void readTimeoutBecomesStatusZero() {
        // Read timeout well under the server's 600ms delay.
        IronHttpClient client = new IronHttpClient(1000, 150);
        HttpRequestResponse req = new HttpRequestResponse();
        req.setUrl(baseUrl + "/slow");

        HttpRequestResponse rr = client.send(req);
        assertEquals(0, rr.getStatusCode(), "a read timeout must surface as status 0");
    }

    @Test
    void nullRequestIsHandledGracefully() {
        IronHttpClient client = new IronHttpClient();
        HttpRequestResponse rr = client.send(null);
        assertNotNull(rr);
        assertEquals(0, rr.getStatusCode());
    }

    @Test
    void requestWithNoHostIsRejectedAsStatusZero() {
        IronHttpClient client = new IronHttpClient();
        HttpRequestResponse req = new HttpRequestResponse();
        req.setUrl("/relative/only");
        HttpRequestResponse rr = client.send(req);
        assertEquals(0, rr.getStatusCode());
    }

    // ── header normalisation ──

    @Test
    void sendRequestsIdentityEncodingAndConnectionClose() {
        IronHttpClient client = new IronHttpClient();
        HttpRequestResponse req = new HttpRequestResponse();
        req.setUrl(baseUrl + "/hello");

        client.send(req);

        assertEquals("identity", lastHeaders.get("accept-encoding"));
        assertEquals("close", lastHeaders.get("connection"));
    }
}

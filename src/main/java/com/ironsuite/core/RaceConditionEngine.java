package com.ironsuite.core;

import com.ironsuite.core.net.IronHttpClient;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/**
 * Race condition testing engine.
 *
 * <p>Fires N copies of one request so their final bytes land on the target as close to
 * simultaneously as possible — the standard HTTP/1.1 "last-byte synchronisation" (a.k.a.
 * single-packet-style) technique. Each worker opens its connection, completes the TLS
 * handshake, and sends the whole request <em>except its last byte</em> before waiting at a
 * gate; when every worker is parked, the gate opens and all of them release that final byte
 * together. This front-loads connection setup and request transmission — the parts whose
 * jitter would otherwise dwarf a sub-millisecond target — so the server begins processing
 * all N requests within a very tight window. Simply spawning N threads that each
 * connect-then-send after a gate (the previous behaviour) does not synchronise anything: the
 * per-connection handshake jitter alone is orders of magnitude larger than the race window.
 *
 * <p>Sockets are opened through the shared {@link IronHttpClient} so the upstream TLS policy
 * (validate by default) is enforced here too. Blocking; never call {@link #execute} on the
 * Swing EDT.
 */
public class RaceConditionEngine {

    public record RaceResult(int requestIndex, int statusCode, int responseLength,
                             long responseTimeMs, String responseBodyHash) {}

    public interface RaceListener {
        void onResult(RaceResult result);
        void onComplete(List<RaceResult> results);
    }

    private final IronHttpClient client;

    public RaceConditionEngine() {
        this(new IronHttpClient());
    }

    /** @param client transport whose socket policy/timeouts are used; {@code null} → default */
    public RaceConditionEngine(IronHttpClient client) {
        this.client = client != null ? client : new IronHttpClient();
    }

    /**
     * Execute {@code concurrency} copies of {@code request} with last-byte synchronisation.
     *
     * @param listener progress callbacks, may be {@code null}
     * @throws IllegalArgumentException if the request is null or concurrency is not positive
     */
    public void execute(HttpRequestResponse request, int concurrency, RaceListener listener) {
        if (request == null) {
            throw new IllegalArgumentException("request must not be null");
        }
        if (concurrency <= 0) {
            throw new IllegalArgumentException("concurrency must be positive, was " + concurrency);
        }

        String url = request.getUrl() == null ? "" : request.getUrl().trim();
        boolean https = url.regionMatches(true, 0, "https://", 0, 8) || request.getPort() == 443;
        int port = request.getPort() > 0 ? request.getPort() : (https ? 443 : 80);
        String host = request.getHost();
        // Identical for every worker, so build it once.
        final byte[] wire = buildWire(request, host);

        ExecutorService executor = Executors.newFixedThreadPool(concurrency);
        CountDownLatch ready = new CountDownLatch(concurrency);
        CountDownLatch go = new CountDownLatch(1);
        List<RaceResult> results = Collections.synchronizedList(new ArrayList<>());

        for (int i = 0; i < concurrency; i++) {
            final int idx = i;
            executor.submit(() -> {
                Socket socket = null;
                boolean atGate = false;
                try {
                    socket = client.openSocket(host, port, https);
                    OutputStream out = socket.getOutputStream();
                    InputStream in = socket.getInputStream();

                    // Everything but the final byte goes now; the server cannot complete the
                    // request until that byte arrives, so it blocks here until the gate opens.
                    out.write(wire, 0, wire.length - 1);
                    out.flush();

                    ready.countDown();
                    atGate = true;
                    go.await();

                    long start = System.currentTimeMillis();
                    out.write(wire[wire.length - 1] & 0xFF);
                    out.flush();
                    byte[] responseBytes = in.readAllBytes();
                    long elapsed = System.currentTimeMillis() - start;

                    HttpRequestResponse resp = new HttpRequestResponse(wire, responseBytes);
                    byte[] body = resp.getResponseBody() != null ? resp.getResponseBody() : new byte[0];
                    RaceResult result = new RaceResult(idx, resp.getStatusCode(), body.length,
                            elapsed, Integer.toHexString(Arrays.hashCode(body)));
                    results.add(result);
                    if (listener != null) listener.onResult(result);
                } catch (Exception e) {
                    // Release the gate if we failed before reaching it, so the run can't deadlock.
                    if (!atGate) ready.countDown();
                    results.add(new RaceResult(idx, 0, 0, -1, "error: " + e.getMessage()));
                } finally {
                    closeQuietly(socket);
                }
            });
        }

        try {
            // Timeout is a backstop: a worker dying on an Error (not Exception) would never
            // count down, and we must not block the caller forever.
            ready.await(20, TimeUnit.SECONDS);
            go.countDown();
            executor.shutdown();
            executor.awaitTermination(60, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            executor.shutdownNow();
        }

        if (listener != null) {
            results.sort(Comparator.comparingInt(RaceResult::requestIndex));
            listener.onComplete(results);
        }
    }

    /**
     * Builds the exact request bytes. The path is taken verbatim (not percent-encoded like
     * {@link IronHttpClient#send}) because a race replays a request the operator already
     * crafted rather than injecting a payload. {@code Connection: close} is forced so the
     * response read ends at EOF instead of blocking on a kept-alive socket; the caller's own
     * {@code Content-Length}/{@code Connection}/{@code Transfer-Encoding} are dropped in
     * favour of framing we control. ISO-8859-1 keeps the header bytes one-to-one.
     */
    private static byte[] buildWire(HttpRequestResponse request, String host) {
        String method = request.getMethod() != null ? request.getMethod() : "GET";
        String path = request.getPath() != null && !request.getPath().isEmpty()
                ? request.getPath() : "/";
        byte[] body = request.getRequestBody() != null ? request.getRequestBody() : new byte[0];

        StringBuilder sb = new StringBuilder();
        sb.append(method).append(' ').append(path).append(" HTTP/1.1\r\n");
        sb.append("Host: ").append(host != null ? host : "").append("\r\n");
        Map<String, List<String>> headers = request.getRequestHeaders();
        if (headers != null) {
            for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                String name = e.getKey();
                if (name == null) continue;
                String lower = name.toLowerCase(Locale.ROOT);
                if (lower.equals("host") || lower.equals("content-length")
                        || lower.equals("connection") || lower.equals("transfer-encoding")) {
                    continue;
                }
                if (e.getValue() == null) continue;
                for (String v : e.getValue()) {
                    if (v != null) sb.append(name).append(": ").append(v).append("\r\n");
                }
            }
        }
        if (body.length > 0) {
            sb.append("Content-Length: ").append(body.length).append("\r\n");
        }
        sb.append("Connection: close\r\n\r\n");

        byte[] head = sb.toString().getBytes(StandardCharsets.ISO_8859_1);
        byte[] wire = new byte[head.length + body.length];
        System.arraycopy(head, 0, wire, 0, head.length);
        System.arraycopy(body, 0, wire, head.length, body.length);
        return wire;
    }

    private static void closeQuietly(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignored) {
                // best effort
            }
        }
    }

    /**
     * Analyze results for anomalies (differing status codes, body lengths).
     */
    public static Map<String, Object> analyzeResults(List<RaceResult> results) {
        Map<String, Object> analysis = new LinkedHashMap<>();
        Set<Integer> uniqueStatuses = new TreeSet<>();
        Set<String> uniqueHashes = new HashSet<>();
        long totalTime = 0;

        for (RaceResult r : results) {
            uniqueStatuses.add(r.statusCode());
            uniqueHashes.add(r.responseBodyHash());
            totalTime += r.responseTimeMs();
        }

        analysis.put("totalRequests", results.size());
        analysis.put("uniqueStatuses", uniqueStatuses);
        analysis.put("uniqueResponses", uniqueHashes.size());
        analysis.put("avgResponseTime", results.isEmpty() ? 0 : totalTime / results.size());
        analysis.put("anomalyDetected", uniqueStatuses.size() > 1 || uniqueHashes.size() > 1);
        return analysis;
    }
}

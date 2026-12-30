package com.ironsuite.core.smuggling;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.net.IronHttpClient;

import java.nio.charset.StandardCharsets;
import java.util.logging.Logger;

/**
 * HTTP Request Smuggling testing engine.
 *
 * <p>Sends CL.TE, TE.CL and TE.TE desync probes and detects a vulnerable target by
 * <em>differential timing</em>: a well-formed control request establishes a per-target
 * baseline round-trip, then an ambiguously-framed probe is sent. On a vulnerable
 * front-end/back-end pair the back-end blocks waiting for body bytes that never arrive,
 * so the probe's round-trip runs far past the baseline (up to the read timeout). Comparing
 * the probe against the target's <em>own</em> baseline — rather than an absolute wall-clock
 * threshold — keeps the signal reliable on slow servers and avoids the false positives the
 * previous fixed {@code elapsed > 5000ms} check produced.
 *
 * <p>All socket I/O is delegated to the shared {@link IronHttpClient#sendRaw(byte[],
 * String, int, boolean) raw sender}, which (a) always closes the socket in a
 * {@code finally} block, (b) reads the <em>complete</em> framed response instead of a
 * single fixed-size read, and (c) performs TLS through the Track&nbsp;A
 * {@link com.ironsuite.core.SSLContextManager} upstream context (validating by default,
 * insecure only on explicit opt-in). This engine therefore no longer opens raw sockets of
 * its own — the socket leak and truncated-read defects in the former {@code sendRaw} are
 * gone by construction.
 */
public class SmugglingEngine {

    private static final Logger LOG = Logger.getLogger(SmugglingEngine.class.getName());

    /** Connect timeout for probe connections. */
    private static final int DEFAULT_CONNECT_TIMEOUT_MS = 10_000;
    /**
     * Read timeout for probe connections. A desync makes the back-end block until this
     * fires, so it doubles as the maximum time a single probe can take.
     */
    private static final int DEFAULT_PROBE_READ_TIMEOUT_MS = 8_000;
    /**
     * A probe is only flagged as a desync when it runs at least this many ms longer than
     * the control baseline. Comfortably above normal jitter, comfortably below the read
     * timeout, so a genuinely blocked back-end is unambiguous.
     */
    private static final long DEFAULT_DESYNC_MIN_DELTA_MS = 4_000L;

    private final IronHttpClient client;
    private final long desyncMinDeltaMs;

    /** Production configuration: a dedicated client with a bounded probe read timeout. */
    public SmugglingEngine() {
        this(new IronHttpClient(DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_PROBE_READ_TIMEOUT_MS),
                DEFAULT_DESYNC_MIN_DELTA_MS);
    }

    /**
     * Injectable configuration (used by tests to shorten the read timeout and delta so the
     * differential can be exercised quickly).
     *
     * @param client           the raw sender to send probes through; {@code null} falls back to a default client
     * @param desyncMinDeltaMs how far past the baseline a probe must run to be flagged (clamped to &ge; 0)
     */
    public SmugglingEngine(IronHttpClient client, long desyncMinDeltaMs) {
        this.client = client != null
                ? client
                : new IronHttpClient(DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_PROBE_READ_TIMEOUT_MS);
        this.desyncMinDeltaMs = Math.max(0L, desyncMinDeltaMs);
    }

    public long getDesyncMinDeltaMs() {
        return desyncMinDeltaMs;
    }

    public record SmugglingResult(boolean vulnerable, String type, long timingMs,
                                   String rawRequest, String evidence) {}

    /**
     * Tests for CL.TE smuggling (front-end honours {@code Content-Length}, back-end honours
     * {@code Transfer-Encoding}). The probe's {@code Content-Length} covers only the first
     * chunk marker, so a back-end that switches to chunked parsing blocks waiting for a
     * terminating chunk that the front-end never forwards.
     */
    public SmugglingResult testClTe(String host, int port, String path, boolean ssl) {
        HttpRequestResponse baseline = sendProbe(host, port, ssl, baselineRequest(host, path));
        String probe = "POST " + path + " HTTP/1.1\r\n" +
                "Host: " + host + "\r\n" +
                "Content-Type: application/x-www-form-urlencoded\r\n" +
                "Content-Length: 4\r\n" +
                "Transfer-Encoding: chunked\r\n" +
                "\r\n" +
                "1\r\nA\r\nX\r\n";
        return evaluate("CL.TE", host, port, ssl, baseline, probe);
    }

    /**
     * Tests for TE.CL smuggling (front-end honours {@code Transfer-Encoding}, back-end
     * honours {@code Content-Length}). The chunked body terminates cleanly for the
     * front-end, but the declared {@code Content-Length} leaves the back-end waiting for one
     * more byte that never arrives.
     */
    public SmugglingResult testTeCl(String host, int port, String path, boolean ssl) {
        HttpRequestResponse baseline = sendProbe(host, port, ssl, baselineRequest(host, path));
        String probe = "POST " + path + " HTTP/1.1\r\n" +
                "Host: " + host + "\r\n" +
                "Content-Type: application/x-www-form-urlencoded\r\n" +
                "Content-Length: 6\r\n" +
                "Transfer-Encoding: chunked\r\n" +
                "\r\n" +
                "0\r\n\r\nX";
        return evaluate("TE.CL", host, port, ssl, baseline, probe);
    }

    /**
     * Tests for TE.TE smuggling: both servers understand {@code Transfer-Encoding} but one
     * can be tricked into ignoring it by an obfuscated header, degrading the pair to a CL.TE
     * (or TE.CL) desync. Each obfuscation variant is compared against a single shared
     * baseline; the first variant that produces a desync delay is reported.
     */
    public SmugglingResult testTeTe(String host, int port, String path, boolean ssl) {
        String[] obfuscations = {
                "Transfer-Encoding: xchunked",
                "Transfer-Encoding : chunked",
                "Transfer-Encoding: chunked\r\nTransfer-encoding: x",
                "Transfer-Encoding:\tchunked",
                "Transfer-Encoding: \nchunked",
                " Transfer-Encoding: chunked",
                "X: X\r\nTransfer-Encoding: chunked",
        };

        HttpRequestResponse baseline = sendProbe(host, port, ssl, baselineRequest(host, path));
        SmugglingResult lastNegative = null;
        for (String teHeader : obfuscations) {
            String probe = "POST " + path + " HTTP/1.1\r\n" +
                    "Host: " + host + "\r\n" +
                    "Content-Type: application/x-www-form-urlencoded\r\n" +
                    "Content-Length: 4\r\n" +
                    teHeader + "\r\n" +
                    "\r\n" +
                    "1\r\nA\r\nX\r\n";
            String variant = teHeader.replace("\r\n", "\\r\\n").replace("\t", "\\t").replace("\n", "\\n");
            SmugglingResult r = evaluate("TE.TE (" + variant + ")", host, port, ssl, baseline, probe);
            if (r.vulnerable()) {
                return r;
            }
            lastNegative = r;
        }
        long baseMs = baseline.getDuration();
        String detail = baseline.getStatusCode() == 0
                ? "control request failed (" + baseline.getStatusReason() + "), so no reliable baseline could be established"
                : "no obfuscation variant delayed beyond the " + baseMs + "ms baseline + " + desyncMinDeltaMs + "ms threshold";
        return new SmugglingResult(false, "TE.TE", lastNegative == null ? 0 : lastNegative.timingMs(), "",
                "No TE.TE desync across " + obfuscations.length + " obfuscation variants: " + detail + ".");
    }

    // ────────────────────────────── internals ──────────────────────────────

    /** A well-formed, unambiguous control request used to measure the target's baseline latency. */
    private static String baselineRequest(String host, String path) {
        return "POST " + path + " HTTP/1.1\r\n" +
                "Host: " + host + "\r\n" +
                "Content-Type: application/x-www-form-urlencoded\r\n" +
                "Content-Length: 0\r\n" +
                "Connection: close\r\n" +
                "\r\n";
    }

    /**
     * Sends one raw probe through the shared client and returns the exchange. Never returns
     * {@code null}: a transport failure (including a read timeout, which is itself the desync
     * signal) comes back as a status-0 response whose duration is the elapsed round-trip.
     */
    private HttpRequestResponse sendProbe(String host, int port, boolean ssl, String rawRequest) {
        return client.sendRaw(rawRequest.getBytes(StandardCharsets.ISO_8859_1), host, port, ssl);
    }

    /**
     * Compares a probe against the control baseline and renders a {@link SmugglingResult}.
     * The probe is flagged only when a real baseline was obtained <em>and</em> the probe ran
     * at least {@link #desyncMinDeltaMs} beyond it. The probe's own status/timeout is folded
     * into the evidence string, so the response is examined rather than discarded.
     */
    private SmugglingResult evaluate(String type, String host, int port, boolean ssl,
                                     HttpRequestResponse baseline, String probeReq) {
        HttpRequestResponse probe = sendProbe(host, port, ssl, probeReq);
        long baseMs = baseline.getDuration();
        long probeMs = probe.getDuration();
        long delta = probeMs - baseMs;
        boolean baselineOk = baseline.getStatusCode() != 0; // a status-0 baseline means the control never completed
        boolean vulnerable = baselineOk && delta >= desyncMinDeltaMs;

        String evidence;
        if (!baselineOk) {
            evidence = "Could not establish a timing baseline; the control request failed ("
                    + baseline.getStatusReason() + "), so no reliable " + type + " desync signal is available.";
        } else if (vulnerable) {
            String probeOutcome = probe.getStatusCode() == 0
                    ? "the probe timed out (" + probe.getStatusReason() + ")"
                    : "the probe returned HTTP " + probe.getStatusCode();
            evidence = "Probe ran " + delta + "ms beyond the " + baseMs + "ms control baseline (probe "
                    + probeMs + "ms; " + probeOutcome + "), indicating a " + type
                    + " desync in which the back-end blocks waiting for body bytes the front-end never forwards.";
            LOG.warning("Possible " + type + " request smuggling at " + host + ":" + port
                    + " (probe +" + delta + "ms over baseline)");
        } else {
            evidence = "No " + type + " desync: probe " + probeMs + "ms vs baseline " + baseMs
                    + "ms (delta " + delta + "ms is below the " + desyncMinDeltaMs + "ms threshold).";
        }
        return new SmugglingResult(vulnerable, type, probeMs, probeReq, evidence);
    }
}

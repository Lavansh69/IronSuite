package com.ironsuite.core.smuggling;

import com.ironsuite.core.net.IronHttpClient;
import com.ironsuite.core.smuggling.SmugglingEngine.SmugglingResult;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.ToLongFunction;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for {@link SmugglingEngine} — the CL.TE / TE.CL / TE.TE desync detector.
 *
 * <p>The engine detects a vulnerable target by differential timing: a well-formed control
 * request establishes a baseline, then an ambiguously-framed probe is sent and flagged only
 * if it runs materially longer than that baseline. To exercise this deterministically these
 * tests use a small raw TCP server ({@link RawPeer}) rather than a real HTTP server: the
 * smuggling probes carry intentionally malformed chunked framing that a compliant HTTP
 * parser would reject before any handler ran, so we need byte-level control over the peer.
 * The peer answers the control request instantly and, per test, delays or hangs on requests
 * that carry the smuggling framing — mimicking a back-end that blocks waiting for body bytes
 * the front-end never forwards.
 */
class SmugglingEngineTest {

    @Test
    void clTeDesyncIsDetectedByDifferentialTiming() throws Exception {
        // Vulnerable: any request that declares Transfer-Encoding blocks for 1.5s; the
        // Content-Length:0 control returns instantly.
        try (RawPeer peer = new RawPeer(req -> req.contains("Transfer-Encoding") ? 1_500L : 0L)) {
            SmugglingEngine engine = new SmugglingEngine(new IronHttpClient(2_000, 3_000), 600L);

            SmugglingResult r = engine.testClTe("127.0.0.1", peer.port(), "/", false);

            assertTrue(r.vulnerable(), "a probe delayed well past the baseline must be flagged; evidence=" + r.evidence());
            assertEquals("CL.TE", r.type());
            assertTrue(r.timingMs() >= 1_500L, "probe timing should reflect the injected delay; was " + r.timingMs());
            assertTrue(r.evidence().contains("baseline"), "evidence should explain the differential: " + r.evidence());
            assertTrue(peer.connections.get() >= 2, "engine should send a control request and at least one probe");
        }
    }

    @Test
    void teClDesyncIsDetectedByDifferentialTiming() throws Exception {
        try (RawPeer peer = new RawPeer(req -> req.contains("Transfer-Encoding") ? 1_500L : 0L)) {
            SmugglingEngine engine = new SmugglingEngine(new IronHttpClient(2_000, 3_000), 600L);

            SmugglingResult r = engine.testTeCl("127.0.0.1", peer.port(), "/", false);

            assertTrue(r.vulnerable(), "evidence=" + r.evidence());
            assertEquals("TE.CL", r.type());
        }
    }

    @Test
    void aFastRespondingTargetIsNotFlagged() throws Exception {
        // Never delays: every request (control and probe) returns immediately.
        try (RawPeer peer = new RawPeer(req -> 0L)) {
            SmugglingEngine engine = new SmugglingEngine(new IronHttpClient(2_000, 3_000), 600L);

            SmugglingResult clte = engine.testClTe("127.0.0.1", peer.port(), "/", false);
            SmugglingResult tecl = engine.testTeCl("127.0.0.1", peer.port(), "/", false);

            assertFalse(clte.vulnerable(), "a consistently fast target must not be flagged; evidence=" + clte.evidence());
            assertFalse(tecl.vulnerable(), "evidence=" + tecl.evidence());
            assertTrue(clte.evidence().startsWith("No CL.TE desync"), clte.evidence());
        }
    }

    @Test
    void teTeReportsTheObfuscationVariantThatTriggers() throws Exception {
        // Only the tab-obfuscated Transfer-Encoding header trips the (simulated) back-end.
        try (RawPeer peer = new RawPeer(req -> req.contains("Transfer-Encoding:\tchunked") ? 1_500L : 0L)) {
            SmugglingEngine engine = new SmugglingEngine(new IronHttpClient(2_000, 3_000), 600L);

            SmugglingResult r = engine.testTeTe("127.0.0.1", peer.port(), "/", false);

            assertTrue(r.vulnerable(), "the engine should try obfuscations until one desyncs; evidence=" + r.evidence());
            assertTrue(r.type().startsWith("TE.TE"), "type should identify the desync class: " + r.type());
            assertTrue(r.type().contains("chunked"), "type should name the triggering variant: " + r.type());
        }
    }

    @Test
    void teTeWithNoTriggeringVariantIsNotFlagged() throws Exception {
        try (RawPeer peer = new RawPeer(req -> 0L)) {
            SmugglingEngine engine = new SmugglingEngine(new IronHttpClient(2_000, 3_000), 600L);

            SmugglingResult r = engine.testTeTe("127.0.0.1", peer.port(), "/", false);

            assertFalse(r.vulnerable(), "evidence=" + r.evidence());
            assertEquals("TE.TE", r.type());
            assertTrue(r.evidence().contains("obfuscation variants"), r.evidence());
        }
    }

    @Test
    void aProbeThatTimesOutIsTreatedAsADesync() throws Exception {
        // The probe never gets a reply (the peer hangs), so the client hits its read timeout;
        // a status-0 timeout that dwarfs the baseline is itself the desync signal.
        try (RawPeer peer = new RawPeer(req -> req.contains("Transfer-Encoding") ? RawPeer.HANG : 0L)) {
            SmugglingEngine engine = new SmugglingEngine(new IronHttpClient(2_000, 1_000), 600L);

            SmugglingResult r = engine.testClTe("127.0.0.1", peer.port(), "/", false);

            assertTrue(r.vulnerable(), "a probe that times out well past the baseline must be flagged; evidence=" + r.evidence());
            assertTrue(r.evidence().contains("timed out"), "evidence should note the timeout: " + r.evidence());
        }
    }

    @Test
    void aFailedBaselineIsReportedNotFlagged() throws Exception {
        // Nothing is listening on this port, so the control request fails and no reliable
        // baseline exists; the engine must decline to flag rather than divide by nothing.
        int deadPort = reserveClosedPort();
        SmugglingEngine engine = new SmugglingEngine(new IronHttpClient(700, 700), 600L);

        SmugglingResult r = engine.testClTe("127.0.0.1", deadPort, "/", false);

        assertFalse(r.vulnerable(), "an unreachable target cannot be judged vulnerable; evidence=" + r.evidence());
        assertTrue(r.evidence().contains("baseline"), "evidence should explain the missing baseline: " + r.evidence());
    }

    /** Binds then immediately releases an ephemeral port so it is (almost certainly) closed. */
    private static int reserveClosedPort() throws IOException {
        try (ServerSocket s = new ServerSocket()) {
            s.bind(new InetSocketAddress("127.0.0.1", 0));
            return s.getLocalPort();
        }
    }

    /**
     * A minimal raw TCP peer. For each connection it reads the request bytes, asks the
     * supplied classifier how long to wait ({@code 0} = reply now, {@code >0} = sleep that
     * many ms then reply, {@link #HANG} = never reply), then (unless hanging) writes a tiny
     * fixed HTTP/1.1 200 response and closes. Runs on an ephemeral loopback port.
     */
    private static final class RawPeer implements AutoCloseable {
        static final long HANG = -1L;

        private final ServerSocket serverSocket;
        private final Thread acceptThread;
        private final ToLongFunction<String> classifier;
        private volatile boolean running = true;
        final AtomicInteger connections = new AtomicInteger();

        RawPeer(ToLongFunction<String> classifier) throws IOException {
            this.classifier = classifier;
            this.serverSocket = new ServerSocket();
            this.serverSocket.bind(new InetSocketAddress("127.0.0.1", 0));
            this.acceptThread = new Thread(this::acceptLoop, "smuggling-raw-peer");
            this.acceptThread.setDaemon(true);
            this.acceptThread.start();
        }

        int port() {
            return serverSocket.getLocalPort();
        }

        private void acceptLoop() {
            while (running) {
                try {
                    Socket client = serverSocket.accept();
                    Thread worker = new Thread(() -> handle(client));
                    worker.setDaemon(true);
                    worker.start();
                } catch (IOException e) {
                    return; // socket closed on teardown
                }
            }
        }

        private void handle(Socket socket) {
            connections.incrementAndGet();
            try (socket) {
                socket.setSoTimeout(2_000);
                String request = readRequest(socket.getInputStream());
                long action = classifier.applyAsLong(request);
                if (action == HANG) {
                    // Hold the connection open past any sane client read timeout, then drop it.
                    Thread.sleep(3_000);
                    return;
                }
                if (action > 0) {
                    Thread.sleep(action);
                }
                OutputStream out = socket.getOutputStream();
                out.write(("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                        .getBytes(StandardCharsets.ISO_8859_1));
                out.flush();
            } catch (IOException | InterruptedException ignore) {
                // best-effort test peer
            }
        }

        /** Reads whatever the client sent. One read suffices for these small loopback requests. */
        private static String readRequest(InputStream in) throws IOException {
            byte[] buf = new byte[8192];
            try {
                int r = in.read(buf);
                return r > 0 ? new String(buf, 0, r, StandardCharsets.ISO_8859_1) : "";
            } catch (SocketTimeoutException e) {
                return "";
            }
        }

        @Override
        public void close() {
            running = false;
            try {
                serverSocket.close();
            } catch (IOException ignore) {
                // ignore
            }
        }
    }
}

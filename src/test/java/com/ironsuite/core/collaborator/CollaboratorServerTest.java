package com.ironsuite.core.collaborator;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.collaborator.CollaboratorServer.CollaboratorListener;
import com.ironsuite.core.collaborator.CollaboratorServer.InteractionRecord;
import com.ironsuite.core.collaborator.CollaboratorServer.InteractionType;
import com.ironsuite.core.net.IronHttpClient;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for the {@link CollaboratorServer} OOB HTTP receiver and {@link CollaboratorPayloadGenerator}.
 *
 * <p>{@code CollaboratorServer} is a process-wide singleton, so each test defensively stops and
 * clears it before starting on an ephemeral port ({@code 0}) — which also exercises the bound-port
 * fix: a real request is driven through the loopback via {@link IronHttpClient#sendRaw} carrying a
 * {@code Host} header for a registered subdomain, and the recorded {@link InteractionRecord} must
 * come back correlated to that payload id. That end-to-end path (generate → register → receive →
 * correlate) is the whole point of the collaborator subsystem.
 */
class CollaboratorServerTest {

    private static final String DOMAIN = "collab.test";

    private final IronHttpClient client = new IronHttpClient(2000, 4000);
    private CollaboratorServer server;
    private int port;
    private CollaboratorListener listener;

    @BeforeEach
    void setUp() throws Exception {
        server = CollaboratorServer.getInstance();
        server.stop();               // ensure a prior test/class left it stopped
        server.clearInteractions();
        server.start(0, DOMAIN);     // ephemeral port
        port = server.getPort();
    }

    @AfterEach
    void tearDown() {
        if (listener != null) {
            server.removeListener(listener);
            listener = null;
        }
        server.stop();
        server.clearInteractions();
    }

    /** GET / with Host: <sub>.collab.test, connecting to the loopback the server actually bound. */
    private static byte[] httpGet(String hostHeader, String path) {
        return ("GET " + path + " HTTP/1.1\r\nHost: " + hostHeader + "\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII);
    }

    private InteractionRecord awaitBySubdomain(String subdomain, long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            for (InteractionRecord r : server.getInteractions()) {
                if (subdomain.equals(r.subdomain())) return r;
            }
            Thread.sleep(20);
        }
        return null;
    }

    // ── Receiver + correlation + listeners ─────────────────────────────

    @Test
    void httpInteractionIsRecordedCorrelatedAndDeliveredToListeners() throws Exception {
        String sub = server.generateSubdomain();       // registered for correlation
        CopyOnWriteArrayList<InteractionRecord> delivered = new CopyOnWriteArrayList<>();
        listener = delivered::add;
        server.addListener(listener);

        HttpRequestResponse resp = client.sendRaw(
                httpGet(sub + "." + DOMAIN, "/probe"), "127.0.0.1", port, false);

        assertEquals(200, resp.getStatusCode());
        assertTrue(new String(resp.getResponseBody(), StandardCharsets.UTF_8)
                .contains("IronSuite Collaborator OK"));

        InteractionRecord rec = awaitBySubdomain(sub, 2000);
        assertNotNull(rec, "interaction was not recorded");
        assertEquals(InteractionType.HTTP, rec.type());
        assertEquals(sub, rec.correlatedPayloadId(), "registered subdomain must correlate");
        assertNotNull(rec.sourceIp());
        assertEquals(1, server.getInteractionsBySubdomain(sub).size());
        assertTrue(delivered.stream().anyMatch(r -> sub.equals(r.subdomain())),
                "listener was not notified");
    }

    // ── Payload generator ──────────────────────────────────────────────

    @Test
    void generatedSsrfPayloadCorrelatesEndToEnd() throws Exception {
        CollaboratorPayloadGenerator gen = new CollaboratorPayloadGenerator(server);

        String url = gen.generateSsrfPayload();               // http://<uuid>.collab.test:<port>/ssrf
        String uuid = url.substring("http://".length(), url.indexOf('.'));
        assertEquals("http://" + uuid + "." + DOMAIN + ":" + port + "/ssrf", url);
        assertEquals("SSRF", gen.getPayloadType(uuid));

        // Registration on the server means an inbound hit for that subdomain correlates back.
        client.sendRaw(httpGet(uuid + "." + DOMAIN, "/ssrf"), "127.0.0.1", port, false);
        InteractionRecord rec = awaitBySubdomain(uuid, 2000);
        assertNotNull(rec);
        assertEquals(uuid, rec.correlatedPayloadId());
    }

    @Test
    void payloadGeneratorFormatsEachVectorAndTracksTypes() {
        CollaboratorPayloadGenerator gen = new CollaboratorPayloadGenerator(server);

        String xxe = gen.generateXxePayload();
        assertTrue(xxe.contains("<!ENTITY xxe SYSTEM"), xxe);
        assertTrue(xxe.contains("." + DOMAIN + ":" + port + "/xxe"), xxe);

        String xss = gen.generateBlindXssPayload();
        assertTrue(xss.startsWith("<script src=\""), xss);
        assertTrue(xss.contains("/xss/"), xss);

        String cmd = gen.generateBlindCmdPayload();
        assertTrue(cmd.startsWith("nslookup "), cmd);
        assertTrue(cmd.contains("." + DOMAIN), cmd);

        assertEquals(3, gen.getRegisteredPayloadCount());
        gen.clearRegistry();
        assertEquals(0, gen.getRegisteredPayloadCount());
    }

    @Test
    void payloadGeneratorRejectsANullServer() {
        assertThrows(IllegalArgumentException.class, () -> new CollaboratorPayloadGenerator(null));
    }

    // ── Lifecycle ──────────────────────────────────────────────────────

    @Test
    void startingAnAlreadyRunningServerIsRejected() {
        assertThrows(IllegalStateException.class, () -> server.start(0, DOMAIN));
    }

    @Test
    void getPortReflectsTheActualEphemeralBoundPort() {
        assertTrue(port > 0, "ephemeral bind must report a real port, not the requested 0");
        assertTrue(server.isRunning());
    }
}

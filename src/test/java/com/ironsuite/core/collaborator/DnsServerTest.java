package com.ironsuite.core.collaborator;

import com.ironsuite.core.collaborator.CollaboratorServer.InteractionRecord;
import com.ironsuite.core.collaborator.CollaboratorServer.InteractionType;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for {@link DnsServer}, exercised over a real loopback UDP socket.
 *
 * <p>The DNS wire handling is hand-rolled, so these send an actual A-query and assert the reply is
 * a well-formed answer: the transaction id is echoed, the QR/AA response bits are set, ANCOUNT is
 * 1, and the trailing RDATA is the configured IPv4 — the exact layout confirmed against a
 * byte-level reference before the suite was written. Every query is also expected to be logged as a
 * DNS {@link InteractionRecord} in the shared {@link CollaboratorServer} singleton, which each test
 * clears around itself. Non-A queries are recorded but must draw no reply; truncated packets must
 * be dropped without a reply or a record and without killing the receive loop.
 */
class DnsServerTest {

    private static final String DOMAIN = "collab.test";
    private static final int TYPE_A = 1;
    private static final int TYPE_AAAA = 28;

    private DnsServer dns;

    @BeforeEach
    void setUp() {
        CollaboratorServer.getInstance().clearInteractions();
        dns = new DnsServer();
    }

    @AfterEach
    void tearDown() {
        dns.stop();
        CollaboratorServer.getInstance().clearInteractions();
    }

    /** Minimal DNS query: 12-byte header (RD=1, QDCOUNT=1) + QNAME labels + QTYPE + QCLASS(IN). */
    private static byte[] dnsQuery(int txid, String name, int qtype) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(txid >> 8); out.write(txid & 0xFF);
        out.write(0x01); out.write(0x00);   // flags: RD=1
        out.write(0x00); out.write(0x01);   // QDCOUNT=1
        out.write(0x00); out.write(0x00);   // ANCOUNT
        out.write(0x00); out.write(0x00);   // NSCOUNT
        out.write(0x00); out.write(0x00);   // ARCOUNT
        for (String label : name.split("\\.")) {
            byte[] b = label.getBytes(StandardCharsets.US_ASCII);
            out.write(b.length);
            out.write(b, 0, b.length);
        }
        out.write(0x00);                    // root label
        out.write(qtype >> 8); out.write(qtype & 0xFF);
        out.write(0x00); out.write(0x01);   // QCLASS=IN
        return out.toByteArray();
    }

    private DatagramPacket sendAndReceive(byte[] query, int dnsPort, int timeoutMs) throws Exception {
        try (DatagramSocket client = new DatagramSocket()) {
            client.setSoTimeout(timeoutMs);
            InetAddress lo = InetAddress.getByName("127.0.0.1");
            client.send(new DatagramPacket(query, query.length, lo, dnsPort));
            byte[] buf = new byte[512];
            DatagramPacket resp = new DatagramPacket(buf, buf.length);
            client.receive(resp); // throws SocketTimeoutException if the server stays silent
            return resp;
        }
    }

    private InteractionRecord awaitBySubdomain(String subdomain, long timeoutMs) throws InterruptedException {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            for (InteractionRecord r : CollaboratorServer.getInstance().getInteractions()) {
                if (subdomain.equals(r.subdomain())) return r;
            }
            Thread.sleep(20);
        }
        return null;
    }

    // ── A-record query ─────────────────────────────────────────────────

    @Test
    void aRecordQueryIsAnsweredWithTheConfiguredIpAndIsRecorded() throws Exception {
        dns.start(0, DOMAIN, "127.0.0.1");
        int p = dns.getPort();
        assertTrue(p > 0);

        DatagramPacket resp = sendAndReceive(dnsQuery(0x1234, "abc123." + DOMAIN, TYPE_A), p, 2000);
        byte[] b = resp.getData();
        int len = resp.getLength();

        assertEquals(0x1234, ((b[0] & 0xFF) << 8) | (b[1] & 0xFF), "transaction id echoed");
        assertTrue((b[2] & 0x80) != 0, "QR bit set (is a response)");
        assertTrue((b[2] & 0x04) != 0, "AA bit set");
        assertEquals(1, ((b[6] & 0xFF) << 8) | (b[7] & 0xFF), "ANCOUNT == 1");
        // RDATA is the final 4 bytes of the answer: the configured IPv4.
        assertEquals(127, b[len - 4] & 0xFF);
        assertEquals(0, b[len - 3] & 0xFF);
        assertEquals(0, b[len - 2] & 0xFF);
        assertEquals(1, b[len - 1] & 0xFF);

        InteractionRecord rec = awaitBySubdomain("abc123", 2000);
        assertNotNull(rec, "DNS query was not recorded");
        assertEquals(InteractionType.DNS, rec.type());
    }

    // ── Non-A query: recorded, not answered ────────────────────────────

    @Test
    void nonARecordQueryIsRecordedButNotAnswered() throws Exception {
        dns.start(0, DOMAIN, "127.0.0.1");
        int p = dns.getPort();

        assertThrows(SocketTimeoutException.class,
                () -> sendAndReceive(dnsQuery(0x2222, "xyz." + DOMAIN, TYPE_AAAA), p, 800));

        assertNotNull(awaitBySubdomain("xyz", 1500), "even an unanswered query must be logged");
    }

    // ── Malformed packet: dropped, loop survives ───────────────────────

    @Test
    void tooShortPacketIsIgnoredAndTheLoopKeepsRunning() throws Exception {
        dns.start(0, DOMAIN, "127.0.0.1");
        int p = dns.getPort();

        assertThrows(SocketTimeoutException.class,
                () -> sendAndReceive(new byte[]{1, 2, 3, 4, 5}, p, 600));

        assertTrue(CollaboratorServer.getInstance().getInteractions().isEmpty(),
                "a sub-header packet must not be recorded");
        assertTrue(dns.isRunning(), "the receive loop must survive a malformed packet");

        // And it still answers a valid query afterwards.
        DatagramPacket resp = sendAndReceive(dnsQuery(0x3333, "ok." + DOMAIN, TYPE_A), p, 2000);
        assertEquals(0x3333, ((resp.getData()[0] & 0xFF) << 8) | (resp.getData()[1] & 0xFF));
    }

    // ── Lifecycle + validation ─────────────────────────────────────────

    @Test
    void getPortIsMinusOneBeforeStartAndAfterStop() throws Exception {
        assertEquals(-1, dns.getPort());
        dns.start(0, DOMAIN, "127.0.0.1");
        assertTrue(dns.getPort() > 0);
        dns.stop();
        assertEquals(-1, dns.getPort());
        assertFalse(dns.isRunning());
    }

    @Test
    void startingAnAlreadyRunningServerIsRejected() throws Exception {
        dns.start(0, DOMAIN, "127.0.0.1");
        assertThrows(IllegalStateException.class, () -> dns.start(0, DOMAIN, "127.0.0.1"));
    }

    @Test
    void invalidResponseIpIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> dns.start(0, DOMAIN, "999.1.1.1"));
        assertThrows(IllegalArgumentException.class, () -> dns.start(0, DOMAIN, "1.2.3"));
    }
}

package com.ironsuite.core.collaborator;

import com.ironsuite.core.collaborator.CollaboratorServer.InteractionRecord;
import com.ironsuite.core.collaborator.CollaboratorServer.InteractionType;

import java.io.IOException;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.SocketException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.UUID;

/**
 * Lightweight DNS server for the IronSuite Collaborator subsystem.
 * <p>
 * Listens for DNS A-record queries on a configurable UDP port, responds with a
 * preconfigured IP address, and logs every query as an {@link InteractionRecord}
 * in {@link CollaboratorServer}.
 * </p>
 *
 * <h3>DNS Wire Format (simplified)</h3>
 * <pre>
 *   Header  : 12 bytes (ID, Flags, QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT)
 *   Question: QNAME (length-prefixed labels terminated by 0x00), QTYPE (2), QCLASS (2)
 * </pre>
 */
public final class DnsServer {

    private static final int BUFFER_SIZE = 512;
    private static final int DNS_HEADER_SIZE = 12;
    private static final int TTL_SECONDS = 300;
    private static final int TYPE_A = 1;
    private static final int CLASS_IN = 1;
    private static final int RDATA_LENGTH_A = 4;

    private volatile boolean running;
    private volatile DatagramSocket socket;
    private Thread receiverThread;
    private String domain;
    private byte[] responseIpBytes;

    /**
     * Start the DNS server.
     *
     * @param port       UDP port to listen on (e.g. 5353)
     * @param domain     base collaborator domain (e.g. "collab.ironsuite.local")
     * @param responseIp IPv4 address to return in A-record answers (e.g. "127.0.0.1")
     * @throws SocketException if the port cannot be bound
     */
    public synchronized void start(int port, String domain, String responseIp) throws SocketException {
        if (running) {
            throw new IllegalStateException("DnsServer is already running");
        }
        this.domain = domain;
        this.responseIpBytes = parseIpv4(responseIp);
        this.socket = new DatagramSocket(port);

        running = true;
        receiverThread = new Thread(this::receiveLoop, "ironsuite-dns-server");
        receiverThread.setDaemon(true);
        receiverThread.start();
    }

    /**
     * Stop the DNS server.
     */
    public synchronized void stop() {
        running = false;
        if (socket != null && !socket.isClosed()) {
            socket.close();
        }
        if (receiverThread != null) {
            receiverThread.interrupt();
            receiverThread = null;
        }
    }

    /**
     * Check if the DNS server is running.
     */
    public boolean isRunning() {
        return running;
    }

    /**
     * @return the actual bound UDP port, or -1 if the server is not running. Reflects the
     *         ephemeral port chosen by the OS when {@link #start} was called with port 0.
     */
    public int getPort() {
        DatagramSocket s = socket;
        return (s != null && !s.isClosed()) ? s.getLocalPort() : -1;
    }

    // ── Receiver loop ──────────────────────────────────────────────────

    private void receiveLoop() {
        byte[] buffer = new byte[BUFFER_SIZE];
        while (running) {
            try {
                DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                socket.receive(packet);
                handlePacket(packet);
            } catch (SocketException e) {
                // Socket was closed during stop() – expected
                if (running) {
                    System.err.println("[DnsServer] Socket error: " + e.getMessage());
                }
                break;
            } catch (Exception e) {
                System.err.println("[DnsServer] Error handling packet: " + e.getMessage());
            }
        }
    }

    // ── Packet handling ────────────────────────────────────────────────

    private void handlePacket(DatagramPacket packet) throws IOException {
        byte[] data = packet.getData();
        int length = packet.getLength();

        if (length < DNS_HEADER_SIZE) {
            return; // Too short to be a valid DNS packet
        }

        // Parse transaction ID
        int transactionId = ((data[0] & 0xFF) << 8) | (data[1] & 0xFF);

        // Parse question count
        int qdCount = ((data[4] & 0xFF) << 8) | (data[5] & 0xFF);
        if (qdCount < 1) {
            return; // No questions
        }

        // Parse QNAME from the question section
        int offset = DNS_HEADER_SIZE;
        StringBuilder qnameBuilder = new StringBuilder();
        int qnameStart = offset;

        while (offset < length) {
            int labelLength = data[offset] & 0xFF;
            if (labelLength == 0) {
                offset++; // Skip the null terminator
                break;
            }
            if (qnameBuilder.length() > 0) {
                qnameBuilder.append('.');
            }
            offset++;
            if (offset + labelLength > length) {
                return; // Malformed packet
            }
            qnameBuilder.append(new String(data, offset, labelLength, StandardCharsets.US_ASCII));
            offset += labelLength;
        }

        String qname = qnameBuilder.toString();
        int qnameEnd = offset; // Position after QNAME null terminator

        // Parse QTYPE and QCLASS
        if (offset + 4 > length) {
            return; // Truncated question
        }
        int qtype = ((data[offset] & 0xFF) << 8) | (data[offset + 1] & 0xFF);
        int qclass = ((data[offset + 2] & 0xFF) << 8) | (data[offset + 3] & 0xFF);
        offset += 4;

        // Extract subdomain
        String subdomain = extractSubdomain(qname);

        // Log interaction
        String sourceIp = packet.getAddress().getHostAddress();
        byte[] rawQueryData = new byte[length];
        System.arraycopy(data, 0, rawQueryData, 0, length);

        InteractionRecord record = new InteractionRecord(
                UUID.randomUUID().toString(),
                InteractionType.DNS,
                subdomain,
                sourceIp,
                Instant.now(),
                rawQueryData,
                subdomain // Use subdomain as the correlated payload ID
        );
        CollaboratorServer.getInstance().recordInteraction(record);

        // Build response only for A record queries
        if (qtype == TYPE_A && qclass == CLASS_IN) {
            byte[] response = buildARecordResponse(transactionId, data, qnameStart, qnameEnd, length);
            DatagramPacket responsePacket = new DatagramPacket(
                    response, response.length,
                    packet.getAddress(), packet.getPort()
            );
            socket.send(responsePacket);
        }
    }

    // ── DNS response builder ───────────────────────────────────────────

    private byte[] buildARecordResponse(int transactionId, byte[] queryData,
                                         int qnameStart, int qnameEnd, int queryLength) {
        // Calculate QNAME length in bytes (from qnameStart to qnameEnd inclusive of null terminator)
        int qnameLength = qnameEnd - qnameStart;

        // Response = Header (12) + Question section (qnameLength + 4) + Answer section
        // Answer: Name pointer (2) + Type (2) + Class (2) + TTL (4) + RDLength (2) + RData (4) = 16
        int responseLength = DNS_HEADER_SIZE + qnameLength + 4 + 16;
        ByteBuffer response = ByteBuffer.allocate(responseLength);

        // ── Header ──
        // Transaction ID
        response.putShort((short) transactionId);
        // Flags: QR=1 (response), Opcode=0, AA=1, TC=0, RD=1, RA=1, Z=0, RCODE=0
        response.putShort((short) 0x8580);
        // QDCOUNT = 1
        response.putShort((short) 1);
        // ANCOUNT = 1
        response.putShort((short) 1);
        // NSCOUNT = 0
        response.putShort((short) 0);
        // ARCOUNT = 0
        response.putShort((short) 0);

        // ── Question section (echo back) ──
        response.put(queryData, qnameStart, qnameLength); // QNAME
        response.putShort((short) TYPE_A);   // QTYPE
        response.putShort((short) CLASS_IN); // QCLASS

        // ── Answer section ──
        // Name pointer to QNAME in question section (offset 12 = 0x0C)
        response.putShort((short) 0xC00C);
        // Type: A
        response.putShort((short) TYPE_A);
        // Class: IN
        response.putShort((short) CLASS_IN);
        // TTL
        response.putInt(TTL_SECONDS);
        // RDLENGTH
        response.putShort((short) RDATA_LENGTH_A);
        // RDATA: IPv4 address bytes
        response.put(responseIpBytes);

        return response.array();
    }

    // ── Helpers ─────────────────────────────────────────────────────────

    private String extractSubdomain(String qname) {
        if (qname == null || domain == null) return qname;
        String lowerQname = qname.toLowerCase();
        String lowerDomain = domain.toLowerCase();
        if (lowerQname.endsWith("." + lowerDomain)) {
            String prefix = qname.substring(0, qname.length() - domain.length() - 1);
            int lastDot = prefix.lastIndexOf('.');
            return lastDot >= 0 ? prefix.substring(lastDot + 1) : prefix;
        }
        // Return the first label as fallback
        int dot = qname.indexOf('.');
        return dot > 0 ? qname.substring(0, dot) : qname;
    }

    /**
     * Parse an IPv4 address string (e.g. "127.0.0.1") into 4 bytes.
     */
    private static byte[] parseIpv4(String ip) {
        String[] parts = ip.split("\\.");
        if (parts.length != 4) {
            throw new IllegalArgumentException("Invalid IPv4 address: " + ip);
        }
        byte[] bytes = new byte[4];
        for (int i = 0; i < 4; i++) {
            int octet = Integer.parseInt(parts[i]);
            if (octet < 0 || octet > 255) {
                throw new IllegalArgumentException("Invalid IPv4 octet: " + parts[i]);
            }
            bytes[i] = (byte) octet;
        }
        return bytes;
    }
}

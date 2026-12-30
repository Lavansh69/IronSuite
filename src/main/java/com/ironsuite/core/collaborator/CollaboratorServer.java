package com.ironsuite.core.collaborator;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.stream.Collectors;

/**
 * Out-of-Band (OOB) interaction server for IronSuite.
 * <p>
 * Provides an embedded HTTP server that captures incoming requests as interaction records,
 * enabling detection of blind/out-of-band vulnerabilities such as SSRF, XXE, and blind XSS.
 * Each generated payload embeds a unique UUID subdomain for correlation.
 * </p>
 * <p>
 * Thread-safe singleton.
 * </p>
 */
public final class CollaboratorServer {

    // ── Interaction type enum ──────────────────────────────────────────
    public enum InteractionType {
        DNS, HTTP, HTTPS, SMTP
    }

    // ── Interaction record ─────────────────────────────────────────────
    public record InteractionRecord(
            String id,
            InteractionType type,
            String subdomain,
            String sourceIp,
            Instant timestamp,
            byte[] rawData,
            String correlatedPayloadId
    ) {
        @Override
        public String toString() {
            return "InteractionRecord{id='%s', type=%s, subdomain='%s', sourceIp='%s', timestamp=%s, correlatedPayloadId='%s'}"
                    .formatted(id, type, subdomain, sourceIp, timestamp, correlatedPayloadId);
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof InteractionRecord other)) return false;
            return id.equals(other.id);
        }

        @Override
        public int hashCode() {
            return id.hashCode();
        }
    }

    // ── Listener interface ─────────────────────────────────────────────
    public interface CollaboratorListener {
        void onInteraction(InteractionRecord record);
    }

    // ── Singleton ──────────────────────────────────────────────────────
    private static volatile CollaboratorServer instance;

    public static CollaboratorServer getInstance() {
        if (instance == null) {
            synchronized (CollaboratorServer.class) {
                if (instance == null) {
                    instance = new CollaboratorServer();
                }
            }
        }
        return instance;
    }

    // ── State ──────────────────────────────────────────────────────────
    private HttpServer httpServer;
    private volatile boolean running;
    private volatile String domain;
    private volatile int port;

    private final CopyOnWriteArrayList<InteractionRecord> interactions = new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<CollaboratorListener> listeners = new CopyOnWriteArrayList<>();
    private final ConcurrentHashMap<String, String> registeredSubdomains = new ConcurrentHashMap<>();

    private CollaboratorServer() {
        // Private constructor for singleton
    }

    // ── Lifecycle ──────────────────────────────────────────────────────

    /**
     * Start the collaborator HTTP server.
     *
     * @param port   port to listen on
     * @param domain base domain (e.g. "collab.ironsuite.local")
     * @throws IOException if the server cannot bind
     */
    public synchronized void start(int port, String domain) throws IOException {
        if (running) {
            throw new IllegalStateException("CollaboratorServer is already running");
        }
        this.domain = domain;

        httpServer = HttpServer.create(new InetSocketAddress(port), 0);
        httpServer.createContext("/", new InteractionHandler());
        httpServer.setExecutor(Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "collaborator-http-worker");
            t.setDaemon(true);
            return t;
        }));
        httpServer.start();
        // Reflect the actual bound port so payload URLs are correct when binding an ephemeral (0) port.
        this.port = httpServer.getAddress().getPort();
        running = true;
    }

    /**
     * Stop the collaborator server.
     */
    public synchronized void stop() {
        if (httpServer != null) {
            httpServer.stop(0);
            httpServer = null;
        }
        running = false;
    }

    /**
     * Check if the server is running.
     */
    public boolean isRunning() {
        return running;
    }

    // ── Payload generation ─────────────────────────────────────────────

    /**
     * Generate a unique payload URL with a UUID subdomain.
     *
     * @return URL of the form http://UUID.domain:port/
     */
    public String generatePayloadUrl() {
        String uuid = UUID.randomUUID().toString().replace("-", "");
        String subdomain = uuid + "." + domain;
        registeredSubdomains.put(uuid, uuid);
        return "http://" + subdomain + ":" + port + "/";
    }

    /**
     * Generate a unique subdomain identifier and register it.
     *
     * @return the UUID portion (no dashes)
     */
    public String generateSubdomain() {
        String uuid = UUID.randomUUID().toString().replace("-", "");
        registeredSubdomains.put(uuid, uuid);
        return uuid;
    }

    /**
     * Register a subdomain/payload ID for correlation tracking.
     *
     * @param payloadId the unique payload identifier
     */
    public void registerPayloadId(String payloadId) {
        registeredSubdomains.put(payloadId, payloadId);
    }

    // ── Interaction access ─────────────────────────────────────────────

    /**
     * Get all recorded interactions.
     */
    public List<InteractionRecord> getInteractions() {
        return new ArrayList<>(interactions);
    }

    /**
     * Get interactions filtered by subdomain.
     */
    public List<InteractionRecord> getInteractionsBySubdomain(String subdomain) {
        return interactions.stream()
                .filter(i -> i.subdomain() != null && i.subdomain().equalsIgnoreCase(subdomain))
                .collect(Collectors.toList());
    }

    /**
     * Clear all recorded interactions.
     */
    public void clearInteractions() {
        interactions.clear();
    }

    // ── Interaction recording (package-visible for DnsServer) ──────────

    /**
     * Record an interaction and notify all listeners.
     *
     * @param record the interaction to record
     */
    void recordInteraction(InteractionRecord record) {
        interactions.add(record);
        for (CollaboratorListener listener : listeners) {
            try {
                listener.onInteraction(record);
            } catch (Exception e) {
                // Swallow listener exceptions to protect the server loop
                System.err.println("[CollaboratorServer] Listener error: " + e.getMessage());
            }
        }
    }

    // ── Listener management ────────────────────────────────────────────

    public void addListener(CollaboratorListener listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    public void removeListener(CollaboratorListener listener) {
        listeners.remove(listener);
    }

    // ── Domain / port accessors (for payload generators) ───────────────

    public String getDomain() {
        return domain;
    }

    public int getPort() {
        return port;
    }

    // ── HTTP Handler ───────────────────────────────────────────────────

    private class InteractionHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            try {
                String sourceIp = exchange.getRemoteAddress().getAddress().getHostAddress();
                String host = exchange.getRequestHeaders().getFirst("Host");
                String subdomain = extractSubdomain(host);
                String correlatedId = correlatePayloadId(subdomain);

                // Read raw request body
                byte[] rawBody;
                try (InputStream is = exchange.getRequestBody()) {
                    rawBody = is.readAllBytes();
                }

                // Build raw data representation
                String method = exchange.getRequestMethod();
                String path = exchange.getRequestURI().toString();
                String rawRequestLine = method + " " + path + " HTTP/1.1\r\nHost: " + host + "\r\n";
                byte[] rawData = concat(rawRequestLine.getBytes(StandardCharsets.UTF_8), rawBody);

                InteractionRecord record = new InteractionRecord(
                        UUID.randomUUID().toString(),
                        InteractionType.HTTP,
                        subdomain,
                        sourceIp,
                        Instant.now(),
                        rawData,
                        correlatedId
                );
                recordInteraction(record);

                // Send a simple 200 response
                String response = "IronSuite Collaborator OK";
                byte[] responseBytes = response.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().add("Content-Type", "text/plain");
                exchange.getResponseHeaders().add("Server", "IronSuite-Collaborator");
                exchange.sendResponseHeaders(200, responseBytes.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(responseBytes);
                }
            } catch (Exception e) {
                byte[] errBytes = "Error".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(500, errBytes.length);
                try (OutputStream os = exchange.getResponseBody()) {
                    os.write(errBytes);
                }
            } finally {
                exchange.close();
            }
        }

        private String extractSubdomain(String host) {
            if (host == null) return "";
            // Remove port if present
            String hostOnly = host.contains(":") ? host.substring(0, host.indexOf(':')) : host;
            // The subdomain is the first label before the base domain
            if (domain != null && hostOnly.endsWith("." + domain)) {
                String prefix = hostOnly.substring(0, hostOnly.length() - domain.length() - 1);
                // Return the rightmost subdomain label
                int lastDot = prefix.lastIndexOf('.');
                return lastDot >= 0 ? prefix.substring(lastDot + 1) : prefix;
            }
            // Fallback: return the first label
            int dot = hostOnly.indexOf('.');
            return dot > 0 ? hostOnly.substring(0, dot) : hostOnly;
        }

        private String correlatePayloadId(String subdomain) {
            if (subdomain != null && registeredSubdomains.containsKey(subdomain)) {
                return subdomain;
            }
            return null;
        }

        private byte[] concat(byte[] a, byte[] b) {
            byte[] result = Arrays.copyOf(a, a.length + b.length);
            System.arraycopy(b, 0, result, a.length, b.length);
            return result;
        }
    }
}

package com.ironsuite.core;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * WebSocket frame interception and processing handler.
 * Captures, displays, and allows modification of WebSocket communication
 * between client browsers and server endpoints.
 */
public class WebSocketHandler {

    private static final Logger LOG = Logger.getLogger(WebSocketHandler.class.getName());

    /**
     * A proxy session can stream hundreds of frames per second for hours. These caps keep the
     * captured history bounded by dropping the oldest entries rather than growing the heap until
     * the process dies.
     */
    private static final int MAX_HISTORY_FRAMES = 10_000;
    private static final int MAX_FRAMES_PER_CONNECTION = 5_000;
    private static final int MAX_OPEN_CONNECTIONS = 500;

    /**
     * Direction of a WebSocket frame.
     */
    public enum Direction {
        CLIENT_TO_SERVER,
        SERVER_TO_CLIENT
    }

    /**
     * WebSocket frame opcodes per RFC 6455.
     */
    public enum Opcode {
        CONTINUATION(0x0),
        TEXT(0x1),
        BINARY(0x2),
        CLOSE(0x8),
        PING(0x9),
        PONG(0xA);

        private final int code;
        Opcode(int code) { this.code = code; }
        public int getCode() { return code; }

        public static Opcode fromCode(int code) {
            for (Opcode op : values()) {
                if (op.code == code) return op;
            }
            return CONTINUATION;
        }
    }

    /**
     * Represents a single captured WebSocket frame.
     */
    public static class WebSocketFrame {
        private final long id;
        private final long timestamp;
        private final Direction direction;
        private final Opcode opcode;
        private final byte[] payload;
        private final boolean isFinal;
        private final boolean isMasked;
        private final String connectionId;
        private String comment;
        private boolean modified = false;
        private byte[] originalPayload;

        public WebSocketFrame(long id, Direction direction, Opcode opcode,
                              byte[] payload, boolean isFinal, boolean isMasked,
                              String connectionId) {
            this.id = id;
            this.timestamp = System.currentTimeMillis();
            this.direction = direction;
            this.opcode = opcode;
            // Defensive copy: callers routinely pass the backing array of a Netty buffer that they
            // reuse or zero out after the call, which would silently corrupt the captured frame.
            this.payload = payload != null ? payload.clone() : new byte[0];
            this.isFinal = isFinal;
            this.isMasked = isMasked;
            this.connectionId = connectionId;
        }

        public long getId() { return id; }
        public long getTimestamp() { return timestamp; }
        public Direction getDirection() { return direction; }
        public Opcode getOpcode() { return opcode; }
        /**
         * The captured payload. A clone is returned so that neither the UI nor a listener can
         * mutate the stored evidence.
         */
        public byte[] getPayload() { return payload.clone(); }
        public boolean isFinal() { return isFinal; }
        public boolean isMasked() { return isMasked; }
        public String getConnectionId() { return connectionId; }
        public String getComment() { return comment; }
        public void setComment(String comment) { this.comment = comment; }
        public boolean isModified() { return modified; }

        /**
         * Returns the payload as a UTF-8 string (for TEXT frames).
         */
        public String getPayloadAsText() {
            return new String(payload, StandardCharsets.UTF_8);
        }

        /**
         * Returns a hex representation of the payload (for BINARY frames).
         */
        public String getPayloadAsHex() {
            StringBuilder sb = new StringBuilder();
            for (byte b : payload) {
                sb.append(String.format("%02x ", b & 0xFF));
            }
            return sb.toString().trim();
        }

        /**
         * Returns the payload length in bytes.
         */
        public int getPayloadLength() {
            return payload.length;
        }

        /**
         * Modifies the frame payload (for interception mode).
         */
        public WebSocketFrame withModifiedPayload(byte[] newPayload) {
            WebSocketFrame modified = new WebSocketFrame(
                    this.id, this.direction, this.opcode,
                    newPayload, this.isFinal, this.isMasked, this.connectionId);
            modified.originalPayload = this.payload;
            modified.modified = true;
            return modified;
        }

        /**
         * Gets the original payload if this frame was modified.
         */
        public byte[] getOriginalPayload() {
            return originalPayload != null ? originalPayload : payload;
        }
    }

    /**
     * Represents an active WebSocket connection.
     */
    public static class WebSocketConnection {
        private final String id;
        private final String url;
        private final String host;
        private final long startTime;
        private long endTime = -1;
        // Bounded, thread-safe: Netty I/O threads append, the Swing EDT reads.
        private final BlockingDeque<WebSocketFrame> frames = new LinkedBlockingDeque<>(MAX_FRAMES_PER_CONNECTION);
        private boolean active = true;

        public WebSocketConnection(String id, String url, String host) {
            this.id = id;
            this.url = url;
            this.host = host;
            this.startTime = System.currentTimeMillis();
        }

        public String getId() { return id; }
        public String getUrl() { return url; }
        public String getHost() { return host; }
        public long getStartTime() { return startTime; }
        public long getEndTime() { return endTime; }
        public boolean isActive() { return active; }

        /** Snapshot of the captured frames, oldest first. Safe to iterate off the I/O threads. */
        public List<WebSocketFrame> getFrames() {
            return Collections.unmodifiableList(new ArrayList<>(frames));
        }
        public int getFrameCount() { return frames.size(); }

        void addFrame(WebSocketFrame frame) {
            // Drop the oldest frame rather than blocking the I/O thread when the cap is reached.
            while (!frames.offerLast(frame)) {
                frames.pollFirst();
            }
        }
        void close() {
            this.active = false;
            this.endTime = System.currentTimeMillis();
        }
    }

    /**
     * Listener for WebSocket events.
     */
    public interface WebSocketListener {
        void onConnectionOpened(WebSocketConnection connection);
        void onFrameReceived(WebSocketConnection connection, WebSocketFrame frame);
        void onConnectionClosed(WebSocketConnection connection);
    }

    /**
     * Insertion-ordered map of tracked connections. Synchronized because Netty I/O threads add and
     * the Swing EDT iterates; the snapshot accessors below keep iteration inside a synchronized
     * block so callers never see a {@link ConcurrentModificationException}.
     */
    private final Map<String, WebSocketConnection> connections =
            Collections.synchronizedMap(new LinkedHashMap<>());
    private final BlockingDeque<WebSocketFrame> allFrames = new LinkedBlockingDeque<>(MAX_HISTORY_FRAMES);
    private final List<WebSocketListener> listeners = new CopyOnWriteArrayList<>();
    private final AtomicLong frameIdCounter = new AtomicLong(0);
    private volatile boolean interceptEnabled = false;

    public WebSocketHandler() {}

    /**
     * Registers a new WebSocket connection (called on WebSocket upgrade).
     */
    public WebSocketConnection openConnection(String url, String host) {
        String connId = UUID.randomUUID().toString().substring(0, 8);
        WebSocketConnection conn = new WebSocketConnection(connId, url, host);
        synchronized (connections) {
            connections.put(connId, conn);
            // Once over the cap, retire closed connections first so a long-lived chatty
            // connection is not evicted by a burst of short-lived ones; only then fall back
            // to dropping the oldest connection regardless of state.
            if (connections.size() > MAX_OPEN_CONNECTIONS) {
                connections.values().removeIf(c -> !c.isActive());
            }
            if (connections.size() > MAX_OPEN_CONNECTIONS) {
                Iterator<WebSocketConnection> it = connections.values().iterator();
                while (it.hasNext() && connections.size() > MAX_OPEN_CONNECTIONS) {
                    it.next();
                    it.remove();
                }
            }
        }
        for (WebSocketListener l : listeners) {
            try { l.onConnectionOpened(conn); } catch (Exception e) { logListenerFailure(l, "onConnectionOpened", e); }
        }
        return conn;
    }

    /**
     * Intercepts and records a WebSocket frame.
     */
    public WebSocketFrame interceptFrame(String connectionId, Direction direction,
                                          Opcode opcode, byte[] payload,
                                          boolean isFinal, boolean isMasked) {
        WebSocketConnection conn;
        synchronized (connections) {
            conn = connections.get(connectionId);
        }
        if (conn == null) return null;

        WebSocketFrame frame = new WebSocketFrame(
                frameIdCounter.incrementAndGet(), direction, opcode,
                payload, isFinal, isMasked, connectionId);

        conn.addFrame(frame);
        // Drop the oldest frame rather than blocking the I/O thread when the cap is reached.
        while (!allFrames.offerLast(frame)) {
            allFrames.pollFirst();
        }

        // Handle close frames
        if (opcode == Opcode.CLOSE) {
            conn.close();
            for (WebSocketListener l : listeners) {
                try { l.onConnectionClosed(conn); } catch (Exception e) { logListenerFailure(l, "onConnectionClosed", e); }
            }
        } else {
            for (WebSocketListener l : listeners) {
                try { l.onFrameReceived(conn, frame); } catch (Exception e) { logListenerFailure(l, "onFrameReceived", e); }
            }
        }

        return frame;
    }

    /**
     * Closes a WebSocket connection.
     */
    public void closeConnection(String connectionId) {
        WebSocketConnection conn;
        synchronized (connections) {
            conn = connections.get(connectionId);
        }
        if (conn != null) {
            conn.close();
            for (WebSocketListener l : listeners) {
                try { l.onConnectionClosed(conn); } catch (Exception e) { logListenerFailure(l, "onConnectionClosed", e); }
            }
        }
    }

    /**
     * Replays a WebSocket frame by creating a copy.
     */
    public WebSocketFrame replayFrame(WebSocketFrame original) {
        return new WebSocketFrame(
                frameIdCounter.incrementAndGet(), original.getDirection(), original.getOpcode(),
                original.getPayload(), original.isFinal(),
                original.isMasked(), original.getConnectionId());
    }

    /** A point-in-time snapshot of the captured frames, oldest first. */
    public List<WebSocketFrame> getHistory() {
        return Collections.unmodifiableList(new ArrayList<>(allFrames));
    }

    /** A point-in-time snapshot of the tracked connections, in the order they were opened. */
    public Map<String, WebSocketConnection> getConnections() {
        synchronized (connections) {
            return Collections.unmodifiableMap(new LinkedHashMap<>(connections));
        }
    }

    public WebSocketConnection getConnection(String id) {
        synchronized (connections) {
            return connections.get(id);
        }
    }

    public int getConnectionCount() {
        synchronized (connections) {
            return connections.size();
        }
    }

    public boolean isInterceptEnabled() { return interceptEnabled; }
    public void setInterceptEnabled(boolean enabled) { this.interceptEnabled = enabled; }

    public void addListener(WebSocketListener listener) {
        if (listener != null) listeners.add(listener);
    }

    public void removeListener(WebSocketListener listener) {
        listeners.remove(listener);
    }

    public void clearHistory() {
        allFrames.clear();
        synchronized (connections) {
            connections.clear();
        }
        frameIdCounter.set(0);
    }

    /** Closes every tracked connection while retaining its captured history. */
    public void closeAllConnections() {
        List<WebSocketConnection> snapshot;
        synchronized (connections) {
            snapshot = new ArrayList<>(connections.values());
        }
        for (WebSocketConnection connection : snapshot) {
            closeConnection(connection.getId());
        }
    }

    /**
     * A misbehaving listener must not break frame capture, but silently ignoring it hides bugs.
     * Log it instead and carry on with the remaining listeners.
     */
    private static void logListenerFailure(WebSocketListener l, String callback, Exception e) {
        LOG.log(Level.WARNING, "WebSocket listener " + l.getClass().getName()
                + " threw from " + callback, e);
    }
}

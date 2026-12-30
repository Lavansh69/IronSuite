package com.ironsuite.core;

import java.util.*;
import java.util.concurrent.*;
import java.util.function.Consumer;
import java.util.logging.*;

/**
 * Centralized event logging engine for all IronSuite modules.
 * Provides an in-memory ring buffer and real-time listener notifications.
 * <p>
 * <b>Secrets.</b> Every message and detail is passed through {@link SecretRedactor}
 * before it enters the buffer. The buffer is long-lived and can be exported to
 * disk or attached to a report, so credentials captured from proxied traffic must
 * never be stored here in plaintext. Redaction happens at ingest rather than at
 * export so there is no window in which the raw value is retained.
 */
public class LoggerEngine {

    private static final Logger JUL = Logger.getLogger(LoggerEngine.class.getName());

    public enum Severity { TRACE, DEBUG, INFO, WARN, ERROR, FATAL }
    public enum Source { PROXY, SCANNER, INTRUDER, CRAWLER, COLLABORATOR, EXTENSION, SEQUENCER, SYSTEM, AI, REPORT }

    public record LogEntry(
            long id,
            long timestamp,
            Severity severity,
            Source source,
            String message,
            String detail,
            String correlationId
    ) {
        public String formattedTime() {
            return java.time.Instant.ofEpochMilli(timestamp)
                    .atZone(java.time.ZoneId.systemDefault())
                    .format(java.time.format.DateTimeFormatter.ofPattern("HH:mm:ss.SSS"));
        }
    }

    public interface LogListener {
        void onLogEntry(LogEntry entry);
    }

    private static volatile LoggerEngine instance;
    private final ConcurrentLinkedDeque<LogEntry> buffer = new ConcurrentLinkedDeque<>();
    private final List<LogListener> listeners = new CopyOnWriteArrayList<>();
    private final java.util.concurrent.atomic.AtomicLong idCounter = new java.util.concurrent.atomic.AtomicLong(0);
    /**
     * Tracked separately because {@link ConcurrentLinkedDeque#size()} is O(n); calling
     * it on every log event made logging quadratic as the buffer filled.
     */
    private final java.util.concurrent.atomic.AtomicInteger bufferSize =
            new java.util.concurrent.atomic.AtomicInteger(0);
    private static final int MAX_BUFFER_SIZE = 50000;

    private LoggerEngine() {}

    public static LoggerEngine getInstance() {
        if (instance == null) {
            synchronized (LoggerEngine.class) {
                if (instance == null) {
                    instance = new LoggerEngine();
                }
            }
        }
        return instance;
    }

    // ── Logging Methods ──

    public LogEntry log(Severity severity, Source source, String message) {
        return log(severity, source, message, null, null);
    }

    public LogEntry log(Severity severity, Source source, String message, String detail) {
        return log(severity, source, message, detail, null);
    }

    public LogEntry log(Severity severity, Source source, String message, String detail, String correlationId) {
        // Scrub credentials at ingest: the buffer outlives the request that produced it
        // and can be exported to disk, so a raw token must never be stored.
        LogEntry entry = new LogEntry(
                idCounter.incrementAndGet(),
                System.currentTimeMillis(),
                severity, source,
                SecretRedactor.redact(message),
                SecretRedactor.redact(detail),
                correlationId
        );
        buffer.addLast(entry);
        // Trim to the ring-buffer bound using the O(1) counter. Only decrement when a
        // node was actually removed, so concurrent producers cannot drive it negative.
        int size = bufferSize.incrementAndGet();
        while (size > MAX_BUFFER_SIZE) {
            if (buffer.pollFirst() == null) break;
            size = bufferSize.decrementAndGet();
        }
        for (LogListener listener : listeners) {
            try {
                listener.onLogEntry(entry);
            } catch (Exception e) {
                // A broken listener must not silently swallow the event or kill the
                // caller; report it through the JDK logger instead of the buffer to
                // avoid recursing back into this method.
                JUL.log(Level.WARNING, "Log listener threw", e);
            }
        }
        return entry;
    }

    // Convenience methods
    public void info(Source source, String message) { log(Severity.INFO, source, message); }
    public void warn(Source source, String message) { log(Severity.WARN, source, message); }
    public void error(Source source, String message) { log(Severity.ERROR, source, message); }
    public void error(Source source, String message, Throwable t) {
        String detail = null;
        if (t != null) {
            java.io.StringWriter sw = new java.io.StringWriter();
            t.printStackTrace(new java.io.PrintWriter(sw));
            detail = sw.toString();
        }
        log(Severity.ERROR, source, message, detail, null);
    }
    public void debug(Source source, String message) { log(Severity.DEBUG, source, message); }

    // ── Query Methods ──

    public List<LogEntry> getEntries(int limit) {
        List<LogEntry> all = new ArrayList<>(buffer);
        int start = Math.max(0, all.size() - limit);
        return all.subList(start, all.size());
    }

    public List<LogEntry> getAll() { return new ArrayList<>(buffer); }

    public List<LogEntry> search(String keyword) {
        String lower = keyword.toLowerCase();
        return buffer.stream()
                .filter(e -> e.message().toLowerCase().contains(lower) ||
                        (e.detail() != null && e.detail().toLowerCase().contains(lower)))
                .toList();
    }

    public List<LogEntry> getBySource(Source source) {
        return buffer.stream().filter(e -> e.source() == source).toList();
    }

    public List<LogEntry> getBySeverity(Severity severity) {
        return buffer.stream().filter(e -> e.severity() == severity).toList();
    }

    public List<LogEntry> getBySourceAndSeverity(Source source, Severity severity) {
        return buffer.stream()
                .filter(e -> e.source() == source && e.severity() == severity).toList();
    }

    // ── Management ──

    public void clear() {
        buffer.clear();
        bufferSize.set(0);
    }

    /** Number of buffered entries. O(1). */
    public int size() { return bufferSize.get(); }

    /** Maximum number of entries retained before the oldest are dropped. */
    public static int maxBufferSize() { return MAX_BUFFER_SIZE; }

    public void addListener(LogListener listener) { listeners.add(listener); }
    public void removeListener(LogListener listener) { listeners.remove(listener); }

    /**
     * Serializes the buffer as JSON. Entries were already scrubbed at ingest, so the
     * output contains no plaintext credentials.
     */
    public String exportAsJson() {
        var gson = new com.google.gson.GsonBuilder().setPrettyPrinting().create();
        return gson.toJson(new ArrayList<>(buffer));
    }

    /**
     * Writes {@link #exportAsJson()} to a file as UTF-8.
     *
     * @throws java.io.IOException if the file cannot be written; the caller is
     *         responsible for surfacing this, since a silently failed export looks
     *         identical to a successful one.
     */
    public void exportAsJson(java.io.File file) throws java.io.IOException {
        java.nio.file.Files.writeString(file.toPath(), exportAsJson(),
                java.nio.charset.StandardCharsets.UTF_8);
    }
}

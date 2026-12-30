package com.ironsuite.extensions;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;

/**
 * Bounded, thread-safe ring buffer of extension lifecycle and output messages.
 * <p>
 * Extensions log from their own threads and from the loader's threads, while the Extender panel
 * reads from the Swing EDT; this buffer is the boundary between them. Listeners are notified on
 * the thread that logged, so a UI listener is expected to marshal itself onto the EDT.
 */
public class ExtensionOutputLog {

    /** Hard ceiling: extension chatter must not grow the heap unboundedly over a long session. */
    private static final int MAX_LINES = 2_000;

    public enum Level { INFO, WARN, ERROR }

    public static final class Line {
        private final long timestamp;
        private final Level level;
        private final String source;
        private final String message;

        Line(Level level, String source, String message) {
            this.timestamp = System.currentTimeMillis();
            this.level = level;
            this.source = source;
            this.message = message;
        }

        public long getTimestamp() { return timestamp; }
        public Level getLevel() { return level; }
        public String getSource() { return source; }
        public String getMessage() { return message; }

        @Override
        public String toString() {
            return Instant.ofEpochMilli(timestamp).toString().replace('T', ' ').replace("Z", " UTC")
                    + " [" + level + "] " + source + ": " + message;
        }
    }

    private final CopyOnWriteArrayList<Line> lines = new CopyOnWriteArrayList<>();
    private final List<Consumer<Line>> listeners = new CopyOnWriteArrayList<>();

    public void info(String source, String message) {
        append(Level.INFO, source, message);
    }

    public void warn(String source, String message) {
        append(Level.WARN, source, message);
    }

    public void error(String source, String message) {
        append(Level.ERROR, source, message);
    }

    private synchronized void append(Level level, String source, String message) {
        Line line = new Line(level, source != null ? source : "extension", message != null ? message : "");
        lines.add(line);
        while (lines.size() > MAX_LINES) {
            lines.remove(0);
        }
        for (Consumer<Line> l : listeners) {
            try { l.accept(line); } catch (Exception ignore) { /* a noisy UI must not kill logging */ }
        }
    }

    /** Snapshot of every retained line, oldest first. */
    public List<Line> getLines() {
        return List.copyOf(lines);
    }

    public int getLineCount() {
        return lines.size();
    }

    public void clear() {
        lines.clear();
    }

    public void addListener(Consumer<Line> listener) {
        if (listener != null) listeners.add(listener);
    }

    public void removeListener(Consumer<Line> listener) {
        listeners.remove(listener);
    }
}

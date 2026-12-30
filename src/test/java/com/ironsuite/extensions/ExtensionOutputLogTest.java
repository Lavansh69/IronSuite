package com.ironsuite.extensions;

import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for the bounded buffer that sits between extension threads and the Swing EDT.
 * <p>
 * Two properties matter for liveness: the buffer must never grow past its cap no matter how
 * chatty an extension is, and it must be safe for concurrent producers.
 */
class ExtensionOutputLogTest {

    @Test
    void levelsAreRecordedWithSourceAndMessage() {
        ExtensionOutputLog log = new ExtensionOutputLog();
        log.info("myext", "started");
        log.warn("myext", "odd response");
        log.error("myext", "blew up");

        List<ExtensionOutputLog.Line> lines = log.getLines();
        assertEquals(3, lines.size());
        assertEquals(ExtensionOutputLog.Level.INFO, lines.get(0).getLevel());
        assertEquals("started", lines.get(0).getMessage());
        assertEquals(ExtensionOutputLog.Level.ERROR, lines.get(2).getLevel());
        assertTrue(lines.get(0).getTimestamp() > 0);
    }

    @Test
    void toStringIsRenderedForTheOutputPanel() {
        ExtensionOutputLog log = new ExtensionOutputLog();
        log.error("myext", "boom");

        String rendered = log.getLines().get(0).toString();
        assertTrue(rendered.contains("[ERROR]"), rendered);
        assertTrue(rendered.contains("myext: boom"), rendered);
    }

    @Test
    void nullSourceAndMessageAreSubstitutedNotPropagated() {
        ExtensionOutputLog log = new ExtensionOutputLog();
        log.info(null, null);

        ExtensionOutputLog.Line line = log.getLines().get(0);
        assertEquals("extension", line.getSource());
        assertEquals("", line.getMessage());
    }

    @Test
    void bufferEvictsTheOldestLinesAtItsCap() {
        ExtensionOutputLog log = new ExtensionOutputLog();

        // Far more than the 2000-line cap: a misbehaving extension must not exhaust the heap.
        for (int i = 0; i < 50_000; i++) {
            log.info("noisy", "line " + i);
        }

        List<ExtensionOutputLog.Line> lines = log.getLines();
        assertTrue(lines.size() <= 2_000, "buffer grew past its cap: " + lines.size());
        // The retained window is the newest slice, so ordering within it is preserved.
        assertEquals("line 49999", lines.get(lines.size() - 1).getMessage());
        assertEquals("line 49998", lines.get(lines.size() - 2).getMessage());
    }

    @Test
    void clearEmptiesTheBuffer() {
        ExtensionOutputLog log = new ExtensionOutputLog();
        log.info("a", "b");
        log.clear();

        assertEquals(0, log.getLineCount());
        assertTrue(log.getLines().isEmpty());
    }

    @Test
    void listenersReceiveEveryLineUntilRemoved() {
        ExtensionOutputLog log = new ExtensionOutputLog();
        AtomicInteger seen = new AtomicInteger();
        java.util.function.Consumer<ExtensionOutputLog.Line> listener = l -> seen.incrementAndGet();

        log.addListener(listener);
        log.info("a", "one");
        log.info("a", "two");
        assertEquals(2, seen.get());

        log.removeListener(listener);
        log.info("a", "three");
        assertEquals(2, seen.get());
    }

    @Test
    void aThrowingListenerDoesNotStopLogging() {
        ExtensionOutputLog log = new ExtensionOutputLog();
        AtomicInteger survived = new AtomicInteger();
        log.addListener(l -> {
            throw new IllegalStateException("broken UI listener");
        });
        log.addListener(l -> survived.incrementAndGet());

        log.error("a", "important");

        assertEquals(1, survived.get(), "a failing listener must not block the others");
        assertEquals(1, log.getLineCount(), "the line must still be recorded");
    }

    @Test
    void nullListenerIsIgnored() {
        ExtensionOutputLog log = new ExtensionOutputLog();
        log.addListener(null);
        log.info("a", "b");
        assertEquals(1, log.getLineCount());
    }

    @Test
    void concurrentProducersAllGetLoggedWithoutCorruption() throws InterruptedException {
        ExtensionOutputLog log = new ExtensionOutputLog();
        int producers = 8;
        // Under the 2000-line cap, so nothing is evicted and the exact count is meaningful.
        int perProducer = 200;
        ExecutorService pool = Executors.newFixedThreadPool(producers);
        CountDownLatch done = new CountDownLatch(producers);
        try {
            for (int p = 0; p < producers; p++) {
                final int id = p;
                pool.submit(() -> {
                    for (int i = 0; i < perProducer; i++) {
                        log.info("ext" + id, "line " + i);
                    }
                    done.countDown();
                });
            }
            assertTrue(done.await(30, TimeUnit.SECONDS));
        } finally {
            pool.shutdownNow();
        }

        assertEquals(producers * perProducer, log.getLineCount(),
                "lines were lost or duplicated under concurrency");
        // Every producer's last line is present.
        for (int p = 0; p < producers; p++) {
            final int id = p;
            String last = "line " + (perProducer - 1);
            assertTrue(log.getLines().stream().anyMatch(l -> ("ext" + id).equals(l.getSource())
                    && last.equals(l.getMessage())), "producer " + id + " lost its tail");
        }
    }
}

package com.ironsuite.core;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for the central log buffer.
 * <p>
 * LoggerEngine is a singleton, so every test clears it before and after itself to
 * stay independent of ordering.
 */
class LoggerEngineTest {

    private LoggerEngine logger;
    private final List<LoggerEngine.LogListener> registered = new ArrayList<>();

    @BeforeEach
    void setUp() {
        logger = LoggerEngine.getInstance();
        logger.clear();
    }

    @AfterEach
    void tearDown() {
        registered.forEach(logger::removeListener);
        registered.clear();
        logger.clear();
    }

    private void register(LoggerEngine.LogListener listener) {
        logger.addListener(listener);
        registered.add(listener);
    }

    @Test
    void scrubsCredentialsAtIngestSoTheBufferNeverHoldsPlaintext() {
        LoggerEngine.LogEntry entry = logger.log(
                LoggerEngine.Severity.INFO, LoggerEngine.Source.PROXY,
                "Forwarded GET /me?access_token=tok_live_9988776655",
                "Authorization: Bearer sk-liveSecretValue123456\r\nHost: api.example.com");

        assertFalse(entry.message().contains("tok_live_9988776655"));
        assertFalse(entry.detail().contains("sk-liveSecretValue123456"));
        assertTrue(entry.message().contains("access_token=[REDACTED]"));
        assertTrue(entry.detail().contains("Authorization: [REDACTED]"));
        // Useful context survives.
        assertTrue(entry.message().contains("Forwarded GET /me"));
        assertTrue(entry.detail().contains("Host: api.example.com"));
    }

    @Test
    void redactionAlsoAppliesToTheJsonExport() throws Exception {
        logger.log(LoggerEngine.Severity.WARN, LoggerEngine.Source.SCANNER,
                "Reflected value", "Cookie: SESSION=deadbeefcafe1234");

        String json = logger.exportAsJson();
        assertFalse(json.contains("deadbeefcafe1234"));
        assertTrue(json.contains("[REDACTED]"));
    }

    @Test
    void exportWritesUtf8FileAndSurfacesFailures(@TempDir Path tmp) throws Exception {
        logger.log(LoggerEngine.Severity.INFO, LoggerEngine.Source.SYSTEM, "export test");

        File out = tmp.resolve("logs.json").toFile();
        logger.exportAsJson(out);

        assertTrue(out.isFile());
        String written = Files.readString(out.toPath(), StandardCharsets.UTF_8);
        assertTrue(written.contains("export test"));
        assertEquals(logger.exportAsJson(), written);

        // A failed export must throw rather than silently do nothing: a directory
        // path can never be written as a file.
        File unwritable = tmp.toFile();
        assertThrows(java.io.IOException.class, () -> logger.exportAsJson(unwritable));
    }

    @Test
    void sizeTracksBufferAndClearResetsIt() {
        assertEquals(0, logger.size());
        for (int i = 0; i < 25; i++) {
            logger.info(LoggerEngine.Source.SYSTEM, "entry " + i);
        }
        assertEquals(25, logger.size());
        assertEquals(25, logger.getAll().size());

        logger.clear();
        assertEquals(0, logger.size());
        assertEquals(0, logger.getAll().size());
    }

    @Test
    void sizeStaysConsistentUnderConcurrentProducers() throws Exception {
        int threads = 8;
        int perThread = 200;
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(threads);

        for (int t = 0; t < threads; t++) {
            new Thread(() -> {
                try {
                    start.await();
                    for (int i = 0; i < perThread; i++) {
                        logger.info(LoggerEngine.Source.PROXY, "concurrent");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                } finally {
                    done.countDown();
                }
            }, "log-producer-" + t).start();
        }

        start.countDown();
        assertTrue(done.await(30, TimeUnit.SECONDS), "producers did not finish");

        // The O(1) counter must agree with the actual deque contents.
        assertEquals(threads * perThread, logger.size());
        assertEquals(threads * perThread, logger.getAll().size());
    }

    @Test
    void listenersAreNotifiedAndAThrowingListenerCannotBreakLogging() {
        AtomicInteger goodCalls = new AtomicInteger();
        register(entry -> { throw new IllegalStateException("listener is broken"); });
        register(entry -> goodCalls.incrementAndGet());

        // If the broken listener propagated, this call itself fails the test.
        LoggerEngine.LogEntry entry =
                logger.log(LoggerEngine.Severity.INFO, LoggerEngine.Source.AI, "still logged");

        assertNotNull(entry);
        assertEquals(1, goodCalls.get(), "a broken listener must not starve the others");
        assertEquals(1, logger.size(), "the entry must still be buffered");
    }

    @Test
    void errorWithThrowableCapturesStackTraceAndNullThrowableIsSafe() {
        logger.error(LoggerEngine.Source.SCANNER, "boom",
                new IllegalArgumentException("bad input"));
        LoggerEngine.LogEntry withCause = logger.getAll().get(0);
        assertEquals(LoggerEngine.Severity.ERROR, withCause.severity());
        assertNotNull(withCause.detail());
        assertTrue(withCause.detail().contains("IllegalArgumentException"));
        assertTrue(withCause.detail().contains("bad input"));
        // A stack trace, not just toString().
        assertTrue(withCause.detail().contains("at "));

        assertDoesNotThrow(() -> logger.error(LoggerEngine.Source.SCANNER, "no cause", null));
        assertNull(logger.getAll().get(1).detail());
    }

    @Test
    void getEntriesReturnsTheMostRecentN() {
        for (int i = 0; i < 10; i++) {
            logger.info(LoggerEngine.Source.SYSTEM, "e" + i);
        }
        List<LoggerEngine.LogEntry> last3 = logger.getEntries(3);
        assertEquals(3, last3.size());
        assertEquals("e7", last3.get(0).message());
        assertEquals("e9", last3.get(2).message());

        // Asking for more than exists returns everything, not an error.
        assertEquals(10, logger.getEntries(500).size());
    }

    @Test
    void queriesFilterBySourceAndSeverity() {
        logger.info(LoggerEngine.Source.PROXY, "p1");
        logger.warn(LoggerEngine.Source.PROXY, "p2");
        logger.error(LoggerEngine.Source.SCANNER, "s1");

        assertEquals(2, logger.getBySource(LoggerEngine.Source.PROXY).size());
        assertEquals(1, logger.getBySeverity(LoggerEngine.Severity.ERROR).size());
        assertEquals(1, logger.getBySourceAndSeverity(
                LoggerEngine.Source.PROXY, LoggerEngine.Severity.WARN).size());
        assertEquals(1, logger.search("s1").size());
        assertEquals(0, logger.search("nothing-matches-this").size());
    }

    @Test
    void idsAreUniqueAndIncreasing() {
        LoggerEngine.LogEntry a = logger.log(LoggerEngine.Severity.INFO, LoggerEngine.Source.SYSTEM, "a");
        LoggerEngine.LogEntry b = logger.log(LoggerEngine.Severity.INFO, LoggerEngine.Source.SYSTEM, "b");
        assertTrue(b.id() > a.id());
    }
}

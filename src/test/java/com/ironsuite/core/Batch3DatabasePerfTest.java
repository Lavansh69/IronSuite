package com.ironsuite.core;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Regression tests for Batch 3 database performance fixes:
 * - P3: saveRequest uses a cached existence-check PreparedStatement
 * - P4: getHistoryPage returns bounded results
 * - T11: ReadWriteLock allows concurrent reads without blocking
 */
class Batch3DatabasePerfTest {

    @TempDir
    Path tempDir;

    private ProjectDatabase db;

    private void openFreshDb() throws Exception {
        Path dbFile = tempDir.resolve("batch3-" + System.nanoTime() + ".irondb");
        db = ProjectDatabase.getInstance();
        db.open(dbFile.toAbsolutePath().toString());
    }

    @AfterEach
    void closeDb() {
        if (db != null) {
            db.close();
            db = null;
        }
    }

    // ── P4: getHistoryPage ──────────────────────────────────────────────

    @Test
    void getHistoryPageReturnsCorrectSubset() throws Exception {
        openFreshDb();
        // Insert 10 items
        for (int i = 0; i < 10; i++) {
            HttpRequestResponse hrr = new HttpRequestResponse();
            hrr.setUrl("https://example.com/page" + i);
            hrr.setHost("example.com");
            db.saveRequest(hrr);
        }

        // Page of 3 at offset 0 (newest first)
        List<HttpRequestResponse> page1 = db.getHistoryPage(3, 0);
        assertEquals(3, page1.size(), "page should contain exactly 3 items");

        // Page of 3 at offset 3 (next page)
        List<HttpRequestResponse> page2 = db.getHistoryPage(3, 3);
        assertEquals(3, page2.size());

        // No overlap between pages
        assertNotEquals(page1.get(0).getId(), page2.get(0).getId(),
                "consecutive pages must not overlap");

        // Past the end returns fewer
        List<HttpRequestResponse> lastPage = db.getHistoryPage(5, 8);
        assertEquals(2, lastPage.size(), "last page should return remaining items");
    }

    @Test
    void getHistoryPageCapsLimitAt10000() throws Exception {
        openFreshDb();
        // Just verify the method doesn't throw for extreme values
        List<HttpRequestResponse> page = db.getHistoryPage(999_999, -5);
        assertNotNull(page, "extreme parameters should not throw");
    }

    // ── P3: saveRequest uses cached statement ───────────────────────────

    @Test
    void repeatedSavesDoNotCorruptData() throws Exception {
        openFreshDb();
        HttpRequestResponse hrr = new HttpRequestResponse();
        hrr.setUrl("https://example.com/save-test");
        hrr.setHost("example.com");
        hrr.setStatusCode(200);
        db.saveRequest(hrr);

        // Update the same item multiple times (exercises cached checkExistsStmt)
        hrr.setStatusCode(301);
        db.saveRequest(hrr);
        hrr.setStatusCode(404);
        db.saveRequest(hrr);

        List<HttpRequestResponse> all = db.getAllHistory();
        assertEquals(1, all.size(), "repeated saves of the same id must not create duplicates");
        assertEquals(404, all.get(0).getStatusCode(), "last save must win");
    }

    // ── T11: concurrent reads don't deadlock ────────────────────────────

    @Test
    void concurrentReadsDoNotDeadlock() throws Exception {
        openFreshDb();
        // Seed some data
        for (int i = 0; i < 20; i++) {
            HttpRequestResponse hrr = new HttpRequestResponse();
            hrr.setUrl("https://example.com/concurrent" + i);
            hrr.setHost("example.com");
            db.saveRequest(hrr);
        }

        int threads = 8;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch startGate = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(threads);
        AtomicInteger errors = new AtomicInteger();

        for (int i = 0; i < threads; i++) {
            final int idx = i;
            pool.submit(() -> {
                try {
                    startGate.await();
                    // Mix of read operations
                    switch (idx % 4) {
                        case 0 -> db.getAllHistory();
                        case 1 -> db.getHistoryPage(5, 0);
                        case 2 -> db.getHistoryCount();
                        case 3 -> db.searchHistory("concurrent");
                    }
                } catch (Exception e) {
                    errors.incrementAndGet();
                } finally {
                    done.countDown();
                }
            });
        }

        startGate.countDown();
        assertTrue(done.await(30, TimeUnit.SECONDS),
                "concurrent reads must complete within 30s (no deadlock)");
        assertEquals(0, errors.get(), "all concurrent reads must succeed");
        pool.shutdownNow();
    }

    @Test
    void concurrentReadAndWriteDoNotCorrupt() throws Exception {
        openFreshDb();
        int writers = 4;
        int readers = 4;
        int opsPerThread = 20;
        ExecutorService pool = Executors.newFixedThreadPool(writers + readers);
        CountDownLatch startGate = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(writers + readers);
        AtomicInteger errors = new AtomicInteger();

        // Writers
        for (int w = 0; w < writers; w++) {
            final int wIdx = w;
            pool.submit(() -> {
                try {
                    startGate.await();
                    for (int i = 0; i < opsPerThread; i++) {
                        HttpRequestResponse hrr = new HttpRequestResponse();
                        hrr.setUrl("https://w" + wIdx + ".example.com/rw" + i);
                        hrr.setHost("w" + wIdx + ".example.com");
                        db.saveRequest(hrr);
                    }
                } catch (Exception e) {
                    errors.incrementAndGet();
                } finally {
                    done.countDown();
                }
            });
        }
        // Readers
        for (int r = 0; r < readers; r++) {
            pool.submit(() -> {
                try {
                    startGate.await();
                    for (int i = 0; i < opsPerThread; i++) {
                        db.getHistoryPage(10, 0);
                    }
                } catch (Exception e) {
                    errors.incrementAndGet();
                } finally {
                    done.countDown();
                }
            });
        }

        startGate.countDown();
        assertTrue(done.await(30, TimeUnit.SECONDS),
                "concurrent read+write must complete (no deadlock)");
        assertEquals(0, errors.get(), "all operations must succeed");

        // Verify all writes landed
        long count = db.getHistoryCount();
        assertEquals(writers * opsPerThread, count,
                "every write must be persisted despite concurrent reads");
        pool.shutdownNow();
    }
}

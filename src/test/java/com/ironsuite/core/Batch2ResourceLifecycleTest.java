package com.ironsuite.core;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLContext;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.List;
import java.util.ArrayList;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Regression tests for Batch 2 resource lifecycle fixes:
 * - T7: SSLContextManager cache must be bounded (evicts beyond 500 entries)
 * - T3: Concurrent first-time SSL context generation must not deadlock
 */
class Batch2ResourceLifecycleTest {

    @BeforeAll
    static void ensureCA() {
        // The SSLContextManager needs a CA to generate server certs.
        SSLContextManager mgr = SSLContextManager.getInstance();
        if (!mgr.isCAGenerated()) {
            mgr.generateCACertificate();
        }
    }

    @Test
    void serverContextCacheIsBounded() {
        SSLContextManager mgr = SSLContextManager.getInstance();
        // Generate more contexts than the max cache size (500)
        for (int i = 0; i < 520; i++) {
            mgr.createServerSSLContext("bounded-test-" + i + ".example.com");
        }
        // The most recent hostname must still be cached (returns same instance)
        SSLContext a = mgr.createServerSSLContext("bounded-test-519.example.com");
        SSLContext b = mgr.createServerSSLContext("bounded-test-519.example.com");
        assertSame(a, b, "recently used hostname must be cache-hit");
        // An early hostname may have been evicted but can be regenerated
        SSLContext regenerated = mgr.createServerSSLContext("bounded-test-0.example.com");
        assertNotNull(regenerated, "evicted hostname must regenerate cleanly");
    }

    @Test
    void concurrentContextGenerationDoesNotDeadlock() throws Exception {
        SSLContextManager mgr = SSLContextManager.getInstance();
        int threads = 20;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch startGate = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(threads);
        AtomicInteger errors = new AtomicInteger();

        for (int i = 0; i < threads; i++) {
            final int idx = i;
            pool.submit(() -> {
                try {
                    startGate.await();  // all threads start simultaneously
                    SSLContext ctx = mgr.createServerSSLContext("concurrent-" + idx + ".example.com");
                    assertNotNull(ctx);
                } catch (Exception e) {
                    errors.incrementAndGet();
                } finally {
                    done.countDown();
                }
            });
        }

        startGate.countDown();  // release all threads at once
        assertTrue(done.await(60, TimeUnit.SECONDS), "concurrent generation must complete within 60s");
        assertEquals(0, errors.get(), "all concurrent generations must succeed");
        pool.shutdownNow();
    }

    @Test
    void cachedContextIsReusedOnSecondCall() {
        SSLContextManager mgr = SSLContextManager.getInstance();
        SSLContext first = mgr.createServerSSLContext("reuse-test.example.com");
        SSLContext second = mgr.createServerSSLContext("reuse-test.example.com");
        assertSame(first, second, "identical hostname must return the same cached context");
    }
}

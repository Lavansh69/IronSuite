package com.ironsuite.core;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The crawler is default-deny: nothing is fetched unless the operator's scope rules allow it.
 * These tests drive a real two-origin loopback setup so both halves of that promise are checked
 * over the wire — a crawl of an authorised seed reaches only authorised hosts, and an
 * unauthorised seed is refused without a single request leaving the engine.
 */
class CrawlerEngineScopeTest {

    private HttpServer inScopeServer;
    private HttpServer outOfScopeServer;

    @AfterEach
    void tearDown() {
        if (inScopeServer != null) inScopeServer.stop(0);
        if (outOfScopeServer != null) outOfScopeServer.stop(0);
    }

    private HttpServer start(String context, HttpHandler handler) throws IOException {
        HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        s.createContext(context, handler);
        s.start();
        return s;
    }

    private static void writeBody(HttpExchange ex, String body) throws IOException {
        byte[] b = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", "text/html; charset=utf-8");
        ex.sendResponseHeaders(200, b.length);
        try (OutputStream os = ex.getResponseBody()) { os.write(b); }
    }

    /** Listener that just releases a latch when the crawl finishes. */
    private static final class DoneListener implements CrawlerEngine.CrawlerListener {
        final CountDownLatch done = new CountDownLatch(1);
        final CountDownLatch errors = new CountDownLatch(1);
        volatile String error;

        @Override public void onUrlFound(String url, String source, int depth) { }
        @Override public void onPageCrawled(String url, int statusCode, int depth) { }
        @Override public void onComplete(int totalUrls, int totalPages) { done.countDown(); }
        @Override public void onError(String url, String err) { error = url + ": " + err; errors.countDown(); }
    }

    @Test
    void outOfScopeSeedIsNeverFetched() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        inScopeServer = start("/page", ex -> {
            hits.incrementAndGet();
            writeBody(ex, "<html>never</html>");
        });

        ScopeManager scope = ScopeManager.newTestInstance(); // no rules → nothing in scope
        CrawlerEngine engine = new CrawlerEngine();
        engine.setScopeManager(scope);
        engine.setRequestDelay(0);
        engine.setMaxPages(2);
        DoneListener listener = new DoneListener();
        engine.addListener(listener);

        engine.start("http://127.0.0.1:" + inScopeServer.getAddress().getPort() + "/page", 2, 2);

        assertTrue(listener.done.await(15, TimeUnit.SECONDS),
                "a refused crawl must still report completion");
        assertEquals(0, hits.get(), "no request may be sent to an out-of-scope seed");
        assertNotNull(listener.error, "the operator should be told why the crawl did nothing");
        assertTrue(listener.error.contains("scope"), "error should mention scope: " + listener.error);
    }

    @Test
    void inScopeCrawlStaysInsideTheScope() throws Exception {
        AtomicInteger blockedHits = new AtomicInteger();
        outOfScopeServer = start("/blocked", ex -> {
            blockedHits.incrementAndGet();
            writeBody(ex, "<html>must not be crawled</html>");
        });
        final int blockedPort = outOfScopeServer.getAddress().getPort();

        AtomicInteger allowedHits = new AtomicInteger();
        inScopeServer = start("/allowed", ex -> {
            allowedHits.incrementAndGet();
            // A same-host link (re-crawled until maxPages) plus a link off the scope.
            writeBody(ex, "<html><a href=\"/allowed?p=" + allowedHits.get() + "\">again</a>"
                    + "<a href=\"http://127.0.0.1:" + blockedPort + "/blocked\">blocked</a></html>");
        });
        int allowedPort = inScopeServer.getAddress().getPort();

        ScopeManager scope = ScopeManager.newTestInstance();
        scope.addIncludeRule("http://127\\.0\\.0\\.1:" + allowedPort + "(/.*)?");

        CrawlerEngine engine = new CrawlerEngine();
        engine.setScopeManager(scope);
        engine.setRequestDelay(0);
        engine.setMaxPages(3);
        DoneListener listener = new DoneListener();
        engine.addListener(listener);

        engine.start("http://127.0.0.1:" + allowedPort + "/allowed", 3, 2);

        assertTrue(listener.done.await(30, TimeUnit.SECONDS), "crawl did not complete in time");
        assertTrue(allowedHits.get() >= 1, "the in-scope seed must be crawled");
        assertEquals(0, blockedHits.get(),
                "a link outside the scope must never be followed");
    }

    @Test
    void scopeEnforcementCanBeTurnedOffForDeliberatelyWideCrawls() throws Exception {
        AtomicInteger hits = new AtomicInteger();
        inScopeServer = start("/wide", ex -> {
            hits.incrementAndGet();
            writeBody(ex, "<html><a href=\"/wide?x=1\">link</a></html>");
        });

        CrawlerEngine engine = new CrawlerEngine();
        engine.setScopeManager(ScopeManager.newTestInstance()); // still default-deny
        engine.setScopeEnforced(false);                         // …but the operator opted out
        engine.setRequestDelay(0);
        engine.setMaxPages(1);
        DoneListener listener = new DoneListener();
        engine.addListener(listener);

        engine.start("http://127.0.0.1:" + inScopeServer.getAddress().getPort() + "/wide", 2, 2);

        assertTrue(listener.done.await(15, TimeUnit.SECONDS));
        assertEquals(1, hits.get(), "with enforcement off the seed host filter applies instead");
    }

    @Test
    void concurrentStartIsRejectedAtomically() throws Exception {
        inScopeServer = start("/slow", exchange -> {
            try { Thread.sleep(2000); } catch (InterruptedException ignored) {}
            byte[] body = "<html></html>".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) { os.write(body); }
        });
        int port = inScopeServer.getAddress().getPort();
        String url = "http://127.0.0.1:" + port + "/slow";

        ScopeManager scope = ScopeManager.newTestInstance();
        scope.addIncludeRule("http://127\\.0\\.0\\.1.*");

        CrawlerEngine engine = new CrawlerEngine();
        engine.setScopeManager(scope);
        engine.setRequestDelay(0);
        engine.setMaxPages(5);

        engine.start(url, 1, 2);
        assertTrue(engine.isRunning(), "first start should succeed");

        // Second start while running must be rejected
        engine.start(url, 1, 2);
        // Engine should still be running (not corrupted by double start)
        assertTrue(engine.isRunning(), "engine must remain running after rejected second start");

        engine.stop();
    }
}

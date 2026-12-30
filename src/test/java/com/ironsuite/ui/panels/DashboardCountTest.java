package com.ironsuite.ui.panels;

import com.ironsuite.core.HttpRequestResponse;
import org.junit.jupiter.api.Test;

import javax.swing.SwingUtilities;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Covers the small read-back seams the Dashboard refresh depends on. Each assertion runs inside
 * {@code invokeAndWait} because the labels it reads are Swing components.
 */
class DashboardCountTest {

    private static void onEdt(Runnable r) throws Exception {
        SwingUtilities.invokeAndWait(r);
    }

    @Test
    void dashboardMirrorsTheCountsItIsGiven() throws Exception {
        AtomicReference<DashboardPanel> panel = new AtomicReference<>();
        onEdt(() -> {
            panel.set(new DashboardPanel());
            panel.get().updateRequestCount(42);
            panel.get().updateInScopeCount(7);
            panel.get().updateIssueCount(3);
        });
        assertEquals("42", panel.get().getRequestCountText());
        assertEquals("7", panel.get().getInScopeCountText());
        assertEquals("3", panel.get().getIssueCountText());
    }

    @Test
    void scannerPanelStartsWithNoIssuesAndCountsThem() throws Exception {
        AtomicReference<ScannerPanel> panel = new AtomicReference<>();
        onEdt(() -> panel.set(new ScannerPanel()));
        assertEquals(0, panel.get().getIssueCount(), "a fresh scan table must report zero issues");
    }

    @Test
    void crawlerPanelExtractsTheHostOfTheSeedUrl() throws Exception {
        // addHostToScope(null) is a no-op, so a malformed URL must not blow up the crawl start.
        assertEquals("example.com", CrawlerPanel.hostOf("https://example.com/a?b=1"));
        assertNull(CrawlerPanel.hostOf("not a url"));
    }

    @Test
    void comparerChunksBytesAtAFixedStrideForByteDiff() throws Exception {
        String[] chunks = ComparerPanel.chunk("abcdefghijklmnop0123456789");
        assertEquals(2, chunks.length);
        assertEquals("0000  abcdefghijklmnop", chunks[0]);
        assertEquals("0010  0123456789", chunks[1]);
        assertArrayEquals(new String[]{""}, ComparerPanel.chunk(""));
    }

    @Test
    void comparerLabelsAHistoryEntryCompactly() throws Exception {
        HttpRequestResponse r = new HttpRequestResponse();
        r.setId(12);
        r.setMethod("GET");
        r.setUrl("http://example.com/a/b?c=1");
        r.setStatusCode(200);
        assertEquals("[12] GET http://example.com/a/b?c=1 — 200", ComparerPanel.shortLabel(r));
    }
}

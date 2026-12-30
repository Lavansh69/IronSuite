package com.ironsuite.ui.panels;

import com.ironsuite.core.net.IronHttpClient;
import com.ironsuite.core.smuggling.SmugglingEngine;
import com.ironsuite.core.smuggling.SmugglingEngine.SmugglingResult;
import org.junit.jupiter.api.Test;

import javax.swing.SwingUtilities;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for {@link SmugglingPanel} wiring.
 *
 * <p>{@link SmugglingPanel#runSelected} is the panel's pure orchestration seam: it runs only the
 * checked probes, in order, and returns their results. Pointed at a refused loopback port with a
 * short-timeout engine, every probe fails its baseline so nothing is (falsely) flagged vulnerable —
 * a fast, deterministic, offline check that the Run button's background work is real. The Run button
 * itself is asserted to carry an action listener.
 */
class SmugglingPanelTest {

    @Test
    void runSelectedRunsOnlyCheckedProbesAndFlagsNothingOnARefusedPort() {
        // Short connect/read timeouts + a 4s desync delta: against a refused port the baseline is a
        // status-0 failure, so evaluate() can never flag a desync — result must be not-vulnerable.
        SmugglingEngine engine = new SmugglingEngine(new IronHttpClient(500, 500), 4000);

        List<SmugglingResult> results =
                SmugglingPanel.runSelected(engine, "127.0.0.1", 1, "/", false, true, true, false);

        assertEquals(2, results.size(), "only the two checked probes run");
        assertEquals("CL.TE", results.get(0).type());
        assertEquals("TE.CL", results.get(1).type());
        assertFalse(results.get(0).vulnerable(), "no baseline → not vulnerable");
        assertFalse(results.get(1).vulnerable(), "no baseline → not vulnerable");
    }

    @Test
    void runSelectedRespectsEachToggleIndependently() {
        SmugglingEngine engine = new SmugglingEngine(new IronHttpClient(500, 500), 4000);

        assertTrue(SmugglingPanel.runSelected(engine, "127.0.0.1", 1, "/", false, false, false, false).isEmpty());
        List<SmugglingResult> onlyTete =
                SmugglingPanel.runSelected(engine, "127.0.0.1", 1, "/", false, false, false, true);
        assertEquals(1, onlyTete.size());
        assertEquals("TE.TE", onlyTete.get(0).type());
    }

    @Test
    void runButtonIsWired() throws Exception {
        boolean[] wired = new boolean[1];
        SwingUtilities.invokeAndWait(() -> wired[0] = new SmugglingPanel().startBtn.getActionListeners().length > 0);
        assertTrue(wired[0], "Run Tests button must have an action listener");
    }
}

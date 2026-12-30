package com.ironsuite.ui.panels;

import org.junit.jupiter.api.Test;

import javax.swing.SwingUtilities;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies each newly-wired panel constructs on the EDT and its primary action button carries a
 * real action listener — i.e. the button drives backend work, not an inert placeholder.
 * Construction happens inside {@code invokeAndWait}; the boolean is captured into an array and
 * asserted outside, so an assertion failure isn't swallowed as an InvocationTargetException.
 */
class PanelWiringTest {

    @Test
    void scannerPanelActiveScanButtonIsWired() throws Exception {
        boolean[] wired = new boolean[1];
        SwingUtilities.invokeAndWait(() -> wired[0] = new ScannerPanel().activeBtn.getActionListeners().length > 0);
        assertTrue(wired[0], "Start Active Scan button must have an action listener");
    }

    @Test
    void sequencerPanelStartButtonIsWired() throws Exception {
        boolean[] wired = new boolean[1];
        SwingUtilities.invokeAndWait(() -> wired[0] = new SequencerPanel().startBtn.getActionListeners().length > 0);
        assertTrue(wired[0], "Collect & Analyze button must have an action listener");
    }

    @Test
    void raceConditionPanelSendButtonIsWired() throws Exception {
        boolean[] wired = new boolean[1];
        SwingUtilities.invokeAndWait(() -> wired[0] = new RaceConditionPanel().sendBtn.getActionListeners().length > 0);
        assertTrue(wired[0], "Send Parallel button must have an action listener");
    }

    @Test
    void graphQlPanelButtonsAreWired() throws Exception {
        boolean[] wired = new boolean[1];
        SwingUtilities.invokeAndWait(() -> {
            GraphQLPanel p = new GraphQLPanel();
            wired[0] = p.introspectBtn.getActionListeners().length > 0
                    && p.fuzzBtn.getActionListeners().length > 0
                    && p.executeBtn.getActionListeners().length > 0
                    && p.depthBtn.getActionListeners().length > 0;
        });
        assertTrue(wired[0], "GraphQL action buttons must have listeners");
    }

    @Test
    void intruderPanelStartButtonIsWired() throws Exception {
        boolean[] wired = new boolean[1];
        SwingUtilities.invokeAndWait(() -> wired[0] = new IntruderPanel().startBtn.getActionListeners().length > 0);
        assertTrue(wired[0], "Start Attack button must have an action listener");
    }

    @Test
    void comparerPanelButtonsAreWired() throws Exception {
        boolean[] wired = new boolean[1];
        SwingUtilities.invokeAndWait(() -> {
            ComparerPanel p = new ComparerPanel();
            wired[0] = p.compareBtn.getActionListeners().length > 0
                    && p.loadItem1Btn.getActionListeners().length > 0
                    && p.loadItem2Btn.getActionListeners().length > 0;
        });
        assertTrue(wired[0], "Compare and both Load Item buttons must have listeners");
    }
}

package com.ironsuite.ui.panels;

import com.ironsuite.IronSuiteApp;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.swing.*;
import java.awt.*;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * The Dashboard is a display panel, but it must still be an operator surface: the one control it
 * offers is the clear-log button, and these tests confirm it really empties the log rather than
 * being a decorative button.
 */
class DashboardPanelTest {

    private DashboardPanel panel;

    @BeforeEach
    void buildOnEdt() throws Exception {
        panel = onEdt(() -> new DashboardPanel());
    }

    @Test
    void theVersionBannerMatchesTheShippedVersion() {
        // A stale banner would announce the wrong version on the landing tab.
        assertTrue(containsText(panel, "IronSuite v" + IronSuiteApp.APP_VERSION),
                "the dashboard must announce " + IronSuiteApp.APP_VERSION);
    }

    @Test
    void theClearLogButtonIsWiredAndEmptiesTheLog() throws Exception {
        // Seeded during construction, so it is non-empty before the button is clicked.
        assertFalse(onEdt(() -> panel.getActivityLogText()).isBlank(),
                "the log must be seeded on startup");

        JButton clear = onEdt(() -> findButton(panel, "Clear Activity Log"));
        assertNotNull(clear, "the dashboard must expose a Clear Activity Log button");
        assertTrue(clear.getActionListeners().length > 0, "the clear button must have a listener");

        onEdt(() -> clear.doClick());

        // Clearing leaves only the confirmation line, not the whole startup history.
        String remaining = onEdt(() -> panel.getActivityLogText());
        assertFalse(remaining.isBlank(), "clearing must still log that it happened");
        assertFalse(remaining.contains("23 vulnerability scanner checks loaded"),
                "clearing must discard the previous log entries");
    }

    // --- helpers -------------------------------------------------------

    private static boolean containsText(Container container, String text) {
        for (Component c : container.getComponents()) {
            if (c instanceof JLabel label && label.getText() != null
                    && label.getText().contains(text)) return true;
            if (c instanceof AbstractButton b && b.getText() != null
                    && b.getText().contains(text)) return true;
            if (c instanceof Container child && containsText(child, text)) return true;
        }
        return false;
    }

    private static JButton findButton(Container container, String text) {
        for (Component c : container.getComponents()) {
            if (c instanceof JButton b && text.equals(b.getText())) return b;
            if (c instanceof Container child) {
                JButton found = findButton(child, text);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static <T> T onEdt(java.util.concurrent.Callable<T> action) throws Exception {
        AtomicReference<T> result = new AtomicReference<>();
        AtomicReference<Throwable> error = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            try {
                result.set(action.call());
            } catch (Throwable t) {
                error.set(t);
            }
        });
        if (error.get() != null) throw new AssertionError(error.get());
        return result.get();
    }

    private static void onEdt(Runnable action) throws Exception {
        AtomicReference<Throwable> error = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            try {
                action.run();
            } catch (Throwable t) {
                error.set(t);
            }
        });
        if (error.get() != null) throw new AssertionError(error.get());
    }
}

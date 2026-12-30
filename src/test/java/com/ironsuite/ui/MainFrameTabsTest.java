package com.ironsuite.ui;

import com.ironsuite.ui.panels.WebSocketPanel;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.swing.*;
import javax.swing.event.ListSelectionListener;
import java.awt.*;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Phase 6 verification of the whole window: builds the real {@link MainFrame} the way the
 * application builds it and walks every tab, so a tab that is an empty placeholder or whose buttons
 * were never wired is caught here rather than looking finished in the UI.
 * <p>
 * The frame is constructed on the EDT and every result is captured out of it, so a failure surfaces
 * as an assertion and not as a swallowed InvocationTargetException.
 */
class MainFrameTabsTest {

    private static final int EXPECTED_TAB_COUNT = 26;

    private MainFrame frame;
    private JTabbedPane tabs;

    @BeforeEach
    void buildWindowOnEdt() throws Exception {
        AtomicReference<MainFrame> built = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> built.set(new MainFrame()));
        frame = built.get();
        tabs = findTabbedPane(frame);
        assertNotNull(tabs, "the main window must contain a JTabbedPane");
    }

    @AfterEach
    void disposeWindow() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
            if (frame != null) frame.dispose();
        });
    }

    @Test
    void everyExpectedTabIsPresentWithAPanelBehindIt() {
        assertEquals(EXPECTED_TAB_COUNT, tabs.getTabCount(),
                "tab count: " + tabTitles());
        for (int i = 0; i < tabs.getTabCount(); i++) {
            String title = tabs.getTitleAt(i);
            Component panel = tabs.getComponentAt(i);
            assertNotNull(panel, "tab " + title + " has no panel");
            assertTrue(panel instanceof JPanel, "tab " + title + " must hold a panel");
            assertTrue(((Container) panel).getComponentCount() > 0,
                    "tab " + title + " is an empty placeholder panel");
            assertFalse(tabs.getToolTipTextAt(i).isBlank(),
                    "tab " + title + " has no tooltip describing it");
        }
    }

    @Test
    void tabTitlesAreUnique() {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < tabs.getTabCount(); i++) {
            String title = tabs.getTitleAt(i).strip();
            assertFalse(title.isEmpty(), "tab " + i + " has no title");
            assertTrue(seen.add(title), "duplicate tab title: " + title);
        }
    }

    /**
     * A tab whose buttons carry no listeners is inert: clicking it would do nothing while the UI
     * looked complete. Any single listener-bearing widget counts, because that is what makes the tab
     * an operator can act on.
     */
    @Test
    void everyTabHasAWiredInteractiveWidget() {
        List<String> dead = new ArrayList<>();
        for (int i = 0; i < tabs.getTabCount(); i++) {
            Component panel = tabs.getComponentAt(i);
            if (!hasInteractiveWidget(panel)) dead.add(tabs.getTitleAt(i));
        }
        assertTrue(dead.isEmpty(), "tabs with no wired interactive widget: " + dead);
    }

    @Test
    void theWebSocketTabIsTheLiveTransportPanel() {
        int index = -1;
        for (int i = 0; i < tabs.getTabCount(); i++) {
            if (tabs.getTitleAt(i).contains("WebSocket")) index = i;
        }
        assertNotEquals(-1, index, "there must be a WebSocket tab");
        Component panel = tabs.getComponentAt(index);
        assertInstanceOf(WebSocketPanel.class, panel,
                "the WebSocket tab must hold " + WebSocketPanel.class.getSimpleName());
        // The panel's capture surface is what the tab is for: without tables the tab would be a shell
        // with no way to see connections or frames.
        assertTrue(containsComponent(panel, JTable.class),
                "the WebSocket panel must contain the connections/frames tables");
    }

    // --- helpers -------------------------------------------------------

    private String tabTitles() {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < tabs.getTabCount(); i++) {
            if (i > 0) sb.append(", ");
            sb.append(tabs.getTitleAt(i));
        }
        return sb.append("]").toString();
    }

    private static JTabbedPane findTabbedPane(Container container) {
        for (Component c : container.getComponents()) {
            if (c instanceof JTabbedPane pane) return pane;
            if (c instanceof Container child) {
                JTabbedPane found = findTabbedPane(child);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static boolean containsComponent(Component component, Class<? extends Component> type) {
        if (type.isInstance(component)) return true;
        if (component instanceof Container container) {
            for (Component child : container.getComponents()) {
                if (containsComponent(child, type)) return true;
            }
        }
        return false;
    }

    /** A widget the operator can act on, i.e. one that has at least one listener attached. */
    private static boolean hasInteractiveWidget(Component component) {
        if (isInteractive(component)) return true;
        if (component instanceof Container container) {
            for (Component child : container.getComponents()) {
                if (hasInteractiveWidget(child)) return true;
            }
        }
        return false;
    }

    private static boolean isInteractive(Component c) {
        if (c instanceof AbstractButton b) return b.getActionListeners().length > 0;
        if (c instanceof JComboBox<?> cb) return cb.getActionListeners().length > 0;
        if (c instanceof JList<?> l) return l.getListSelectionListeners().length > 0;
        if (c instanceof JTable t) return t.getListeners(ListSelectionListener.class).length > 0;
        if (c instanceof JTree tr) return tr.getTreeSelectionListeners().length > 0;
        return false;
    }
}

package com.ironsuite.ui.panels;

import com.ironsuite.core.WebSocketHandler;
import com.ironsuite.core.WebSocketHandler.Direction;
import com.ironsuite.core.WebSocketHandler.Opcode;
import com.ironsuite.core.WebSocketHandler.WebSocketConnection;
import com.ironsuite.core.WebSocketHandler.WebSocketFrame;
import com.ironsuite.ui.panels.WebSocketPanel.FrameRef;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.swing.*;
import java.awt.*;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests that {@link WebSocketPanel} is a live view over {@link WebSocketHandler}: frames pushed into
 * the handler must appear in the tables, and the toolbar buttons must really act on it. The panel is
 * built on the EDT the way the application builds it, and results are captured out of the EDT so a
 * failing assertion surfaces instead of being swallowed as an InvocationTargetException.
 */
class WebSocketPanelTest {

    private WebSocketPanel panel;
    private WebSocketHandler handler;

    @BeforeEach
    void buildPanelOnEdt() throws Exception {
        panel = onEdt(() -> new WebSocketPanel());
        // The panel owns its handler; the tests drive it through that same capture surface.
        handler = panel.handler;
    }

    @AfterEach
    void clearEdtQueue() throws Exception {
        // Drain anything the listener queued with invokeLater so it cannot leak into the next test.
        onEdt(() -> null);
    }

    @Test
    void theToolbarButtonsAreWired() throws Exception {
        // A button with no listener would silently do nothing when clicked — the whole feature would
        // be dead while looking complete.
        assertTrue(buttonWired("Connect"), "Connect must act on the URL field");
        assertTrue(buttonWired("Disconnect"), "Disconnect must close the connection");
        assertTrue(buttonWired("Clear"), "Clear must discard the history");
        assertTrue(buttonWired("Send Text"), "Send Text must send a frame");
        assertTrue(buttonWired("Send Binary"), "Send Binary must send a frame");
    }

    @Test
    void aConnectionPushedIntoTheHandlerAppearsInTheTable() throws Exception {
        assertEquals(0, panel.connectionsModel.getRowCount());
        WebSocketConnection conn = handler.openConnection("ws://t.example/ws", "t.example");
        onEdt(() -> {});

        assertEquals(1, panel.connectionsModel.getRowCount());
        assertEquals(conn.getId(), panel.connectionsModel.getValueAt(0, 0));
        assertEquals("t.example", panel.connectionsModel.getValueAt(0, 1));
        assertEquals("open", panel.connectionsModel.getValueAt(0, 4));
    }

    @Test
    void framesAppearForTheSelectedConnectionOnly() throws Exception {
        WebSocketConnection a = handler.openConnection("ws://a.example/ws", "a.example");
        WebSocketConnection b = handler.openConnection("ws://b.example/ws", "b.example");
        onEdt(() -> {});

        pushFrame(a.getId(), Direction.CLIENT_TO_SERVER, Opcode.TEXT, "to A".getBytes());
        pushFrame(b.getId(), Direction.SERVER_TO_CLIENT, Opcode.TEXT, "to B".getBytes());

        // Selecting a connection is what decides which frames the table shows.
        selectConnection(b.getId());
        assertEquals(1, panel.framesModel.getRowCount(), "only the selected connection's frames show");
        WebSocketFrame shown = frameFrom(panel.framesModel.getValueAt(0, 0), b);
        assertNotNull(shown);
        assertEquals("to B", shown.getPayloadAsText());
        assertEquals(Direction.SERVER_TO_CLIENT, shown.getDirection());

        selectConnection(a.getId());
        assertEquals(1, panel.framesModel.getRowCount());
        shown = frameFrom(panel.framesModel.getValueAt(0, 0), a);
        assertEquals("to A", shown.getPayloadAsText());
    }

    @Test
    void theFirstConnectionIsSelectedAutomaticallySoLiveTrafficIsVisible() throws Exception {
        WebSocketConnection conn = handler.openConnection("ws://t.example/ws", "t.example");
        onEdt(() -> {});
        pushFrame(conn.getId(), Direction.SERVER_TO_CLIENT, Opcode.TEXT, "first frame".getBytes());

        // Without auto-selection the frame table would stay empty until the operator clicked a row,
        // which reads as a broken capture.
        assertEquals(conn.getId(), panel.selectedConnectionId.get());
        assertEquals(1, panel.framesModel.getRowCount());
    }

    @Test
    void selectingAFrameShowsItsPayloadAsText() throws Exception {
        WebSocketConnection conn = handler.openConnection("ws://t.example/ws", "t.example");
        onEdt(() -> {});
        pushFrame(conn.getId(), Direction.SERVER_TO_CLIENT, Opcode.TEXT, "payload text".getBytes());
        selectConnection(conn.getId());

        onEdt(() -> panel.framesTable.setRowSelectionInterval(0, 0));
        assertEquals("payload text", panel.payloadArea.getText());
    }

    @Test
    void theHexToggleSwitchTheViewerToBytes() throws Exception {
        WebSocketConnection conn = handler.openConnection("ws://t.example/ws", "t.example");
        onEdt(() -> {});
        pushFrame(conn.getId(), Direction.SERVER_TO_CLIENT, Opcode.BINARY,
                new byte[]{(byte) 0xAB, (byte) 0xCD});
        selectConnection(conn.getId());
        onEdt(() -> panel.framesTable.setRowSelectionInterval(0, 0));

        // Text view first: raw bytes rendered as UTF-8 are not the hex the operator wants for a
        // binary frame.
        assertNotEquals("ab cd", panel.payloadArea.getText());
        // setSelected alone does not fire the checkbox's action, so the toggle must be clicked.
        onEdt(() -> panel.hexCheckBox.doClick());
        assertEquals("ab cd", panel.payloadArea.getText(),
                "the hex checkbox must switch the viewer to bytes");
    }

    @Test
    void aCommentIsStoredOnTheSelectedFrame() throws Exception {
        WebSocketConnection conn = handler.openConnection("ws://t.example/ws", "t.example");
        onEdt(() -> {});
        pushFrame(conn.getId(), Direction.CLIENT_TO_SERVER, Opcode.TEXT, "annotated".getBytes());
        selectConnection(conn.getId());
        onEdt(() -> panel.framesTable.setRowSelectionInterval(0, 0));

        onEdt(() -> {
            panel.commentField.setText("evidence of XSS");
            panel.commentButton.doClick();
        });

        WebSocketFrame frame = frameFrom(panel.framesModel.getValueAt(0, 0), conn);
        assertEquals("evidence of XSS", frame.getComment());
        // The comment column is what makes the annotation visible in the table.
        assertEquals("evidence of XSS", panel.framesModel.getValueAt(0, 6));
    }

    @Test
    void commentingWithoutASelectionReportsInsteadOfFailingSilently() throws Exception {
        handler.openConnection("ws://t.example/ws", "t.example");
        onEdt(() -> panel.commentButton.doClick());

        // Nothing is selected, so no frame gained a comment.
        for (WebSocketConnection c : handler.getConnections().values()) {
            for (WebSocketFrame f : c.getFrames()) assertNull(f.getComment());
        }
        assertTrue(panel.statusLabel.getText().contains("select a frame"),
                "status was: " + panel.statusLabel.getText());
    }

    @Test
    void theInterceptCheckboxFlipsTheHandlerState() throws Exception {
        assertFalse(handler.isInterceptEnabled());
        onEdt(() -> panel.interceptCheckBox.doClick());
        assertTrue(handler.isInterceptEnabled());
    }

    @Test
    void clearDiscardsEverythingTheTablesShow() throws Exception {
        WebSocketConnection conn = handler.openConnection("ws://t.example/ws", "t.example");
        onEdt(() -> {});
        pushFrame(conn.getId(), Direction.CLIENT_TO_SERVER, Opcode.TEXT, "doomed".getBytes());
        assertEquals(1, panel.connectionsModel.getRowCount());
        assertEquals(1, panel.framesModel.getRowCount());

        onEdt(() -> panel.clearButton.doClick());

        assertEquals(0, panel.connectionsModel.getRowCount());
        assertEquals(0, panel.framesModel.getRowCount());
        assertTrue(handler.getConnections().isEmpty());
        assertTrue(handler.getHistory().isEmpty());
    }

    @Test
    void sendingWithNoOpenConnectionReportsRatherThanPretendingSuccess() throws Exception {
        onEdt(() -> {
            panel.sendField.setText("hello");
            panel.sendTextButton.doClick();
        });
        // No client exists yet, so the status line must say so instead of reporting a send.
        assertTrue(panel.statusLabel.getText().contains("connect"),
                "status was: " + panel.statusLabel.getText());
    }

    @Test
    void aNonWebSocketUrlIsRejectedBeforeConnecting() throws Exception {
        onEdt(() -> {
            panel.urlField.setText("http://t.example/ws");
            panel.connectButton.doClick();
        });
        // The rejection happens on the connect thread, so the status arrives a moment later.
        String status = null;
        for (int i = 0; i < 40; i++) {
            status = readStatus();
            if (status != null && status.contains("connect failed")) break;
            Thread.sleep(50);
        }
        assertNotNull(status);
        assertTrue(status.contains("connect failed"), "status was: " + status);
    }

    // --- helpers -------------------------------------------------------

    /**
     * Fires an event into the handler and then waits for the EDT to drain. The listener hops to the
     * EDT with invokeLater, so asserting without this pump would race the table update and fail
     * even when the panel is correct.
     */
    private void pushFrame(String connectionId, Direction direction, Opcode opcode, byte[] payload)
            throws Exception {
        handler.interceptFrame(connectionId, direction, opcode, payload, true, true);
        onEdt(() -> {
            // A no-op on the EDT forces every queued invokeLater ahead of it to run first.
        });
    }

    private boolean buttonWired(String label) throws Exception {
        return onEdt(() -> findButton(panel, label));
    }

    private boolean findButton(Container container, String label) {
        for (Component c : container.getComponents()) {
            if (c instanceof JButton b) {
                // The toolbar labels carry a leading glyph ("▶ Connect"), so compare against the
                // text with any leading non-alphanumeric characters stripped.
                String text = b.getText().replaceAll("^\\P{Alnum}+", "");
                if (label.equals(text)) {
                    return b.getActionListeners().length > 0;
                }
            }
            if (c instanceof Container child && findButton(child, label)) return true;
        }
        return false;
    }

    private void selectConnection(String id) throws Exception {
        onEdt(() -> {
            for (int i = 0; i < panel.connectionsModel.getRowCount(); i++) {
                if (id.equals(panel.connectionsModel.getValueAt(i, 0))) {
                    panel.connectionsTable.setRowSelectionInterval(i, i);
                    return null;
                }
            }
            fail("no connection row for " + id);
            return null;
        });
    }

    private WebSocketFrame frameFrom(Object handle, WebSocketConnection conn) {
        if (!(handle instanceof FrameRef ref)) return null;
        for (WebSocketFrame f : conn.getFrames()) {
            if (f.getId() == ref.id()) return f;
        }
        return null;
    }

    private String readStatus() throws Exception {
        return onEdt(() -> panel.statusLabel.getText());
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

package com.ironsuite.ui.panels;

import com.ironsuite.core.WebSocketClient;
import com.ironsuite.core.WebSocketHandler;
import com.ironsuite.core.WebSocketHandler.Direction;
import com.ironsuite.core.WebSocketHandler.Opcode;
import com.ironsuite.core.WebSocketHandler.WebSocketConnection;
import com.ironsuite.core.WebSocketHandler.WebSocketFrame;
import com.ironsuite.ui.Theme;

import javax.swing.*;
import javax.swing.event.ListSelectionEvent;
import javax.swing.table.DefaultTableModel;
import org.fife.ui.rsyntaxtextarea.RSyntaxTextArea;
import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;

/**
 * WebSocket transport testing: opens a client connection to a {@code ws://} or {@code wss://} URL,
 * shows every frame that flows in either direction, and lets the operator send arbitrary frames and
 * annotate captured ones. The capture itself lives in {@link WebSocketHandler}, which is what the
 * proxy will eventually feed as well; this panel is a view over it.
 * <p>
 * Connecting blocks for up to ten seconds, so it runs on a background executor — never on the EDT.
 * Every frame notification arrives on the Netty event loop and is handed to the Swing models with
 * {@code invokeLater}, because mutating a table model from any other thread is undefined.
 */
public class WebSocketPanel extends JPanel {

    private static final SimpleDateFormat TIME_FMT = new SimpleDateFormat("HH:mm:ss.SSS");

    final WebSocketHandler handler;

    JTextField urlField;
    JButton connectButton;
    JButton disconnectButton;
    JCheckBox interceptCheckBox;
    JButton clearButton;

    JTable connectionsTable;
    DefaultTableModel connectionsModel;
    JTable framesTable;
    DefaultTableModel framesModel;

    JTextField sendField;
    JButton sendTextButton;
    JButton sendBinaryButton;

    JCheckBox hexCheckBox;
    RSyntaxTextArea payloadArea;
    JTextField commentField;
    JButton commentButton;

    JLabel statusLabel;

    final AtomicReference<String> selectedConnectionId = new AtomicReference<>();

    /** One background thread is enough: only one client connection is open at a time. */
    private final ExecutorService connectExecutor = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "WebSocketPanel-connect");
        t.setDaemon(true);
        return t;
    });

    private volatile WebSocketClient client;

    public WebSocketPanel() {
        this(new WebSocketHandler());
    }

    public WebSocketPanel(WebSocketHandler handler) {
        if (handler == null) throw new IllegalArgumentException("handler must not be null");
        this.handler = handler;
        setLayout(new BorderLayout(8, 8));
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        setOpaque(false);

        add(buildToolbar(), BorderLayout.NORTH);

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                Theme.createStyledScrollPane(buildConnectionsPanel()),
                Theme.createStyledScrollPane(buildFramesPanel()));
        split.setDividerLocation(320);
        split.setContinuousLayout(true);
        split.setBackground(Theme.BG_DARK);
        split.setBorder(BorderFactory.createEmptyBorder());
        add(split, BorderLayout.CENTER);

        add(buildStatusBar(), BorderLayout.SOUTH);

        // The handler fires on whichever thread delivered the frame; hop to the EDT before
        // touching any model, so the table updates are always made by the one Swing thread.
        handler.addListener(new WebSocketHandler.WebSocketListener() {
            @Override
            public void onConnectionOpened(WebSocketConnection connection) {
                SwingUtilities.invokeLater(() -> addConnectionRow(connection));
            }

            @Override
            public void onFrameReceived(WebSocketConnection connection, WebSocketFrame frame) {
                SwingUtilities.invokeLater(() -> addFrameRow(connection, frame));
            }

            @Override
            public void onConnectionClosed(WebSocketConnection connection) {
                SwingUtilities.invokeLater(() -> markConnectionClosed(connection));
            }
        });
    }

    private JPanel buildToolbar() {
        JPanel toolbar = Theme.createGradientPanel(Theme.BG_PANEL, Theme.BG_DARK);
        toolbar.setLayout(new FlowLayout(FlowLayout.LEFT, 6, 6));

        urlField = new JTextField("ws://localhost:8080/ws");
        urlField.setColumns(28);
        urlField.setFont(Theme.getMonoFont(13));
        urlField.setToolTipText("WebSocket endpoint to connect to (ws:// or wss://)");

        connectButton = Theme.createStyledButton("▶ Connect");
        connectButton.setToolTipText("Open a WebSocket connection to the URL above");
        connectButton.addActionListener(e -> connectInBackground());

        disconnectButton = Theme.createStyledButton("■ Disconnect");
        disconnectButton.setToolTipText("Close the current connection");
        disconnectButton.addActionListener(e -> disconnect());

        interceptCheckBox = new JCheckBox("Intercept");
        interceptCheckBox.setToolTipText("When checked, captured frames are flagged for review");
        interceptCheckBox.setForeground(Theme.TEXT_PRIMARY);
        interceptCheckBox.setBackground(Theme.BG_PANEL);
        interceptCheckBox.addActionListener(e ->
                handler.setInterceptEnabled(interceptCheckBox.isSelected()));

        clearButton = Theme.createStyledButton("Clear");
        clearButton.setToolTipText("Discard every captured connection and frame");
        clearButton.addActionListener(e -> {
            handler.clearHistory();
            selectedConnectionId.set(null);
            refreshTables();
            updateStatus("history cleared");
        });

        toolbar.add(Theme.createHeaderLabel("URL:"));
        toolbar.add(urlField);
        toolbar.add(connectButton);
        toolbar.add(disconnectButton);
        toolbar.add(interceptCheckBox);
        toolbar.add(clearButton);
        return toolbar;
    }

    private JPanel buildConnectionsPanel() {
        JPanel panel = new JPanel(new BorderLayout(4, 4));
        panel.setOpaque(false);
        panel.add(Theme.createHeaderLabel("Connections"), BorderLayout.NORTH);

        connectionsModel = new DefaultTableModel(
                new Object[][]{}, new String[]{"ID", "Host", "URL", "Frames", "State"}) {
            @Override public boolean isCellEditable(int row, int col) { return false; }
        };
        connectionsTable = new JTable(connectionsModel);
        styleTable(connectionsTable);
        connectionsTable.getSelectionModel().setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        connectionsTable.getSelectionModel().addListSelectionListener(this::selectConnection);
        panel.add(Theme.createStyledScrollPane(connectionsTable), BorderLayout.CENTER);
        return panel;
    }

    private JPanel buildFramesPanel() {
        JPanel panel = new JPanel(new BorderLayout(4, 4));
        panel.setOpaque(false);

        framesModel = new DefaultTableModel(
                new Object[][]{}, new String[]{"#", "Time", "Direction", "Opcode", "Len", "Fin", "Comment"}) {
            @Override public boolean isCellEditable(int row, int col) { return false; }
        };
        framesTable = new JTable(framesModel);
        styleTable(framesTable);
        framesTable.getSelectionModel().setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        framesTable.getSelectionModel().addListSelectionListener(this::selectFrame);
        framesTable.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);

        // The payload viewer sits under the frame list: picking a frame shows its bytes.
        payloadArea = Theme.createSyntaxTextArea();
        payloadArea.setEditable(false);

        JSplitPane vertical = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                Theme.createStyledScrollPane(framesTable),
                Theme.createRTextScrollPane(payloadArea));
        vertical.setDividerLocation(220);
        vertical.setContinuousLayout(true);
        vertical.setBackground(Theme.BG_DARK);
        vertical.setBorder(BorderFactory.createEmptyBorder());

        panel.add(Theme.createHeaderLabel("Frames"), BorderLayout.NORTH);
        panel.add(vertical, BorderLayout.CENTER);
        panel.add(buildSendBar(), BorderLayout.SOUTH);
        return panel;
    }

    private JPanel buildSendBar() {
        JPanel bar = new JPanel(new BorderLayout(6, 6));
        bar.setOpaque(false);

        sendField = new JTextField();
        sendField.setFont(Theme.getMonoFont(13));
        sendField.setToolTipText("Payload to send to the selected connection");

        sendTextButton = Theme.createStyledButton("Send Text");
        sendTextButton.setToolTipText("Send the payload as a text frame");
        sendTextButton.addActionListener(e -> send(false));

        sendBinaryButton = Theme.createStyledButton("Send Binary");
        sendBinaryButton.setToolTipText("Send the payload as a binary frame (UTF-8 bytes)");
        sendBinaryButton.addActionListener(e -> send(true));

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        buttons.setOpaque(false);
        buttons.add(sendTextButton);
        buttons.add(sendBinaryButton);

        bar.add(sendField, BorderLayout.CENTER);
        bar.add(buttons, BorderLayout.EAST);
        return bar;
    }

    private JPanel buildStatusBar() {
        JPanel bar = new JPanel(new BorderLayout(6, 4));
        bar.setOpaque(false);

        statusLabel = new JLabel("no connection");
        statusLabel.setForeground(Theme.TEXT_SECONDARY);
        statusLabel.setFont(Theme.getDefaultFont(12));

        hexCheckBox = new JCheckBox("Hex");
        hexCheckBox.setToolTipText("Show the selected frame's payload as hex instead of text");
        hexCheckBox.setForeground(Theme.TEXT_PRIMARY);
        hexCheckBox.addActionListener(e -> showSelectedFrame());

        commentField = new JTextField();
        commentField.setColumns(18);
        commentField.setToolTipText("Annotation stored with the selected frame");

        commentButton = Theme.createStyledButton("Set Comment");
        commentButton.setToolTipText("Attach the note above to the selected frame");
        commentButton.addActionListener(e -> setComment());

        JPanel right = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        right.setOpaque(false);
        right.add(hexCheckBox);
        right.add(commentField);
        right.add(commentButton);

        bar.add(statusLabel, BorderLayout.WEST);
        bar.add(right, BorderLayout.EAST);
        return bar;
    }

    /** Connecting blocks until the handshake finishes or times out, so it never runs on the EDT. */
    private void connectInBackground() {
        final String url = urlField.getText().trim();
        if (url.isEmpty()) {
            updateStatus("enter a ws:// or wss:// URL first");
            return;
        }
        connectButton.setEnabled(false);
        updateStatus("connecting to " + url + " ...");
        connectExecutor.execute(() -> {
            WebSocketClient newClient = new WebSocketClient(handler);
            try {
                String id = newClient.connect(url);
                client = newClient;
                SwingUtilities.invokeLater(() -> {
                    updateStatus("connected: " + id);
                    connectButton.setEnabled(true);
                });
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> {
                    // The cause is often the most useful part: an unreachable host or a 400 reply
                    // to the upgrade is a normal testing outcome, not an internal error.
                    updateStatus("connect failed: " + rootMessage(ex));
                    connectButton.setEnabled(true);
                });
            }
        });
    }

    private void disconnect() {
        WebSocketClient active = client;
        if (active == null || !active.isConnected()) {
            updateStatus("not connected");
            return;
        }
        // Closes the channel and retires the connection in the handler; safe to call from the EDT
        // because close is asynchronous.
        active.disconnect();
        client = null;
        updateStatus("disconnected");
    }

    private void send(boolean binary) {
        WebSocketClient active = client;
        String payload = sendField.getText();
        if (active == null || !active.isConnected()) {
            updateStatus("connect before sending");
            return;
        }
        boolean sent = binary
                ? active.sendBinary(payload.getBytes(StandardCharsets.UTF_8))
                : active.sendText(payload);
        updateStatus(sent
                ? (binary ? "binary frame sent" : "text frame sent")
                : "send failed: connection no longer open");
    }

    private void setComment() {
        WebSocketFrame frame = selectedFrame();
        if (frame == null) {
            updateStatus("select a frame first");
            return;
        }
        frame.setComment(commentField.getText().trim());
        // The comment column reads from the stored frame, so a refresh is what makes it appear.
        refreshFramesForSelected();
        updateStatus("comment recorded on frame " + frame.getId());
    }

    private void selectConnection(ListSelectionEvent e) {
        if (e.getValueIsAdjusting()) return;
        int row = connectionsTable.getSelectedRow();
        if (row < 0) return;
        selectedConnectionId.set((String) connectionsModel.getValueAt(row, 0));
        refreshFramesForSelected();
    }

    private void selectFrame(ListSelectionEvent e) {
        if (e.getValueIsAdjusting()) return;
        showSelectedFrame();
    }

    private void showSelectedFrame() {
        WebSocketFrame frame = selectedFrame();
        if (frame == null) {
            payloadArea.setText("");
            return;
        }
        payloadArea.setText(hexCheckBox.isSelected() ? frame.getPayloadAsHex() : frame.getPayloadAsText());
    }

    WebSocketFrame selectedFrame() {
        int row = framesTable.getSelectedRow();
        if (row < 0) return null;
        Object handle = framesModel.getValueAt(row, 0);
        if (!(handle instanceof FrameRef)) return null;
        WebSocketConnection conn = handler.getConnection(selectedConnectionId.get());
        if (conn == null) return null;
        // The stored frame is found by id rather than cached in the model, because clearHistory can
        // replace the whole list while a stale row is still displayed.
        for (WebSocketFrame f : conn.getFrames()) {
            if (f.getId() == ((FrameRef) handle).id) return f;
        }
        return null;
    }

    /** Rebuilds both tables from the handler's current snapshot. */
    private void refreshTables() {
        connectionsModel.setRowCount(0);
        framesModel.setRowCount(0);
        for (WebSocketConnection conn : handler.getConnections().values()) {
            addConnectionRow(conn);
        }
        refreshFramesForSelected();
    }

    private void refreshFramesForSelected() {
        framesModel.setRowCount(0);
        String id = selectedConnectionId.get();
        WebSocketConnection conn = id != null ? handler.getConnection(id) : null;
        if (conn == null) return;
        for (WebSocketFrame frame : conn.getFrames()) {
            framesModel.addRow(frameRow(frame));
        }
    }

    private void addConnectionRow(WebSocketConnection conn) {
        connectionsModel.addRow(new Object[]{
                conn.getId(), conn.getHost(), conn.getUrl(), conn.getFrameCount(),
                stateText(conn)});
    }

    private void addFrameRow(WebSocketConnection conn, WebSocketFrame frame) {
        String id = selectedConnectionId.get();
        if (id == null) {
            // Selecting the first connection automatically is what makes a live capture visible
            // without the operator having to click anything.
            selectedConnectionId.set(conn.getId());
            id = conn.getId();
        }
        if (!conn.getId().equals(id)) return;
        // Rebuild from the handler snapshot rather than appending the callback argument. The
        // capture is already stored before listeners run, which makes this safe when a frame event
        // races with connection-row selection or a queued table refresh.
        ensureConnectionRowSelected(conn);
        refreshFramesForSelected();
    }

    private void ensureConnectionRowSelected(WebSocketConnection conn) {
        int row = -1;
        for (int i = 0; i < connectionsModel.getRowCount(); i++) {
            if (conn.getId().equals(connectionsModel.getValueAt(i, 0))) {
                row = i;
                connectionsModel.setValueAt(conn.getFrameCount(), i, 3);
                break;
            }
        }
        if (row < 0) {
            addConnectionRow(conn);
            row = connectionsModel.getRowCount() - 1;
        }
        if (connectionsTable.getSelectedRow() != row) {
            connectionsTable.setRowSelectionInterval(row, row);
        }
    }

    private void markConnectionClosed(WebSocketConnection conn) {
        for (int i = 0; i < connectionsModel.getRowCount(); i++) {
            if (conn.getId().equals(connectionsModel.getValueAt(i, 0))) {
                connectionsModel.setValueAt(stateText(conn), i, 4);
                return;
            }
        }
    }

    private Object[] frameRow(WebSocketFrame frame) {
        return new Object[]{
                new FrameRef(frame.getId()),
                TIME_FMT.format(new Date(frame.getTimestamp())),
                directionText(frame.getDirection()),
                frame.getOpcode().name(),
                frame.getPayloadLength(),
                frame.isFinal() ? "✓" : "…",
                frame.getComment() != null ? frame.getComment() : ""};
    }

    private static String stateText(WebSocketConnection conn) {
        return conn.isActive() ? "open" : "closed";
    }

    private static String directionText(Direction direction) {
        return direction == Direction.CLIENT_TO_SERVER ? "→ client" : "← server";
    }

    private static void styleTable(JTable table) {
        table.setBackground(Theme.BG_DARK);
        table.setForeground(Theme.TEXT_PRIMARY);
        table.setGridColor(Theme.BORDER);
        table.setSelectionBackground(Theme.HIGHLIGHT);
        table.setSelectionForeground(Theme.BG_DARK);
        table.setFont(Theme.getDefaultFont(13));
        table.setRowHeight(26);
        table.setShowHorizontalLines(true);
        table.setShowVerticalLines(false);
        table.getTableHeader().setReorderingAllowed(false);
    }

    private void updateStatus(String message) {
        statusLabel.setText(message + "  •  connections: " + handler.getConnectionCount()
                + "  frames: " + handler.getHistory().size());
    }

    /** The message a user can act on: the last "host said no" or "host is down" line, not the whole chain. */
    private static String rootMessage(Throwable t) {
        Throwable cur = t;
        while (cur.getCause() != null && cur.getCause() != cur) cur = cur.getCause();
        return cur.getMessage() != null ? cur.getMessage() : cur.getClass().getSimpleName();
    }

    /** Model handle so the selected frame resolves back to the stored frame by id. */
    record FrameRef(long id) {
        @Override public String toString() { return String.valueOf(id); }
    }
}

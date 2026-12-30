package com.ironsuite.ui.components;

import com.ironsuite.ui.Theme;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import org.fife.ui.rsyntaxtextarea.RSyntaxTextArea;
import org.fife.ui.rtextarea.RTextScrollPane;

/**
 * Tabbed HTTP response viewer.
 * <p>
 * Provides Raw, Headers, Rendered, and Hex sub-tabs with a colour-coded
 * status line for inspecting HTTP responses.
 * </p>
 */
public class ResponseViewer extends JPanel {

    private final RSyntaxTextArea rawArea;
    private final JTable headersTable;
    private final JLabel statusLabel;
    private final JLabel contentTypeLabel;
    private final JLabel contentLengthLabel;
    private final JEditorPane renderedPane;
    private final HexViewer hexViewer;

    public ResponseViewer() {
        setLayout(new BorderLayout());
        setBackground(Theme.BG_DARK);

        // ── Status line ──
        JPanel statusBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 12, 4));
        statusBar.setBackground(Theme.BG_PANEL);
        statusBar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER));

        statusLabel = new JLabel("—");
        statusLabel.setFont(Theme.getBoldFont(13));
        statusLabel.setForeground(Theme.TEXT_SECONDARY);
        statusBar.add(new JLabel("Status:") {{ setForeground(Theme.TEXT_SECONDARY); setFont(Theme.getDefaultFont(12)); }});
        statusBar.add(statusLabel);

        contentTypeLabel = new JLabel("—");
        contentTypeLabel.setFont(Theme.getDefaultFont(12));
        contentTypeLabel.setForeground(Theme.TEXT_SECONDARY);
        statusBar.add(new JLabel("│") {{ setForeground(Theme.BORDER); }});
        statusBar.add(new JLabel("Type:") {{ setForeground(Theme.TEXT_SECONDARY); setFont(Theme.getDefaultFont(12)); }});
        statusBar.add(contentTypeLabel);

        contentLengthLabel = new JLabel("—");
        contentLengthLabel.setFont(Theme.getDefaultFont(12));
        contentLengthLabel.setForeground(Theme.TEXT_SECONDARY);
        statusBar.add(new JLabel("│") {{ setForeground(Theme.BORDER); }});
        statusBar.add(new JLabel("Length:") {{ setForeground(Theme.TEXT_SECONDARY); setFont(Theme.getDefaultFont(12)); }});
        statusBar.add(contentLengthLabel);

        add(statusBar, BorderLayout.NORTH);

        // ── Tabs ──
        JTabbedPane tabs = Theme.createStyledTabbedPane();

        // Raw tab
        rawArea = Theme.createSyntaxTextArea();
        rawArea.setEditable(false);
        rawArea.setText("(no response)");
        RTextScrollPane rawSp = Theme.createRTextScrollPane(rawArea);
        tabs.addTab("Raw", rawSp);

        // Headers tab
        String[] hCols = {"Name", "Value"};
        Object[][] hData = {};
        headersTable = Theme.createStyledTable(hCols, hData);
        tabs.addTab("Headers", Theme.createStyledScrollPane(headersTable));

        // Rendered tab
        renderedPane = new JEditorPane();
        renderedPane.setContentType("text/html");
        renderedPane.setEditable(false);
        renderedPane.setBackground(Theme.BG_PANEL);
        renderedPane.setForeground(Theme.TEXT_PRIMARY);
        renderedPane.setText("<html><body style='color:#a0a0b0;font-family:Segoe UI;padding:20px'>"
                + "<i>HTML rendering preview will appear here</i></body></html>");
        tabs.addTab("Rendered", Theme.createStyledScrollPane(renderedPane));

        // Hex tab
        hexViewer = new HexViewer();
        tabs.addTab("Hex", hexViewer);

        add(tabs, BorderLayout.CENTER);
    }

    /**
     * Populate the viewer with response data.
     *
     * @param statusLine e.g. "HTTP/1.1 200 OK"
     * @param headers    raw headers block
     * @param body       response body
     */
    public void setResponse(String statusLine, String headers, String body) {
        // Status label colour-coding
        if (statusLine != null && !statusLine.isEmpty()) {
            statusLabel.setText(statusLine);
            try {
                java.util.regex.Matcher m = java.util.regex.Pattern.compile("HTTP/\\S+\\s+(\\d{3})").matcher(statusLine);
                int code = m.find() ? Integer.parseInt(m.group(1)) : 0;
                if (code < 300)      statusLabel.setForeground(Theme.SUCCESS);
                else if (code < 400) statusLabel.setForeground(Theme.HIGHLIGHT);
                else if (code < 500) statusLabel.setForeground(Theme.WARNING);
                else                 statusLabel.setForeground(Theme.ERROR);
            } catch (NumberFormatException ignored) {
                statusLabel.setForeground(Theme.TEXT_PRIMARY);
            }
        }

        // Content type & length from headers
        if (headers != null) {
            for (String line : headers.split("\r?\n")) {
                if (line.toLowerCase().startsWith("content-type:")) {
                    contentTypeLabel.setText(line.substring(13).trim());
                } else if (line.toLowerCase().startsWith("content-length:")) {
                    contentLengthLabel.setText(line.substring(15).trim() + " bytes");
                }
            }
        }

        // Raw
        String full = (statusLine != null ? statusLine : "") + "\r\n"
                     + (headers != null ? headers : "") + "\r\n\r\n"
                     + (body != null ? body : "");
        rawArea.setText(full);
        rawArea.setCaretPosition(0);

        // Headers table
        if (headers != null) {
            DefaultTableModel m = (DefaultTableModel) headersTable.getModel();
            m.setRowCount(0);
            for (String line : headers.split("\r?\n")) {
                int idx = line.indexOf(':');
                if (idx > 0) {
                    m.addRow(new Object[]{line.substring(0, idx).trim(), line.substring(idx + 1).trim()});
                }
            }
        }

        // Rendered
        if (body != null) {
            renderedPane.setText(body);
        }

        // Hex
        hexViewer.setData(full);
    }
}

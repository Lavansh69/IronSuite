package com.ironsuite.ui.components;

import com.ironsuite.ui.Theme;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import org.fife.ui.rsyntaxtextarea.RSyntaxTextArea;
import org.fife.ui.rtextarea.RTextScrollPane;

/**
 * Tabbed HTTP request editor.
 * <p>
 * Provides Raw, Headers, Parameters, and Hex sub-tabs for editing
 * or inspecting an HTTP request.
 * </p>
 */
public class RequestEditor extends JPanel {

    private final RSyntaxTextArea rawArea;
    private final JTable headersTable;
    private final JTable paramsTable;
    private final HexViewer hexViewer;
    private final JToggleButton wordWrapBtn;

    public RequestEditor() {
        setLayout(new BorderLayout());
        setBackground(Theme.BG_DARK);

        // ── Initialize rawArea first (needed by toolbar lambda) ──
        rawArea = Theme.createSyntaxTextArea();
        rawArea.setText(
                "GET / HTTP/1.1\r\n" +
                "Host: example.com\r\n" +
                "User-Agent: IronSuite/1.0\r\n" +
                "Accept: */*\r\n" +
                "Connection: close\r\n");

        // ── Toolbar ──
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        toolbar.setBackground(Theme.BG_DARK);
        wordWrapBtn = new JToggleButton("Word Wrap");
        wordWrapBtn.setFont(Theme.getDefaultFont(11));
        wordWrapBtn.setForeground(Theme.TEXT_SECONDARY);
        wordWrapBtn.setBackground(Theme.BG_PANEL);
        wordWrapBtn.setFocusPainted(false);
        wordWrapBtn.addActionListener(e -> rawArea.setLineWrap(wordWrapBtn.isSelected()));
        toolbar.add(wordWrapBtn);
        add(toolbar, BorderLayout.NORTH);

        // ── Tabs ──
        JTabbedPane tabs = Theme.createStyledTabbedPane();

        // Raw tab
        RTextScrollPane rawSp = Theme.createRTextScrollPane(rawArea);
        tabs.addTab("Raw", rawSp);

        // Headers tab
        String[] hCols = {"Name", "Value"};
        Object[][] hData = {
                {"Host", "example.com"},
                {"User-Agent", "IronSuite/1.0"},
                {"Accept", "*/*"},
                {"Connection", "close"}
        };
        headersTable = Theme.createStyledTable(hCols, hData);
        tabs.addTab("Headers", Theme.createStyledScrollPane(headersTable));

        // Parameters tab
        String[] pCols = {"Name", "Value", "Type"};
        Object[][] pData = {};
        paramsTable = Theme.createStyledTable(pCols, pData);
        tabs.addTab("Parameters", Theme.createStyledScrollPane(paramsTable));

        // Hex tab
        hexViewer = new HexViewer();
        tabs.addTab("Hex", hexViewer);

        add(tabs, BorderLayout.CENTER);
    }

    /** Set the raw request text. */
    public void setText(String text) {
        rawArea.setText(text);
        rawArea.setCaretPosition(0);
        hexViewer.setData(text);
    }

    /** Get the raw request text. */
    public String getText() {
        return rawArea.getText();
    }

    /** Toggle editability. */
    public void setEditable(boolean editable) {
        rawArea.setEditable(editable);
    }
}

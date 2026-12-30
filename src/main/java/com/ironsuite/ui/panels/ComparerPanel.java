package com.ironsuite.ui.panels;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.ProjectDatabase;
import com.ironsuite.ui.Theme;
import net.miginfocom.swing.MigLayout;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;

/**
 * Side-by-side comparison panel for diffing two HTTP messages.
 */
public class ComparerPanel extends JPanel {

    private final JTextArea leftArea;
    private final JTextArea rightArea;
    private final JTextArea diffOutput;
    private JToggleButton wordsBtn;
    final JButton loadItem1Btn;
    final JButton loadItem2Btn;
    final JButton compareBtn;

    public ComparerPanel() {
        setLayout(new MigLayout("insets 12, fill, wrap 1, gapy 8", "[grow, fill]"));
        setBackground(Theme.BG_DARK);

        // ── Controls ──
        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        controls.setBackground(Theme.BG_PANEL);
        controls.setBorder(new Theme.RoundedBorder(Theme.BORDER, 8));

        ButtonGroup modeGroup = new ButtonGroup();
        wordsBtn = new JToggleButton("Words");
        wordsBtn.setSelected(true);
        styleToggle(wordsBtn);
        modeGroup.add(wordsBtn);
        controls.add(wordsBtn);

        JToggleButton bytesBtn = new JToggleButton("Bytes");
        styleToggle(bytesBtn);
        modeGroup.add(bytesBtn);
        controls.add(bytesBtn);

        controls.add(Box.createHorizontalStrut(12));

        JToggleButton syncScroll = new JToggleButton("Sync Scrolling");
        syncScroll.setSelected(true);
        styleToggle(syncScroll);
        controls.add(syncScroll);

        controls.add(Box.createHorizontalStrut(12));

        // "Load Item N" pulls a real message out of the proxy history; without these the two
        // panes could only ever hold their hardcoded demo text. Their listeners are attached
        // further down, once the text areas they populate exist.
        loadItem1Btn = Theme.createStyledButton("Load Item 1");
        controls.add(loadItem1Btn);
        loadItem2Btn = Theme.createStyledButton("Load Item 2");
        controls.add(loadItem2Btn);

        controls.add(Box.createHorizontalStrut(12));

        compareBtn = Theme.createStyledButton("⇔  Compare");
        compareBtn.setForeground(Theme.HIGHLIGHT);
        compareBtn.setFont(Theme.getBoldFont(14));
        controls.add(compareBtn);

        add(controls, "growx");

        // ── Side-by-side ──
        JPanel side = new JPanel(new MigLayout("insets 0, fill", "[grow, 50%]8[grow, 50%]", "[grow]"));
        side.setOpaque(false);

        // Left
        JPanel leftPanel = new JPanel(new BorderLayout());
        leftPanel.setBackground(Theme.BG_DARK);
        leftPanel.add(Theme.createHeaderLabel("Item 1"), BorderLayout.NORTH);
        leftArea = Theme.createTextArea();
        leftArea.setFont(Theme.getMonoFont(13));
        leftArea.setText("HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html><body>Hello World</body></html>");
        leftPanel.add(Theme.createStyledScrollPane(leftArea), BorderLayout.CENTER);
        side.add(leftPanel, "grow");

        // Right
        JPanel rightPanel = new JPanel(new BorderLayout());
        rightPanel.setBackground(Theme.BG_DARK);
        rightPanel.add(Theme.createHeaderLabel("Item 2"), BorderLayout.NORTH);
        rightArea = Theme.createTextArea();
        rightArea.setFont(Theme.getMonoFont(13));
        rightArea.setText("HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html><body>Hello Admin</body></html>");
        rightPanel.add(Theme.createStyledScrollPane(rightArea), BorderLayout.CENTER);
        side.add(rightPanel, "grow");

        // Now that the editors exist, wire the actions that fill them.
        loadItem1Btn.addActionListener(e -> loadFromHistory(leftArea, "Load Item 1"));
        loadItem2Btn.addActionListener(e -> loadFromHistory(rightArea, "Load Item 2"));
        compareBtn.addActionListener(e -> runComparison());

        add(side, "grow");

        // ── Diff Output ──
        JPanel diffPanel = new JPanel(new BorderLayout());
        diffPanel.setBackground(Theme.BG_DARK);
        diffPanel.add(Theme.createHeaderLabel("Diff Results"), BorderLayout.NORTH);

        diffOutput = Theme.createTextArea();
        diffOutput.setEditable(false);
        diffOutput.setFont(Theme.getMonoFont(12));
        diffOutput.setText("Click 'Compare' to see differences.\n\n"
                + "Legend:  [+] Green = Added   [-] Red = Removed   [~] Yellow = Modified");
        diffPanel.add(Theme.createStyledScrollPane(diffOutput), BorderLayout.CENTER);

        add(diffPanel, "growx, h 160!");
    }

    private void runComparison() {
        boolean byteMode = !wordsBtn.isSelected();
        String[] leftLines = byteMode ? chunk(leftArea.getText()) : leftArea.getText().split("\n");
        String[] rightLines = byteMode ? chunk(rightArea.getText()) : rightArea.getText().split("\n");

        StringBuilder sb = new StringBuilder();
        sb.append(byteMode ? "=== Byte Diff (16-byte chunks) ===\n\n" : "=== Word Diff ===\n\n");

        int maxLines = Math.max(leftLines.length, rightLines.length);
        for (int i = 0; i < maxLines; i++) {
            String l = i < leftLines.length ? leftLines[i] : "";
            String r = i < rightLines.length ? rightLines[i] : "";
            if (l.equals(r)) {
                sb.append("  ").append(l).append("\n");
            } else {
                if (!l.isEmpty()) sb.append("[-] ").append(l).append("\n");
                if (!r.isEmpty()) sb.append("[+] ").append(r).append("\n");
            }
        }
        sb.append("\n---\nLegend:  [+] Added   [-] Removed");
        diffOutput.setText(sb.toString());
        diffOutput.setCaretPosition(0);
    }

    /** Split text into fixed-width chunks so byte-level differences are visible at a stable stride. */
    static String[] chunk(String s) {
        if (s.isEmpty()) return new String[]{""};
        int count = (s.length() + 15) / 16;
        String[] out = new String[count];
        for (int i = 0; i < count; i++) {
            out[i] = "%04x  %s".formatted(
                    i * 16, s.substring(i * 16, Math.min((i + 1) * 16, s.length())));
        }
        return out;
    }

    // ── History loading ──────────────────────────────────────────────────

    /**
     * Offer the operator a pick from proxy history and load the chosen message into {@code target}.
     * The history read happens off the EDT (it is a database scan) and only the Swing-built picker
     * is marshalled back.
     */
    private void loadFromHistory(JTextArea target, String title) {
        Thread loader = new Thread(() -> {
            List<HttpRequestResponse> items;
            try {
                items = ProjectDatabase.getInstance().getHistoryPage(300, 0);
            } catch (Exception e) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this,
                        "Could not read proxy history: " + e.getMessage(),
                        title, JOptionPane.ERROR_MESSAGE));
                return;
            }
            if (items == null || items.isEmpty()) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this,
                        "Proxy history is empty — proxy some traffic first.",
                        title, JOptionPane.INFORMATION_MESSAGE));
                return;
            }
            SwingUtilities.invokeLater(() -> pickAndLoad(target, title, items));
        }, "IronSuite-ComparerLoader");
        loader.setDaemon(true);
        loader.start();
    }

    private void pickAndLoad(JTextArea target, String title, List<HttpRequestResponse> items) {
        JComboBox<HttpRequestResponse> combo = new JComboBox<>(items.toArray(new HttpRequestResponse[0]));
        combo.setRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> list, Object value, int index,
                                                          boolean isSelected, boolean cellHasFocus) {
                Component c = super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus);
                HttpRequestResponse item = (HttpRequestResponse) value;
                if (item != null) setText(shortLabel(item));
                return c;
            }
        });

        JComboBox<String> part = new JComboBox<>(new String[]{"Response", "Request"});

        JPanel picker = new JPanel(new BorderLayout(8, 8));
        picker.setBackground(Theme.BG_DARK);
        picker.add(new JLabel("Choose a message:"), BorderLayout.NORTH);
        picker.add(combo, BorderLayout.CENTER);
        picker.add(part, BorderLayout.SOUTH);

        if (JOptionPane.showConfirmDialog(this, picker, title,
                JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) != JOptionPane.OK_OPTION) {
            return;
        }

        HttpRequestResponse item = (HttpRequestResponse) combo.getSelectedItem();
        if (item == null) return;

        String text = part.getSelectedIndex() == 1 ? item.getRequestAsString() : item.getResponseAsString();
        target.setText(text == null || text.isEmpty() ? "(empty message)" : text);
        target.setCaretPosition(0);
    }

    /** Compact, stable label for the history picker. Package-private for tests. */
    static String shortLabel(HttpRequestResponse item) {
        String url = item.getUrl();
        if (url == null || url.isEmpty()) {
            url = (item.getHost() != null ? item.getHost() : "?")
                    + (item.getPath() != null ? item.getPath() : "");
        }
        if (url.length() > 80) url = "…" + url.substring(url.length() - 79);
        return "[%d] %s %s — %d".formatted(
                item.getId(),
                item.getMethod() != null ? item.getMethod() : "?",
                url,
                item.getStatusCode());
    }

    private void styleToggle(JToggleButton btn) {
        btn.setFont(Theme.getBoldFont(12));
        btn.setForeground(Theme.TEXT_PRIMARY);
        btn.setBackground(Theme.BG_ACCENT);
        btn.setFocusPainted(false);
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        btn.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER),
                BorderFactory.createEmptyBorder(6, 14, 6, 14)));
    }
}

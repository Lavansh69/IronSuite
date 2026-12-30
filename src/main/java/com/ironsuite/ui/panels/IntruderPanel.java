package com.ironsuite.ui.panels;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.IntruderEngine;
import com.ironsuite.core.IntruderEngine.AttackType;
import com.ironsuite.core.IntruderEngine.IntruderConfig;
import com.ironsuite.core.IntruderEngine.IntruderResult;
import com.ironsuite.ui.Theme;
import com.ironsuite.ui.components.RequestEditor;
import com.ironsuite.ui.components.ResponseViewer;
import net.miginfocom.swing.MigLayout;
import org.fife.ui.rsyntaxtextarea.RSyntaxTextArea;
import org.fife.ui.rtextarea.RTextScrollPane;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * Intruder / fuzzer panel with Positions, Payloads, Options, and Results sub-tabs.
 *
 * <p>"Start Attack" turns the §-marked template into a clean template plus payload positions,
 * builds an {@link IntruderConfig} from the tabs, and drives {@link IntruderEngine#start} (which
 * runs on its own threads). {@link IntruderEngine.IntruderListener} callbacks arrive off the EDT
 * and are marshalled back with {@link SwingUtilities#invokeLater}; the button toggles to Stop
 * while an attack is running. A single payload list is reused for every position, so all four
 * attack types work from one editable list.
 */
public class IntruderPanel extends JPanel {

    /** A §-marked template split into the clean request text and its payload position spans. */
    record Markers(String template, List<int[]> positions) {}

    private final IntruderEngine engine = new IntruderEngine();
    private final List<IntruderResult> results = new ArrayList<>(); // EDT-only

    // Positions tab
    JComboBox<String> attackType;
    JTextField targetField, portField;
    JCheckBox httpsCheck;
    RSyntaxTextArea editor;
    // Payloads tab
    JTextArea payloadArea;
    // Options tab
    JSpinner threadsSpinner, delaySpinner;
    private DefaultTableModel grepModel;
    // Results tab
    JButton startBtn;
    JTable resultsTable;
    private DefaultTableModel resultsModel;
    private RequestEditor reqDetail;
    private ResponseViewer respDetail;
    private JProgressBar progress;
    private JLabel statusLabel;

    public IntruderPanel() {
        setLayout(new BorderLayout());
        setBackground(Theme.BG_DARK);

        JTabbedPane tabs = Theme.createStyledTabbedPane();
        tabs.addTab("Positions", createPositionsTab());
        tabs.addTab("Payloads", createPayloadsTab());
        tabs.addTab("Options", createOptionsTab());
        tabs.addTab("Results", createResultsTab());
        add(tabs, BorderLayout.CENTER);

        // One listener for the panel's lifetime; every attack reuses it.
        engine.addListener(new IntruderEngine.IntruderListener() {
            public void onResult(IntruderResult r) {
                SwingUtilities.invokeLater(() -> addResult(r));
            }
            public void onProgress(int completed, int total) {
                SwingUtilities.invokeLater(() -> {
                    int pct = total > 0 ? completed * 100 / total : 0;
                    progress.setValue(pct);
                    progress.setString(completed + "/" + total);
                });
            }
            public void onAttackComplete(List<IntruderResult> all) {
                SwingUtilities.invokeLater(() -> attackFinished(all.size(), null));
            }
            public void onError(String message) {
                SwingUtilities.invokeLater(() -> attackFinished(-1, message));
            }
        });
    }

    // ── Positions Tab ──────────────────────────────────────────────

    private JPanel createPositionsTab() {
        JPanel panel = new JPanel(new BorderLayout(0, 6));
        panel.setBackground(Theme.BG_DARK);

        JPanel topBar = new JPanel(new MigLayout("insets 8 10 8 10", "[]12[]12[]12[]12[]16[]push"));
        topBar.setBackground(Theme.BG_PANEL);
        topBar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER));

        topBar.add(label("Attack type:"));
        attackType = new JComboBox<>(new String[]{"Sniper", "Battering Ram", "Pitchfork", "Cluster Bomb"});
        attackType.setBackground(Theme.BG_PANEL);
        attackType.setForeground(Theme.TEXT_PRIMARY);
        attackType.setFont(Theme.getDefaultFont(13));
        topBar.add(attackType);

        topBar.add(label("Target:"));
        targetField = styledField("example.com");
        topBar.add(targetField, "w 200!");

        topBar.add(label("Port:"));
        portField = styledField("443");
        topBar.add(portField, "w 70!");

        httpsCheck = new JCheckBox("HTTPS", true);
        httpsCheck.setBackground(Theme.BG_PANEL);
        httpsCheck.setForeground(Theme.TEXT_PRIMARY);
        httpsCheck.setFont(Theme.getDefaultFont(13));
        topBar.add(httpsCheck);

        panel.add(topBar, BorderLayout.NORTH);

        JPanel mainArea = new JPanel(new BorderLayout(8, 0));
        mainArea.setBackground(Theme.BG_DARK);

        editor = Theme.createSyntaxTextArea();
        editor.setText(
                "GET /search?q=§test§&page=§1§ HTTP/1.1\r\n" +
                "Host: example.com\r\n" +
                "User-Agent: IronSuite/1.0\r\n" +
                "Accept: text/html\r\n" +
                "Connection: close\r\n" +
                "\r\n");
        RTextScrollPane editorSp = Theme.createRTextScrollPane(editor);

        JPanel sideButtons = new JPanel(new MigLayout("insets 8, wrap 1, gapy 6"));
        sideButtons.setBackground(Theme.BG_PANEL);
        sideButtons.setBorder(BorderFactory.createMatteBorder(0, 1, 0, 0, Theme.BORDER));
        JButton addMark = Theme.createStyledButton("Add §");
        addMark.addActionListener(e -> {
            String sel = editor.getSelectedText();
            if (sel != null && !sel.isEmpty()) editor.replaceSelection("§" + sel + "§");
        });
        sideButtons.add(addMark, "growx");
        JButton clearMark = Theme.createStyledButton("Clear §");
        clearMark.addActionListener(e -> editor.setText(editor.getText().replace("§", "")));
        sideButtons.add(clearMark, "growx");
        JButton autoMark = Theme.createStyledButton("Auto §");
        autoMark.addActionListener(e ->
                editor.setText(editor.getText().replaceAll("=([^&\\s§]+)", "=§$1§")));
        sideButtons.add(autoMark, "growx");

        JLabel hint = new JLabel("<html>Wrap values in §…§<br>to mark payload<br>positions.</html>");
        hint.setForeground(Theme.TEXT_SECONDARY);
        hint.setFont(Theme.getDefaultFont(11));
        sideButtons.add(hint, "growx, gaptop 10");

        mainArea.add(editorSp, BorderLayout.CENTER);
        mainArea.add(sideButtons, BorderLayout.EAST);
        panel.add(mainArea, BorderLayout.CENTER);
        return panel;
    }

    // ── Payloads Tab ───────────────────────────────────────────────

    private JPanel createPayloadsTab() {
        JPanel panel = new JPanel(new MigLayout("insets 12, fill, wrap 1, gapy 10"));
        panel.setBackground(Theme.BG_DARK);

        panel.add(Theme.createHeaderLabel("Payload List"), "gaptop 4");
        JLabel sub = new JLabel("One payload per line. This list is applied to every marked position.");
        sub.setForeground(Theme.TEXT_SECONDARY);
        sub.setFont(Theme.getDefaultFont(12));
        panel.add(sub);

        payloadArea = Theme.createTextArea();
        payloadArea.setFont(Theme.getMonoFont(13));
        payloadArea.setText("admin\ntest\npassword\n1234\n' OR 1=1--\n<script>alert(1)</script>");
        panel.add(Theme.createStyledScrollPane(payloadArea), "grow, h 260!");

        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        buttons.setOpaque(false);
        JButton clear = Theme.createStyledButton("Clear");
        clear.addActionListener(e -> payloadArea.setText(""));
        buttons.add(clear);
        JButton load = Theme.createStyledButton("Load from file…");
        load.addActionListener(e -> loadPayloadsFromFile());
        buttons.add(load);
        panel.add(buttons, "growx");
        return panel;
    }

    private void loadPayloadsFromFile() {
        JFileChooser chooser = new JFileChooser();
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        try {
            payloadArea.setText(Files.readString(chooser.getSelectedFile().toPath(), StandardCharsets.UTF_8));
        } catch (Exception ex) {
            warn("Could not read file: " + ex.getMessage());
        }
    }

    // ── Options Tab ────────────────────────────────────────────────

    private JPanel createOptionsTab() {
        JPanel panel = new JPanel(new MigLayout("insets 16, wrap 2, gapy 8", "[right]12[200!, grow]"));
        panel.setBackground(Theme.BG_DARK);

        panel.add(Theme.createHeaderLabel("Request Engine"), "span 2, gapbottom 4");

        panel.add(label("Number of threads:"));
        threadsSpinner = new JSpinner(new SpinnerNumberModel(5, 1, 100, 1));
        threadsSpinner.setFont(Theme.getDefaultFont(13));
        panel.add(threadsSpinner, "growx");

        panel.add(label("Delay between requests (ms):"));
        delaySpinner = new JSpinner(new SpinnerNumberModel(0, 0, 60000, 100));
        delaySpinner.setFont(Theme.getDefaultFont(13));
        panel.add(delaySpinner, "growx");

        JLabel note = new JLabel("<html>The template is sent byte-for-byte; Content-Length is not "
                + "auto-updated, so include a correct one if you mark the body.</html>");
        note.setForeground(Theme.TEXT_SECONDARY);
        note.setFont(Theme.getDefaultFont(11));
        panel.add(note, "span 2, growx, gaptop 4");

        panel.add(new JSeparator(), "span 2, growx, gaptop 12, gapbottom 12");

        panel.add(Theme.createHeaderLabel("Grep – Match"), "span 2, gapbottom 4");
        JLabel gsub = new JLabel("Flag responses whose body contains these strings.");
        gsub.setForeground(Theme.TEXT_SECONDARY);
        gsub.setFont(Theme.getDefaultFont(12));
        panel.add(gsub, "span 2");

        grepModel = new DefaultTableModel(new String[]{"Match String"}, 0);
        grepModel.addRow(new Object[]{"error"});
        grepModel.addRow(new Object[]{"exception"});
        grepModel.addRow(new Object[]{"SQL syntax"});
        JTable grepTable = new JTable(grepModel);
        grepTable.setBackground(Theme.BG_DARK);
        grepTable.setForeground(Theme.TEXT_PRIMARY);
        grepTable.setFont(Theme.getDefaultFont(12));
        panel.add(Theme.createStyledScrollPane(grepTable), "span 2, growx, h 150!");
        return panel;
    }

    // ── Results Tab ────────────────────────────────────────────────

    private JPanel createResultsTab() {
        JPanel panel = new JPanel(new BorderLayout(0, 4));
        panel.setBackground(Theme.BG_DARK);

        JPanel topBar = new JPanel(new MigLayout("insets 6 10 6 10", "[]12[]12[]push"));
        topBar.setBackground(Theme.BG_PANEL);
        topBar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER));
        startBtn = Theme.createStyledButton("▶  Start Attack");
        startBtn.setForeground(Theme.HIGHLIGHT);
        startBtn.addActionListener(e -> toggleAttack());
        topBar.add(startBtn);
        progress = new JProgressBar(0, 100);
        progress.setStringPainted(true);
        progress.setString("0/0");
        progress.setPreferredSize(new Dimension(220, 22));
        progress.setForeground(Theme.HIGHLIGHT);
        progress.setBackground(Theme.BG_DARK);
        topBar.add(progress);
        statusLabel = new JLabel("Idle.");
        statusLabel.setForeground(Theme.TEXT_SECONDARY);
        statusLabel.setFont(Theme.getDefaultFont(12));
        topBar.add(statusLabel);
        panel.add(topBar, BorderLayout.NORTH);

        String[] cols = {"#", "Payload", "Status", "Length", "Time (ms)", "Error", "Grep"};
        resultsModel = new DefaultTableModel(cols, 0) {
            public boolean isCellEditable(int r, int c) { return false; }
        };
        resultsTable = new JTable(resultsModel);
        resultsTable.setBackground(Theme.BG_DARK);
        resultsTable.setForeground(Theme.TEXT_PRIMARY);
        resultsTable.setSelectionBackground(Theme.HIGHLIGHT);
        resultsTable.setFont(Theme.getDefaultFont(12));
        resultsTable.setRowHeight(22);
        resultsTable.getColumnModel().getColumn(0).setPreferredWidth(50);
        resultsTable.getColumnModel().getColumn(2).setPreferredWidth(70);
        resultsTable.getColumnModel().getColumn(2).setCellRenderer(statusRenderer());

        reqDetail = new RequestEditor();
        reqDetail.setEditable(false);
        respDetail = new ResponseViewer();
        resultsTable.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int row = resultsTable.getSelectedRow();
            if (row >= 0 && row < results.size()) showDetail(results.get(row));
        });

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
        split.setDividerLocation(260);
        split.setBackground(Theme.BG_DARK);
        split.setBorder(null);
        split.setTopComponent(Theme.createStyledScrollPane(resultsTable));
        JSplitPane detail = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, reqDetail, respDetail);
        detail.setDividerLocation(500);
        detail.setBackground(Theme.BG_DARK);
        detail.setBorder(null);
        split.setBottomComponent(detail);
        panel.add(split, BorderLayout.CENTER);
        return panel;
    }

    // ── Attack control ─────────────────────────────────────────────

    private void toggleAttack() {
        if (engine.isRunning()) {
            engine.stop();               // onAttackComplete resets the button
            statusLabel.setText("Stopping…");
            return;
        }
        final IntruderConfig cfg;
        try {
            cfg = buildConfig();
        } catch (IllegalArgumentException ex) {
            warn(ex.getMessage());
            return;
        }
        resultsModel.setRowCount(0);
        results.clear();
        progress.setValue(0);
        progress.setString("0/0");
        startBtn.setText("■  Stop");
        startBtn.setForeground(Theme.ERROR);
        statusLabel.setText("Running…");
        engine.start(cfg);
    }

    /** Package-private for tests: turns the tab inputs into a validated {@link IntruderConfig}. */
    IntruderConfig buildConfig() {
        // Normalise line endings to CRLF so the request is valid on the wire regardless of what
        // the editor stored, then split markers (offsets are computed on the normalised text).
        String normalised = editor.getText().replace("\r\n", "\n").replace('\r', '\n').replace("\n", "\r\n");
        Markers m = parseMarkers(normalised);
        if (m.positions().isEmpty()) {
            throw new IllegalArgumentException("No payload positions — wrap values in § markers on the Positions tab.");
        }
        List<String> payloads = new ArrayList<>();
        for (String line : payloadArea.getText().split("\n", -1)) {
            String p = line.endsWith("\r") ? line.substring(0, line.length() - 1) : line;
            if (!p.isEmpty()) payloads.add(p);
        }
        if (payloads.isEmpty()) {
            throw new IllegalArgumentException("Payload list is empty — add at least one payload on the Payloads tab.");
        }
        String host = targetField.getText().trim();
        if (host.isEmpty()) {
            throw new IllegalArgumentException("Target host is required.");
        }
        int port;
        try {
            port = Integer.parseInt(portField.getText().trim());
        } catch (NumberFormatException ex) {
            throw new IllegalArgumentException("Port must be a number.");
        }

        IntruderConfig c = new IntruderConfig();
        c.setRequestTemplate(m.template());
        c.setPositions(m.positions());
        c.setHost(host);
        c.setPort(port);
        c.setUseHttps(httpsCheck.isSelected() || port == 443);
        c.setAttackType(attackTypeFor((String) attackType.getSelectedItem()));
        c.setThreads((int) threadsSpinner.getValue());
        c.setDelayMs((int) delaySpinner.getValue());
        // One payload list per position, so Pitchfork/Cluster Bomb have a set for each position
        // and Sniper/Battering Ram (which only read set 0) are unaffected.
        for (int i = 0; i < m.positions().size(); i++) {
            c.addPayloadSet(payloads);
        }
        if (grepModel != null) {
            for (int r = 0; r < grepModel.getRowCount(); r++) {
                Object v = grepModel.getValueAt(r, 0);
                String s = v == null ? "" : v.toString().trim();
                if (!s.isEmpty()) c.getGrepMatch().put(s, Pattern.quote(s));
            }
        }
        return c;
    }

    private void addResult(IntruderResult r) {
        results.add(r);
        resultsModel.addRow(new Object[]{
                r.getRequestNumber(),
                joinPayloads(r.getPayloads()),
                r.isError() ? "—" : r.getStatusCode(),
                r.getResponseLength(),
                r.getResponseTime(),
                r.isError() ? r.getErrorMessage() : "",
                grepSummary(r)
        });
    }

    private void attackFinished(int count, String error) {
        startBtn.setText("▶  Start Attack");
        startBtn.setForeground(Theme.HIGHLIGHT);
        if (error != null) {
            statusLabel.setText("Error: " + error);
        } else if (count >= 0) {
            statusLabel.setText("Complete — " + count + " request(s).");
        }
    }

    private void showDetail(IntruderResult r) {
        HttpRequestResponse rr = r.getReqResp();
        if (rr == null) {
            reqDetail.setText(r.isError() ? "Error: " + r.getErrorMessage() : "");
            respDetail.setResponse("", "", "");
            return;
        }
        reqDetail.setText(rr.getRequestAsString());
        String statusLine = "HTTP " + rr.getStatusCode()
                + (rr.getStatusReason() != null ? " " + rr.getStatusReason() : "");
        StringBuilder hb = new StringBuilder();
        if (rr.getResponseHeaders() != null) {
            rr.getResponseHeaders().forEach((k, vs) -> {
                if (k != null && vs != null) vs.forEach(v -> hb.append(k).append(": ").append(v).append('\n'));
            });
        }
        String body = rr.getResponseBody() != null
                ? new String(rr.getResponseBody(), StandardCharsets.UTF_8) : "";
        respDetail.setResponse(statusLine, hb.toString(), body);
    }

    // ── Pure seams ─────────────────────────────────────────────────

    /**
     * Splits a §-marked template into the clean request text (markers removed, the marked value
     * kept as the original) and the payload position spans as {@code [start, end)} offsets into
     * that clean text. An unbalanced trailing {@code §} is treated as literal text.
     */
    static Markers parseMarkers(String marked) {
        StringBuilder clean = new StringBuilder();
        List<int[]> positions = new ArrayList<>();
        int i = 0;
        while (i < marked.length()) {
            int open = marked.indexOf('§', i);
            if (open < 0) {
                clean.append(marked, i, marked.length());
                break;
            }
            clean.append(marked, i, open);
            int close = marked.indexOf('§', open + 1);
            if (close < 0) {
                clean.append(marked, open + 1, marked.length()); // drop the lone marker
                break;
            }
            int start = clean.length();
            clean.append(marked, open + 1, close);
            positions.add(new int[]{start, clean.length()});
            i = close + 1;
        }
        return new Markers(clean.toString(), positions);
    }

    static AttackType attackTypeFor(String label) {
        if (label == null) return AttackType.SNIPER;
        return switch (label) {
            case "Battering Ram" -> AttackType.BATTERING_RAM;
            case "Pitchfork" -> AttackType.PITCHFORK;
            case "Cluster Bomb" -> AttackType.CLUSTER_BOMB;
            default -> AttackType.SNIPER;
        };
    }

    static String joinPayloads(String[] payloads) {
        if (payloads == null) return "";
        StringBuilder sb = new StringBuilder();
        for (String p : payloads) {
            if (p == null) continue; // null = position kept its original value (Sniper)
            if (sb.length() > 0) sb.append(", ");
            sb.append(p);
        }
        return sb.toString();
    }

    private static String grepSummary(IntruderResult r) {
        StringBuilder sb = new StringBuilder();
        r.getGrepMatches().forEach((name, hit) -> {
            if (Boolean.TRUE.equals(hit)) {
                if (sb.length() > 0) sb.append(", ");
                sb.append(name);
            }
        });
        return sb.toString();
    }

    // ── UI helpers ─────────────────────────────────────────────────

    private javax.swing.table.TableCellRenderer statusRenderer() {
        return (tbl, value, sel, foc, row, col) -> {
            JLabel lbl = new JLabel(value != null ? value.toString() : "");
            lbl.setOpaque(true);
            lbl.setFont(Theme.getBoldFont(12));
            lbl.setHorizontalAlignment(SwingConstants.CENTER);
            lbl.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
            if (sel) {
                lbl.setBackground(Theme.HIGHLIGHT);
                lbl.setForeground(Theme.BG_DARK);
            } else {
                lbl.setBackground(row % 2 == 0 ? Theme.BG_DARK : Theme.TABLE_ALT);
                int code = value instanceof Integer ? (Integer) value : 0;
                if (code >= 200 && code < 300) lbl.setForeground(Theme.SUCCESS);
                else if (code >= 300 && code < 400) lbl.setForeground(Theme.HIGHLIGHT);
                else if (code >= 400 && code < 500) lbl.setForeground(Theme.WARNING);
                else if (code >= 500) lbl.setForeground(Theme.ERROR);
                else lbl.setForeground(Theme.TEXT_PRIMARY);
            }
            return lbl;
        };
    }

    private void warn(String msg) {
        JOptionPane.showMessageDialog(this, msg, "Intruder", JOptionPane.WARNING_MESSAGE);
    }

    private static JLabel label(String text) {
        JLabel l = new JLabel(text);
        l.setFont(Theme.getDefaultFont(13));
        l.setForeground(Theme.TEXT_SECONDARY);
        return l;
    }

    private static JTextField styledField(String text) {
        JTextField tf = new JTextField(text);
        tf.setBackground(Theme.BG_PANEL);
        tf.setForeground(Theme.TEXT_PRIMARY);
        tf.setCaretColor(Theme.HIGHLIGHT);
        tf.setFont(Theme.getDefaultFont(13));
        tf.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER),
                BorderFactory.createEmptyBorder(4, 8, 4, 8)));
        return tf;
    }
}

package com.ironsuite.ui.panels;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.ScannerEngine;
import com.ironsuite.core.ScannerEngine.ScanIssue;
import com.ironsuite.core.ScopeManager;
import com.ironsuite.ui.Theme;
import com.ironsuite.ui.components.RequestEditor;
import com.ironsuite.ui.components.ResponseViewer;
import net.miginfocom.swing.MigLayout;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Vulnerability scanner panel.
 *
 * <p>"Start Active Scan" builds a target request from an operator-supplied URL, adds that host to
 * the scope (an explicit per-scan authorisation), then drives {@link ScannerEngine#scanActive}
 * — which runs the 25 built-in checks on its own daemon thread. {@link ScannerEngine.ScannerListener}
 * callbacks arrive off the EDT and are marshalled back with {@link SwingUtilities#invokeLater}.
 * Passive scanning already runs automatically on proxy traffic, so its button is informational.
 */
public class ScannerPanel extends JPanel {

    private final ScannerEngine engine = new ScannerEngine();
    private final DefaultTableModel model;
    final JTable table;
    private final List<ScanIssue> issues = new ArrayList<>(); // EDT-only

    final JButton activeBtn;
    final JButton stopBtn;
    private final JLabel statusLabel;
    private final JProgressBar progress;

    private final JTextArea descArea;
    private final RequestEditor reqEditor;
    private final ResponseViewer respViewer;

    public ScannerPanel() {
        setLayout(new BorderLayout());
        setBackground(Theme.BG_DARK);

        // ── Top: Controls ──
        JPanel controls = new JPanel(new MigLayout("insets 6 10 6 10", "[]8[]8[]16[]push[]"));
        controls.setBackground(Theme.BG_PANEL);
        controls.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER));

        JButton passiveBtn = Theme.createStyledButton("Passive Scan Info");
        passiveBtn.addActionListener(e -> JOptionPane.showMessageDialog(this,
                "Passive scanning runs automatically on proxy traffic.",
                "Passive Scan", JOptionPane.INFORMATION_MESSAGE));
        controls.add(passiveBtn);

        activeBtn = Theme.createStyledButton("Start Active Scan");
        activeBtn.setForeground(Theme.HIGHLIGHT);
        activeBtn.addActionListener(e -> promptAndScan());
        controls.add(activeBtn);

        stopBtn = Theme.createStyledButton("Stop");
        stopBtn.setForeground(Theme.ERROR);
        stopBtn.setEnabled(false);
        stopBtn.addActionListener(e -> engine.stop());
        controls.add(stopBtn);

        statusLabel = new JLabel("Status: Idle");
        statusLabel.setFont(Theme.getBoldFont(13));
        statusLabel.setForeground(Theme.TEXT_SECONDARY);
        controls.add(statusLabel);

        progress = new JProgressBar(0, 100);
        progress.setStringPainted(true);
        progress.setString("0%");
        progress.setPreferredSize(new Dimension(200, 22));
        progress.setForeground(Theme.HIGHLIGHT);
        progress.setBackground(Theme.BG_DARK);
        progress.setBorder(BorderFactory.createLineBorder(Theme.BORDER));
        controls.add(progress);

        add(controls, BorderLayout.NORTH);

        // ── Middle & Bottom: Split ──
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
        split.setDividerLocation(320);
        split.setBackground(Theme.BG_DARK);
        split.setBorder(null);

        // Issues table (live, starts empty)
        String[] cols = {"#", "Issue Type", "Severity", "URL", "Confidence"};
        model = new DefaultTableModel(cols, 0) {
            public boolean isCellEditable(int r, int c) { return false; }
        };
        table = new JTable(model);
        table.setBackground(Theme.BG_DARK);
        table.setForeground(Theme.TEXT_PRIMARY);
        table.setSelectionBackground(Theme.HIGHLIGHT);
        table.setFont(Theme.getDefaultFont(12));
        table.setRowHeight(22);
        table.getColumnModel().getColumn(0).setPreferredWidth(40);
        table.getColumnModel().getColumn(2).setPreferredWidth(80);
        table.getColumnModel().getColumn(4).setPreferredWidth(80);
        table.getColumnModel().getColumn(2).setCellRenderer(createSeverityRenderer());
        table.getColumnModel().getColumn(4).setCellRenderer(createConfidenceRenderer());

        // detail views (created before the selection listener that reads them)
        descArea = Theme.createTextArea();
        descArea.setEditable(false);
        descArea.setFont(Theme.getDefaultFont(13));
        reqEditor = new RequestEditor();
        respViewer = new ResponseViewer();

        table.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int row = table.getSelectedRow();
            if (row >= 0 && row < issues.size()) showIssue(issues.get(row));
        });

        split.setTopComponent(Theme.createStyledScrollPane(table));

        // ── Detail panel ──
        JSplitPane detailSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        detailSplit.setDividerLocation(400);
        detailSplit.setBackground(Theme.BG_DARK);
        detailSplit.setBorder(null);

        JPanel descPanel = new JPanel(new BorderLayout());
        descPanel.setBackground(Theme.BG_DARK);
        descPanel.add(Theme.createHeaderLabel("Issue Detail"), BorderLayout.NORTH);
        descArea.setText("Select an issue to see its detail.");
        descPanel.add(Theme.createStyledScrollPane(descArea), BorderLayout.CENTER);
        detailSplit.setLeftComponent(descPanel);

        JTabbedPane reqResp = Theme.createStyledTabbedPane();
        reqResp.addTab("Request", reqEditor);
        reqResp.addTab("Response", respViewer);
        detailSplit.setRightComponent(reqResp);

        JPanel detailPanel = new JPanel(new BorderLayout());
        detailPanel.setBackground(Theme.BG_DARK);
        detailPanel.add(detailSplit, BorderLayout.CENTER);
        split.setBottomComponent(detailPanel);

        add(split, BorderLayout.CENTER);

        // One listener for the panel's lifetime; every scan reuses it.
        engine.addListener(new ScannerEngine.ScannerListener() {
            public void onIssueFound(ScanIssue issue) {
                SwingUtilities.invokeLater(() -> addIssue(issue));
            }
            public void onScanProgress(int checked, int total) {
                SwingUtilities.invokeLater(() -> {
                    int pct = total > 0 ? (checked * 100 / total) : 0;
                    progress.setValue(pct);
                    progress.setString(pct + "%");
                    statusLabel.setText("Status: Scanning (" + checked + "/" + total + ")");
                });
            }
            public void onScanComplete(List<ScanIssue> found) {
                SwingUtilities.invokeLater(() -> scanFinished(found.size()));
            }
        });
    }

    // ── Scan control ────────────────────────────────────────────────────

    /** The engine this panel drives; also used for passive scanning of proxied traffic. */
    public ScannerEngine getEngine() { return engine; }

    /** Live number of issues in the table; read on the EDT by the dashboard refresh. */
    public int getIssueCount() { return issues.size(); }

    private void promptAndScan() {
        String target = JOptionPane.showInputDialog(this, "Enter target URL:",
                "Start Active Scan", JOptionPane.PLAIN_MESSAGE);
        if (target == null || target.isBlank()) return;
        HttpRequestResponse req;
        try {
            req = targetForUrl(target);
        } catch (RuntimeException ex) {
            JOptionPane.showMessageDialog(this, "Invalid URL: " + ex.getMessage(),
                    "Scanner", JOptionPane.ERROR_MESSAGE);
            return;
        }
        // Explicit per-scan authorisation: the operator asked to scan this host.
        ScopeManager.getInstance().addHostToScope(req.getHost());
        startScan(req);
    }

    /** Package-private for tests: clear state and kick off an active scan of the given target. */
    void startScan(HttpRequestResponse req) {
        model.setRowCount(0);
        issues.clear();
        descArea.setText("Scanning " + req.getUrl() + " …");
        progress.setValue(0);
        progress.setString("0%");
        statusLabel.setText("Status: Scanning");
        activeBtn.setEnabled(false);
        stopBtn.setEnabled(true);
        engine.scanActive(req);
    }

    private void scanFinished(int count) {
        activeBtn.setEnabled(true);
        stopBtn.setEnabled(false);
        progress.setValue(100);
        progress.setString("100%");
        statusLabel.setText("Status: Idle — " + count + " issue(s)");
    }

    private void addIssue(ScanIssue issue) {
        issues.add(issue);
        model.addRow(new Object[]{
                issues.size(),
                issue.getName(),
                titleCase(issue.getSeverity().name()),
                issue.getUrl(),
                titleCase(issue.getConfidence().name())
        });
    }

    private void showIssue(ScanIssue issue) {
        StringBuilder sb = new StringBuilder();
        sb.append("Issue: ").append(issue.getName()).append('\n');
        sb.append("Severity: ").append(titleCase(issue.getSeverity().name())).append('\n');
        sb.append("Confidence: ").append(titleCase(issue.getConfidence().name())).append('\n');
        if (issue.getDetail() != null && !issue.getDetail().isEmpty()) {
            sb.append("Detail: ").append(issue.getDetail()).append('\n');
        }
        sb.append('\n').append("Description:\n").append(nullTo(issue.getDescription())).append('\n');
        if (issue.getRemediation() != null && !issue.getRemediation().isEmpty()) {
            sb.append('\n').append("Remediation:\n").append(issue.getRemediation()).append('\n');
        }
        descArea.setText(sb.toString());
        descArea.setCaretPosition(0);

        HttpRequestResponse rr = issue.getRequest();
        if (rr != null) {
            reqEditor.setText(rr.getRequestAsString());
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
            respViewer.setResponse(statusLine, hb.toString(), body);
        } else {
            reqEditor.setText("");
            respViewer.setResponse("", "", "");
        }
    }

    /**
     * Package-private, pure: builds a GET target request from a URL. The absolute URL is stored
     * on the request so the scan checks (which inject by rewriting the URL) and the shared sender
     * (which derives scheme/host/port from it) both behave correctly.
     */
    static HttpRequestResponse targetForUrl(String rawUrl) {
        String url = rawUrl.trim();
        if (!url.matches("(?i)^https?://.*")) url = "http://" + url;
        URI u = URI.create(url);
        String host = u.getHost();
        if (host == null) throw new IllegalArgumentException(rawUrl);
        int port = u.getPort() > 0 ? u.getPort()
                : ("https".equalsIgnoreCase(u.getScheme()) ? 443 : 80);
        String path = (u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath())
                + (u.getRawQuery() != null ? "?" + u.getRawQuery() : "");

        HttpRequestResponse r = new HttpRequestResponse();
        r.setMethod("GET");
        r.setUrl(url);
        r.setHost(host);
        r.setPort(port);
        r.setPath(path);
        Map<String, List<String>> headers = new LinkedHashMap<>();
        headers.put("Host", List.of(port == 80 || port == 443 ? host : host + ":" + port));
        headers.put("User-Agent", List.of("IronSuite"));
        headers.put("Accept", List.of("*/*"));
        r.setRequestHeaders(headers);
        return r;
    }

    private static String titleCase(String enumName) {
        if (enumName == null || enumName.isEmpty()) return "";
        return enumName.charAt(0) + enumName.substring(1).toLowerCase();
    }

    private static String nullTo(String s) { return s == null ? "" : s; }

    // ── Renderers (unchanged) ─────────────────────────────────────────────

    private static javax.swing.table.TableCellRenderer createSeverityRenderer() {
        return (table, value, isSelected, hasFocus, row, column) -> {
            JLabel lbl = new JLabel(value != null ? value.toString() : "");
            lbl.setOpaque(true);
            lbl.setFont(Theme.getBoldFont(12));
            lbl.setHorizontalAlignment(SwingConstants.CENTER);
            lbl.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));
            if (isSelected) {
                lbl.setBackground(Theme.HIGHLIGHT);
                lbl.setForeground(Theme.BG_DARK);
            } else {
                lbl.setBackground(row % 2 == 0 ? Theme.BG_DARK : Theme.TABLE_ALT);
                String s = value != null ? value.toString() : "";
                switch (s) {
                    case "High"   -> lbl.setForeground(Theme.ERROR);
                    case "Medium" -> lbl.setForeground(Theme.WARNING);
                    case "Low"    -> lbl.setForeground(new Color(0xffea00));
                    case "Info"   -> lbl.setForeground(Theme.HIGHLIGHT);
                    default       -> lbl.setForeground(Theme.TEXT_PRIMARY);
                }
            }
            return lbl;
        };
    }

    private static javax.swing.table.TableCellRenderer createConfidenceRenderer() {
        return (table, value, isSelected, hasFocus, row, column) -> {
            JLabel lbl = new JLabel(value != null ? value.toString() : "");
            lbl.setOpaque(true);
            lbl.setFont(Theme.getDefaultFont(12));
            lbl.setHorizontalAlignment(SwingConstants.CENTER);
            lbl.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));
            if (isSelected) {
                lbl.setBackground(Theme.HIGHLIGHT);
                lbl.setForeground(Theme.BG_DARK);
            } else {
                lbl.setBackground(row % 2 == 0 ? Theme.BG_DARK : Theme.TABLE_ALT);
                String s = value != null ? value.toString() : "";
                switch (s) {
                    case "Certain"   -> lbl.setForeground(Theme.SUCCESS);
                    case "Firm"      -> lbl.setForeground(new Color(0xffea00));
                    case "Tentative" -> lbl.setForeground(Theme.WARNING);
                    default          -> lbl.setForeground(Theme.TEXT_PRIMARY);
                }
            }
            return lbl;
        };
    }
}

package com.ironsuite.ui.panels;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.RaceConditionEngine;
import com.ironsuite.core.RaceConditionEngine.RaceResult;
import com.ironsuite.ui.Theme;
import com.ironsuite.ui.components.RequestEditor;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;

/**
 * Race Condition testing panel.
 *
 * <p>"Send Parallel" parses the pasted request, then drives {@link RaceConditionEngine#execute}
 * on a background {@link SwingWorker} (never the EDT) with last-byte synchronisation. Each
 * {@link RaceResult} is streamed into the table as it arrives (callbacks marshalled to the EDT);
 * when the run completes, {@link RaceConditionEngine#analyzeResults} fills the summary cards.
 */
public class RaceConditionPanel extends JPanel {

    private final RaceConditionEngine engine = new RaceConditionEngine();

    final RequestEditor editor;
    final JSpinner concurrencySpinner;
    final JCheckBox httpsCheck;
    final JButton sendBtn;
    final JTable table;
    private final DefaultTableModel model;

    private final JLabel statusesVal = statValue();
    private final JLabel uniqueBodiesVal = statValue();
    private final JLabel avgTimeVal = statValue();
    private final JLabel anomaliesVal = statValue();
    private final JLabel statusLabel;

    public RaceConditionPanel() {
        setLayout(new BorderLayout(0, 4));
        setBackground(Theme.BG_DARK);

        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        top.setBackground(Theme.BG_PANEL);
        top.add(Theme.createHeaderLabel("⚡ Race Condition Tester"));
        top.add(label("Concurrency:"));
        concurrencySpinner = new JSpinner(new SpinnerNumberModel(10, 2, 200, 5));
        top.add(concurrencySpinner);
        httpsCheck = new JCheckBox("HTTPS", false);
        httpsCheck.setForeground(Theme.TEXT_PRIMARY);
        httpsCheck.setBackground(Theme.BG_PANEL);
        top.add(httpsCheck);
        sendBtn = Theme.createStyledButton("▶ Send Parallel");
        sendBtn.setFont(Theme.getBoldFont(13));
        sendBtn.addActionListener(e -> sendParallel());
        top.add(sendBtn);
        add(top, BorderLayout.NORTH);

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        split.setBackground(Theme.BG_DARK);

        editor = new RequestEditor();
        editor.setText("POST / HTTP/1.1\nHost: example.com\nUser-Agent: IronSuite\n"
                + "Content-Type: application/x-www-form-urlencoded\nContent-Length: 0\n\n");
        split.setLeftComponent(editor);

        JPanel results = new JPanel(new BorderLayout());
        results.setBackground(Theme.BG_DARK);
        String[] cols = {"#", "Status", "Length", "Time (ms)", "Body Hash"};
        model = new DefaultTableModel(cols, 0) {
            public boolean isCellEditable(int r, int c) { return false; }
        };
        table = new JTable(model);
        table.setBackground(Theme.BG_DARK);
        table.setForeground(Theme.TEXT_PRIMARY);
        table.setSelectionBackground(Theme.HIGHLIGHT);
        table.setRowHeight(22);
        results.add(Theme.createStyledScrollPane(table), BorderLayout.CENTER);

        JPanel stats = new JPanel(new GridLayout(1, 4, 4, 0));
        stats.setBackground(Theme.BG_PANEL);
        stats.add(statCard("Unique Statuses", statusesVal));
        stats.add(statCard("Unique Bodies", uniqueBodiesVal));
        stats.add(statCard("Avg Time", avgTimeVal));
        stats.add(statCard("Anomalies", anomaliesVal));
        results.add(stats, BorderLayout.SOUTH);
        split.setRightComponent(results);
        split.setDividerLocation(450);
        add(split, BorderLayout.CENTER);

        statusLabel = new JLabel("Idle. Paste the request to replay, set concurrency, then Send Parallel.");
        statusLabel.setForeground(Theme.TEXT_SECONDARY);
        statusLabel.setFont(Theme.getDefaultFont(12));
        statusLabel.setBorder(BorderFactory.createEmptyBorder(2, 8, 4, 8));
        add(statusLabel, BorderLayout.SOUTH);
    }

    // ── Attack control ──────────────────────────────────────────────────

    private void sendParallel() {
        final HttpRequestResponse req;
        try {
            req = RawRequest.parse(editor.getText(), httpsCheck.isSelected());
        } catch (IllegalArgumentException ex) {
            warn("Invalid request: " + ex.getMessage());
            return;
        }
        final int concurrency = (int) concurrencySpinner.getValue();

        model.setRowCount(0);
        resetStats("…");
        sendBtn.setEnabled(false);
        statusLabel.setText("Sending " + concurrency + " parallel requests…");

        new SwingWorker<List<RaceResult>, Void>() {
            private List<RaceResult> collected = List.of();
            protected List<RaceResult> doInBackground() {
                engine.execute(req, concurrency, new RaceConditionEngine.RaceListener() {
                    public void onResult(RaceResult r) {
                        SwingUtilities.invokeLater(() -> addRow(r));
                    }
                    public void onComplete(List<RaceResult> all) {
                        collected = all;
                    }
                });
                return collected;
            }
            protected void done() {
                sendBtn.setEnabled(true);
                try {
                    showStats(get());
                } catch (ExecutionException ex) {
                    Throwable c = ex.getCause();
                    resetStats("—");
                    warn("Race failed: " + (c != null ? c.getMessage() : ex.getMessage()));
                    statusLabel.setText("Failed.");
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                }
            }
        }.execute();
    }

    private void addRow(RaceResult r) {
        model.addRow(new Object[]{
                r.requestIndex(),
                r.statusCode() == 0 ? "ERR" : r.statusCode(),
                r.responseLength(),
                r.responseTimeMs() < 0 ? "—" : r.responseTimeMs(),
                r.responseBodyHash()
        });
    }

    private void showStats(List<RaceResult> all) {
        Map<String, Object> a = RaceConditionEngine.analyzeResults(all);
        statusesVal.setText(String.valueOf(a.get("uniqueStatuses")));
        uniqueBodiesVal.setText(String.valueOf(a.get("uniqueResponses")));
        avgTimeVal.setText(((Number) a.get("avgResponseTime")).longValue() + " ms");
        anomaliesVal.setText(Boolean.TRUE.equals(a.get("anomalyDetected")) ? "YES" : "no");
        anomaliesVal.setForeground(Boolean.TRUE.equals(a.get("anomalyDetected"))
                ? Theme.WARNING : Theme.HIGHLIGHT);
        long errors = all.stream().filter(r -> r.statusCode() == 0).count();
        statusLabel.setText(all.size() + " responses received"
                + (errors > 0 ? ", " + errors + " error(s)" : "") + ". Differing statuses or bodies indicate a race.");
    }

    private void resetStats(String placeholder) {
        statusesVal.setText(placeholder);
        uniqueBodiesVal.setText(placeholder);
        avgTimeVal.setText(placeholder);
        anomaliesVal.setText(placeholder);
        anomaliesVal.setForeground(Theme.HIGHLIGHT);
    }

    // ── UI helpers ──────────────────────────────────────────────────────

    private static JLabel statValue() {
        JLabel v = new JLabel("—");
        v.setForeground(Theme.HIGHLIGHT);
        v.setFont(Theme.getBoldFont(18));
        return v;
    }

    private JPanel statCard(String title, JLabel valueL) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBackground(Theme.BG_PANEL);
        p.setBorder(BorderFactory.createEmptyBorder(6, 10, 6, 10));
        JLabel tl = new JLabel(title);
        tl.setForeground(Theme.TEXT_SECONDARY);
        tl.setFont(Theme.getDefaultFont(11));
        p.add(tl, BorderLayout.NORTH);
        p.add(valueL, BorderLayout.CENTER);
        return p;
    }

    private void warn(String msg) {
        JOptionPane.showMessageDialog(this, msg, "Race Condition", JOptionPane.WARNING_MESSAGE);
    }

    private JLabel label(String t) {
        JLabel l = new JLabel(t);
        l.setForeground(Theme.TEXT_SECONDARY);
        l.setFont(Theme.getDefaultFont(12));
        return l;
    }
}

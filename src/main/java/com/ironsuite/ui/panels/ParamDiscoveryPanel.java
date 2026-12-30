package com.ironsuite.ui.panels;

import com.ironsuite.core.ParamDiscoveryEngine;
import com.ironsuite.core.ParamDiscoveryEngine.*;
import com.ironsuite.ui.Theme;
import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.*;
import java.util.List;

/**
 * Hidden parameter discovery panel.
 */
public class ParamDiscoveryPanel extends JPanel {

    private final DefaultTableModel resultModel;
    private final JProgressBar progressBar;
    private final JLabel statusLabel;

    public ParamDiscoveryPanel() {
        setLayout(new BorderLayout(0, 4)); setBackground(Theme.BG_DARK);

        // Pre-init fields used in lambdas
        statusLabel = new JLabel("Ready");
        progressBar = new JProgressBar(0, 100);
        String[] cols = {"Parameter", "Orig Status", "New Status", "Orig Length", "New Length", "Δ Length", "Influential"};
        resultModel = new DefaultTableModel(cols, 0) { public boolean isCellEditable(int r, int c) { return false; } };

        // Header
        JPanel header = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        header.setBackground(Theme.BG_PANEL);
        header.add(Theme.createHeaderLabel("🔎 Parameter Discovery"));
        header.add(label("URL:"));
        JTextField urlField = new JTextField("https://example.com/api/endpoint", 30);
        urlField.setFont(Theme.getDefaultFont(12));
        header.add(urlField);
        header.add(label("Threads:"));
        JSpinner threads = new JSpinner(new SpinnerNumberModel(10, 1, 50, 5));
        header.add(threads);
        JButton startBtn = Theme.createStyledButton("▶ Discover");
        startBtn.addActionListener(e -> {
            statusLabel.setText("Discovering...");
            progressBar.setValue(0);
            resultModel.setRowCount(0);
            new Thread(() -> {
                ParamDiscoveryEngine engine = new ParamDiscoveryEngine();
                List<String> wordlist = new ArrayList<>(ParamDiscoveryEngine.DEFAULT_WORDLIST);
                engine.discover(urlField.getText(), wordlist, (int) threads.getValue(), new ParamDiscoveryListener() {
                    @Override public void onResult(ParamResult r) {
                        SwingUtilities.invokeLater(() -> {
                            resultModel.addRow(new Object[]{r.paramName(), r.originalStatus(), r.newStatus(),
                                    r.originalLength(), r.newLength(), Math.abs(r.newLength() - r.originalLength()),
                                    r.influential() ? "✅ YES" : "—"});
                        });
                    }
                    @Override public void onComplete(List<ParamResult> results) {
                        long found = results.stream().filter(ParamResult::influential).count();
                        SwingUtilities.invokeLater(() -> {
                            statusLabel.setText("Complete — " + found + " influential params found out of " + results.size());
                            progressBar.setValue(100);
                        });
                    }
                    @Override public void onProgress(int tested, int total) {
                        SwingUtilities.invokeLater(() -> progressBar.setValue(tested * 100 / total));
                    }
                });
            }).start();
        });
        header.add(startBtn);
        add(header, BorderLayout.NORTH);

        // Results table (already initialized above)
        JTable table = new JTable(resultModel);
        table.setBackground(Theme.BG_DARK); table.setForeground(Theme.TEXT_PRIMARY);
        table.setSelectionBackground(Theme.HIGHLIGHT); table.setRowHeight(24); table.setFont(Theme.getDefaultFont(12));
        add(Theme.createStyledScrollPane(table), BorderLayout.CENTER);

        // Bottom: progress + status
        JPanel bottom = new JPanel(new BorderLayout(8, 0));
        bottom.setBackground(Theme.BG_PANEL);
        bottom.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
        progressBar.setStringPainted(true);
        bottom.add(progressBar, BorderLayout.CENTER);
        statusLabel.setText("Ready — enter URL and click Discover");
        statusLabel.setForeground(Theme.TEXT_SECONDARY); statusLabel.setFont(Theme.getDefaultFont(11));
        bottom.add(statusLabel, BorderLayout.SOUTH);
        add(bottom, BorderLayout.SOUTH);
    }

    private JLabel label(String t) { JLabel l = new JLabel(t); l.setForeground(Theme.TEXT_SECONDARY); l.setFont(Theme.getDefaultFont(12)); return l; }
}

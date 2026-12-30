package com.ironsuite.ui.panels;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.SequencerEngine;
import com.ironsuite.ui.Theme;

import javax.swing.*;
import java.awt.*;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutionException;

/**
 * Sequencer panel for token randomness analysis.
 *
 * <p>"Collect &amp; Analyze" parses the pasted request, then drives
 * {@link SequencerEngine#collectSamples} on a background {@link SwingWorker} (never the EDT):
 * it replays the request, extracts one token per response with the capture-group regex, and
 * reports position-wise Shannon entropy, a chi-squared byte-uniformity statistic, serial
 * correlation and an overall rating.
 */
public class SequencerPanel extends JPanel {

    private final SequencerEngine engine = new SequencerEngine();

    final JTextArea reqArea;
    final JTextField regexField;
    final JSpinner sampleSpinner;
    final JCheckBox httpsCheck;
    final JButton startBtn;

    private final JLabel shannonVal = metricValue();
    private final JLabel chiVal = metricValue();
    private final JLabel serialVal = metricValue();
    private final JLabel ratingVal = metricValue();
    private final JLabel statusLabel;

    public SequencerPanel() {
        setLayout(new BorderLayout(0, 4));
        setBackground(Theme.BG_DARK);

        // ── Top controls ──
        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        top.setBackground(Theme.BG_PANEL);
        top.add(Theme.createHeaderLabel("📊 Sequencer — Token Analysis"));
        top.add(label("Samples:"));
        sampleSpinner = new JSpinner(new SpinnerNumberModel(500, 2, 100000, 100));
        top.add(sampleSpinner);
        httpsCheck = new JCheckBox("HTTPS", false);
        httpsCheck.setForeground(Theme.TEXT_PRIMARY);
        httpsCheck.setBackground(Theme.BG_PANEL);
        top.add(httpsCheck);
        startBtn = Theme.createStyledButton("▶ Collect & Analyze");
        startBtn.addActionListener(e -> collectAndAnalyze());
        top.add(startBtn);
        add(top, BorderLayout.NORTH);

        // ── Metric cards ──
        JPanel results = new JPanel(new GridLayout(2, 2, 8, 8));
        results.setBackground(Theme.BG_DARK);
        results.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        results.add(metricCard("Shannon Entropy", shannonVal, "bits per character"));
        results.add(metricCard("Chi-Squared", chiVal, "byte-uniformity statistic"));
        results.add(metricCard("Serial Correlation", serialVal, "adjacent-byte correlation"));
        results.add(metricCard("Overall Rating", ratingVal, "EXCELLENT / REASONABLE / POOR / FAILED"));
        add(results, BorderLayout.CENTER);

        // ── Request + regex ──
        reqArea = Theme.createTextArea();
        reqArea.setText("GET / HTTP/1.1\nHost: example.com\nUser-Agent: IronSuite\nAccept: */*\n\n");
        reqArea.setRows(6);

        JPanel bottom = new JPanel(new BorderLayout(4, 4));
        bottom.setBackground(Theme.BG_DARK);
        bottom.setBorder(BorderFactory.createEmptyBorder(4, 10, 10, 10));

        JPanel regexPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        regexPanel.setBackground(Theme.BG_DARK);
        regexPanel.add(label("Extraction Regex (group 1 = token):"));
        regexField = new JTextField("(?i)Set-Cookie:\\s*JSESSIONID=([^;\\s]+)", 40);
        regexField.setFont(Theme.getMonoFont(12));
        regexPanel.add(regexField);
        bottom.add(regexPanel, BorderLayout.NORTH);
        bottom.add(Theme.createStyledScrollPane(reqArea), BorderLayout.CENTER);

        statusLabel = new JLabel("Idle. Paste a request whose response sets a token, then Collect & Analyze.");
        statusLabel.setForeground(Theme.TEXT_SECONDARY);
        statusLabel.setFont(Theme.getDefaultFont(12));
        statusLabel.setBorder(BorderFactory.createEmptyBorder(4, 2, 0, 0));
        bottom.add(statusLabel, BorderLayout.SOUTH);

        add(bottom, BorderLayout.SOUTH);
    }

    // ── Collection ──────────────────────────────────────────────────────

    private void collectAndAnalyze() {
        final String regex = regexField.getText();
        final int count = (int) sampleSpinner.getValue();
        final HttpRequestResponse req;
        try {
            req = RawRequest.parse(reqArea.getText(), httpsCheck.isSelected());
        } catch (IllegalArgumentException ex) {
            warn("Invalid request: " + ex.getMessage());
            return;
        }

        startBtn.setEnabled(false);
        resetMetrics("…");
        statusLabel.setText("Collecting up to " + count + " samples…");

        new SwingWorker<List<String>, Void>() {
            protected List<String> doInBackground() {
                return engine.collectSamples(req, regex, count, null);
            }
            protected void done() {
                startBtn.setEnabled(true);
                try {
                    showResults(get());
                } catch (ExecutionException ex) {
                    Throwable c = ex.getCause();
                    resetMetrics("—");
                    warn("Collection failed: " + (c != null ? c.getMessage() : ex.getMessage()));
                    statusLabel.setText("Failed.");
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                }
            }
        }.execute();
    }

    private void showResults(List<String> tokens) {
        String counts = "  (failed requests: " + engine.getFailedRequestCount()
                + ", unmatched responses: " + engine.getUnmatchedResponseCount() + ")";
        if (tokens.size() < 2) {
            resetMetrics("—");
            ratingVal.setText(SequencerEngine.Rating.FAILED.name());
            statusLabel.setText("Only " + tokens.size() + " token(s) collected — need at least 2." + counts);
            return;
        }
        shannonVal.setText(fmt(engine.shannonEntropy(tokens)));
        chiVal.setText(fmt(engine.chiSquared(tokens)));
        serialVal.setText(fmt(engine.serialCorrelation(tokens)));
        ratingVal.setText(engine.rate(tokens).name());
        statusLabel.setText(tokens.size() + " tokens analysed." + counts);
    }

    private void resetMetrics(String placeholder) {
        shannonVal.setText(placeholder);
        chiVal.setText(placeholder);
        serialVal.setText(placeholder);
        ratingVal.setText(placeholder);
    }

    // ── UI helpers ──────────────────────────────────────────────────────

    private static String fmt(double v) {
        return String.format(Locale.ROOT, "%.3f", v);
    }

    private static JLabel metricValue() {
        JLabel v = new JLabel("—");
        v.setForeground(Theme.HIGHLIGHT);
        v.setFont(Theme.getBoldFont(28));
        return v;
    }

    private JPanel metricCard(String title, JLabel valueL, String desc) {
        JPanel card = new JPanel(new BorderLayout());
        card.setBackground(Theme.BG_PANEL);
        card.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER),
                BorderFactory.createEmptyBorder(16, 16, 16, 16)));
        JLabel titleL = new JLabel(title);
        titleL.setForeground(Theme.TEXT_SECONDARY);
        titleL.setFont(Theme.getDefaultFont(12));
        JLabel descL = new JLabel(desc);
        descL.setForeground(Theme.TEXT_SECONDARY);
        descL.setFont(Theme.getDefaultFont(11));
        card.add(titleL, BorderLayout.NORTH);
        card.add(valueL, BorderLayout.CENTER);
        card.add(descL, BorderLayout.SOUTH);
        return card;
    }

    private void warn(String msg) {
        JOptionPane.showMessageDialog(this, msg, "Sequencer", JOptionPane.WARNING_MESSAGE);
    }

    private JLabel label(String t) {
        JLabel l = new JLabel(t);
        l.setForeground(Theme.TEXT_SECONDARY);
        l.setFont(Theme.getDefaultFont(12));
        return l;
    }
}

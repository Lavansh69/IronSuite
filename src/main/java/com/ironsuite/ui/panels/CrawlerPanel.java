package com.ironsuite.ui.panels;

import com.ironsuite.core.CrawlerEngine;
import com.ironsuite.core.ScopeManager;
import com.ironsuite.ui.Theme;
import net.miginfocom.swing.MigLayout;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Web crawler panel -- fully wired to CrawlerEngine.
 * Displays real-time results as pages are crawled.
 */
public class CrawlerPanel extends JPanel {

    private final DefaultTableModel tableModel;
    private final JLabel crawledVal;
    private final JLabel linksVal;
    private final JLabel errorsVal;
    private final JProgressBar progress;
    private final JButton startBtn;
    private final JButton pauseBtn;
    private final JButton stopBtn;
    private final JTextField urlField;
    private final JSpinner depthSpinner;
    private final JSpinner pagesSpinner;
    private final JSpinner threadsSpinner;
    private final JLabel statusLbl;

    private CrawlerEngine engine;
    private final AtomicInteger rowCounter = new AtomicInteger(0);
    private final AtomicInteger errorCount = new AtomicInteger(0);
    private final AtomicInteger linkCount  = new AtomicInteger(0);

    public CrawlerPanel() {
        setLayout(new MigLayout("insets 12, fill, wrap 1, gapy 8", "[grow, fill]"));
        setBackground(Theme.BG_DARK);

        // ---- Configuration -----------------------------------------------
        JPanel configPanel = new JPanel(new MigLayout(
                "insets 12, wrap 4, gapy 6",
                "[right]8[180!, grow]16[right]8[180!, grow]"));
        configPanel.setBackground(Theme.BG_PANEL);
        configPanel.setBorder(BorderFactory.createCompoundBorder(
                new Theme.RoundedBorder(Theme.BORDER, 10),
                BorderFactory.createEmptyBorder(4, 4, 4, 4)));

        configPanel.add(Theme.createHeaderLabel("Crawler Configuration"), "span 4, gapbottom 6");

        configPanel.add(label("Target URL:"));
        urlField = styledField("https://www.w3schools.com/");
        configPanel.add(urlField, "span 3, growx");

        configPanel.add(label("Max Depth:"));
        depthSpinner   = spinner(3, 1, 20);
        configPanel.add(depthSpinner, "growx");

        configPanel.add(label("Max Pages:"));
        pagesSpinner   = spinner(500, 1, 50000);
        configPanel.add(pagesSpinner, "growx");

        configPanel.add(label("Threads:"));
        threadsSpinner = spinner(5, 1, 20);
        configPanel.add(threadsSpinner, "growx, wrap");

        JPanel checkPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 16, 0));
        checkPanel.setOpaque(false);
        checkPanel.add(styledCheck("Follow Redirects", true));
        checkPanel.add(styledCheck("Parse JavaScript", true));
        checkPanel.add(styledCheck("Parse CSS", true));
        checkPanel.add(styledCheck("Respect robots.txt", true));
        configPanel.add(checkPanel, "span 4, gaptop 4");

        add(configPanel, "growx");

        // ---- Results table (declared early so listeners can access model) --
        String[] cols = {"#", "URL", "Status", "Depth"};
        tableModel = new DefaultTableModel(cols, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        JTable table = Theme.createStyledTable(cols, new Object[0][0]);
        table.setModel(tableModel);
        table.getColumnModel().getColumn(0).setPreferredWidth(40);
        table.getColumnModel().getColumn(1).setPreferredWidth(450);
        table.getColumnModel().getColumn(2).setPreferredWidth(60);
        table.getColumnModel().getColumn(3).setPreferredWidth(55);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);

        // Keep a reference to the scroll pane so we can auto-scroll
        JScrollPane tableScroll = Theme.createStyledScrollPane(table);

        // ---- Control Bar --------------------------------------------------
        JPanel controlBar = new JPanel(new MigLayout("insets 0, gap 8"));
        controlBar.setOpaque(false);

        startBtn = Theme.createStyledButton("Start Crawl");
        startBtn.setForeground(Theme.HIGHLIGHT);
        startBtn.addActionListener(e -> startCrawl(table));
        controlBar.add(startBtn);

        pauseBtn = Theme.createStyledButton("Pause");
        pauseBtn.setForeground(Theme.WARNING);
        pauseBtn.setEnabled(false);
        pauseBtn.addActionListener(e -> stopCrawl("Paused by user"));
        controlBar.add(pauseBtn);

        stopBtn = Theme.createStyledButton("Stop");
        stopBtn.setForeground(Theme.ERROR);
        stopBtn.setEnabled(false);
        stopBtn.addActionListener(e -> stopCrawl("Stopped by user"));
        controlBar.add(stopBtn);

        JButton clearBtn = Theme.createStyledButton("Clear Results");
        clearBtn.addActionListener(e -> clearAll());
        controlBar.add(clearBtn);

        statusLbl = new JLabel("Ready");
        statusLbl.setFont(Theme.getBoldFont(12));
        statusLbl.setForeground(Theme.TEXT_SECONDARY);
        controlBar.add(statusLbl, "gapleft 16");

        add(controlBar, "growx");

        // ---- Stats Bar ----------------------------------------------------
        JPanel statsPanel = new JPanel(new MigLayout("insets 8 12 8 12", "[]24[]24[]push[]"));
        statsPanel.setBackground(Theme.BG_PANEL);
        statsPanel.setBorder(new Theme.RoundedBorder(Theme.BORDER, 8));

        crawledVal = statVal("0");
        linksVal   = statVal("0");
        errorsVal  = statVal("0");

        statsPanel.add(statGroup("Pages Crawled:", crawledVal));
        statsPanel.add(statGroup("Links Found:",   linksVal));
        statsPanel.add(statGroup("Errors:",        errorsVal));

        progress = new JProgressBar(0, 100);
        progress.setIndeterminate(false);
        progress.setStringPainted(true);
        progress.setString("Idle");
        progress.setPreferredSize(new Dimension(220, 20));
        progress.setForeground(Theme.HIGHLIGHT);
        progress.setBackground(Theme.BG_DARK);
        progress.setBorder(BorderFactory.createLineBorder(Theme.BORDER));
        statsPanel.add(progress);

        add(statsPanel, "growx");

        // ---- Results Table ------------------------------------------------
        add(tableScroll, "grow");
    }

    // ---- Crawl Control ----------------------------------------------------

    private void startCrawl(JTable table) {
        String url = urlField.getText().trim();
        if (url.isEmpty()) {
            JOptionPane.showMessageDialog(this,
                    "Please enter a target URL.", "Crawler", JOptionPane.WARNING_MESSAGE);
            return;
        }
        if (!url.startsWith("http://") && !url.startsWith("https://")) {
            url = "https://" + url;
            urlField.setText(url);
        }

        clearAll();
        progress.setIndeterminate(true);
        progress.setString("Crawling...");
        startBtn.setEnabled(false);
        pauseBtn.setEnabled(true);
        stopBtn.setEnabled(true);
        statusLbl.setText("Crawling: " + url);

        // Explicit per-crawl authorisation: the operator asked to crawl this host, so add it to
        // the scope. The engine is default-deny and would otherwise refuse to fetch the seed.
        ScopeManager.getInstance().addHostToScope(hostOf(url));

        engine = new CrawlerEngine();
        engine.setMaxPages((Integer) pagesSpinner.getValue());

        final String finalUrl = url;
        engine.addListener(new CrawlerEngine.CrawlerListener() {

            @Override
            public void onUrlFound(String foundUrl, String source, int depth) {
                int c = linkCount.incrementAndGet();
                SwingUtilities.invokeLater(() -> linksVal.setText(String.format("%,d", c)));
            }

            @Override
            public void onPageCrawled(String pageUrl, int statusCode, int depth) {
                int rowNum = rowCounter.incrementAndGet();
                SwingUtilities.invokeLater(() -> {
                    tableModel.addRow(new Object[]{rowNum, pageUrl, statusCode, depth});
                    crawledVal.setText(String.format("%,d", rowNum));
                    // Auto-scroll to newest row
                    int last = tableModel.getRowCount() - 1;
                    if (last >= 0) {
                        table.scrollRectToVisible(table.getCellRect(last, 0, true));
                    }
                });
            }

            @Override
            public void onComplete(int totalUrls, int totalPages) {
                SwingUtilities.invokeLater(() -> {
                    progress.setIndeterminate(false);
                    progress.setValue(100);
                    progress.setString("Complete");
                    startBtn.setEnabled(true);
                    pauseBtn.setEnabled(false);
                    stopBtn.setEnabled(false);
                    statusLbl.setText("Done - " + totalPages + " pages, " + totalUrls + " URLs");
                    linksVal.setText(String.format("%,d", totalUrls));
                });
            }

            @Override
            public void onError(String errorUrl, String error) {
                int ec = errorCount.incrementAndGet();
                SwingUtilities.invokeLater(() -> errorsVal.setText(String.valueOf(ec)));
            }
        });

        engine.start(finalUrl,
                (Integer) depthSpinner.getValue(),
                (Integer) threadsSpinner.getValue());
    }

    private void stopCrawl(String reason) {
        if (engine != null) engine.stop();
        progress.setIndeterminate(false);
        progress.setString("Stopped");
        startBtn.setEnabled(true);
        pauseBtn.setEnabled(false);
        stopBtn.setEnabled(false);
        statusLbl.setText(reason + " - " + rowCounter.get() + " pages crawled");
    }

    private void clearAll() {
        tableModel.setRowCount(0);
        rowCounter.set(0);
        errorCount.set(0);
        linkCount.set(0);
        crawledVal.setText("0");
        linksVal.setText("0");
        errorsVal.setText("0");
        progress.setValue(0);
        progress.setIndeterminate(false);
        progress.setString("Idle");
        statusLbl.setText("Ready");
    }

    // ---- Helpers ----------------------------------------------------------

    /** Host of an absolute http(s) URL, or {@code null} if it cannot be parsed. */
    static String hostOf(String url) {
        try {
            return java.net.URI.create(url).getHost();
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static JLabel label(String text) {
        JLabel l = new JLabel(text);
        l.setFont(Theme.getDefaultFont(13));
        l.setForeground(Theme.TEXT_SECONDARY);
        return l;
    }

    private static JTextField styledField(String text) {
        JTextField tf = new JTextField(text);
        tf.setBackground(Theme.BG_DARK);
        tf.setForeground(Theme.TEXT_PRIMARY);
        tf.setCaretColor(Theme.HIGHLIGHT);
        tf.setFont(Theme.getDefaultFont(13));
        tf.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER),
                BorderFactory.createEmptyBorder(4, 8, 4, 8)));
        return tf;
    }

    private static JSpinner spinner(int value, int min, int max) {
        JSpinner s = new JSpinner(new SpinnerNumberModel(value, min, max, 1));
        s.setFont(Theme.getDefaultFont(13));
        return s;
    }

    private static JCheckBox styledCheck(String text, boolean selected) {
        JCheckBox cb = new JCheckBox(text, selected);
        cb.setForeground(Theme.TEXT_PRIMARY);
        cb.setFont(Theme.getDefaultFont(13));
        cb.setOpaque(false);
        return cb;
    }

    private static JLabel statVal(String v) {
        JLabel l = new JLabel(v);
        l.setFont(Theme.getBoldFont(14));
        l.setForeground(Theme.HIGHLIGHT);
        return l;
    }

    private static JPanel statGroup(String labelText, JLabel valueLabel) {
        JPanel p = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        p.setOpaque(false);
        JLabel lbl = new JLabel(labelText);
        lbl.setFont(Theme.getDefaultFont(12));
        lbl.setForeground(Theme.TEXT_SECONDARY);
        p.add(lbl);
        p.add(valueLabel);
        return p;
    }
}

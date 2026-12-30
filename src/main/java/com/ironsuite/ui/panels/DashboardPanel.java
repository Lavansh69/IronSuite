package com.ironsuite.ui.panels;

import com.ironsuite.ui.Theme;
import net.miginfocom.swing.MigLayout;

import javax.swing.*;
import java.awt.*;
import java.awt.geom.RoundRectangle2D;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;

/**
 * Dashboard overview panel.
 * <p>
 * Shows metric cards, activity log, and a quick-start guide.
 * </p>
 */
public class DashboardPanel extends JPanel {

    private final JLabel totalRequestsValue;
    private final JLabel inScopeValue;
    private final JLabel issuesValue;
    private final JLabel proxyStatusValue;
    private final JTextArea activityLog;
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss");

    public DashboardPanel() {
        setLayout(new MigLayout("insets 18, fill, wrap 1, gapy 14", "[grow, fill]"));
        setBackground(Theme.BG_DARK);

        // ── Stat Cards Row ──
        JPanel cardsPanel = new JPanel(new MigLayout("insets 0, gap 14", "[25%, fill][25%, fill][25%, fill][25%, fill]"));
        cardsPanel.setOpaque(false);

        totalRequestsValue = new JLabel("0", SwingConstants.CENTER);
        cardsPanel.add(createCard("📊  Total Requests", totalRequestsValue,
                new Color(0x0f3460), Theme.BG_DARK));

        inScopeValue = new JLabel("0", SwingConstants.CENTER);
        cardsPanel.add(createCard("🎯  In-Scope Requests", inScopeValue,
                new Color(0x1b4332), Theme.BG_DARK));

        issuesValue = new JLabel("0", SwingConstants.CENTER);
        cardsPanel.add(createCard("⚠  Issues Found", issuesValue,
                new Color(0x5c2018), Theme.BG_DARK));

        proxyStatusValue = new JLabel("Stopped", SwingConstants.CENTER);
        proxyStatusValue.setForeground(Theme.ERROR);
        cardsPanel.add(createCard("🔌  Proxy Status", proxyStatusValue,
                Theme.BG_DARK, Theme.BG_PANEL));

        add(cardsPanel, "growx");

        // ── Second row: v2.0 Enterprise Stats ──
        JPanel versionBanner = new JPanel(new MigLayout("insets 6 12 6 12, fill", "[left][right]")) {
            @Override protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setPaint(new GradientPaint(0, 0, new Color(0x0f3460), getWidth(), 0, new Color(0x1b4332)));
                g2.fill(new java.awt.geom.RoundRectangle2D.Float(0, 0, getWidth(), getHeight(), 10, 10));
                g2.dispose();
            }
        };
        versionBanner.setOpaque(false);
        JLabel verLabel = new JLabel("IronSuite v" + com.ironsuite.IronSuiteApp.APP_VERSION
                + " — Enterprise Web Security Platform");
        verLabel.setFont(Theme.getBoldFont(13)); verLabel.setForeground(Theme.HIGHLIGHT);
        versionBanner.add(verLabel, "cell 0 0");
        JLabel featLabel = new JLabel("Local project  |  HTTP history  |  Reports");
        featLabel.setFont(Theme.getDefaultFont(11)); featLabel.setForeground(Theme.TEXT_SECONDARY);
        versionBanner.add(featLabel, "cell 1 0");
        add(versionBanner, "growx");

        // ── Activity Log ──
        add(Theme.createHeaderLabel("📋  Recent Activity"), "gaptop 8");
        activityLog = new JTextArea(8, 0);
        activityLog.setEditable(false);
        activityLog.setFont(Theme.getMonoFont(12));
        activityLog.setBackground(Theme.BG_PANEL);
        activityLog.setForeground(Theme.TEXT_SECONDARY);
        activityLog.setCaretColor(Theme.HIGHLIGHT);
        activityLog.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        JScrollPane logScroll = Theme.createStyledScrollPane(activityLog);
        add(logScroll, "growx, h 140!");

        // The log grows without bound otherwise, so the operator needs a way to clear it that
        // actually empties the area rather than just scrolling it.
        JButton clearLogButton = new JButton("Clear Activity Log");
        clearLogButton.setFont(Theme.getDefaultFont(12));
        clearLogButton.addActionListener(e -> {
            activityLog.setText("");
            addActivityLog("Activity log cleared");
        });
        add(clearLogButton, "align right, gaptop 4");

        // Seed with initial events
        addActivityLog("IronSuite v2.1.0 initialized — Enterprise Web Security Platform");
        addActivityLog("PDF/HTML report generation engine initialized");

        // ── Quick Start Guide ──
        add(Theme.createHeaderLabel("🚀  Quick Start"), "gaptop 4");
        JPanel guidePanel = new JPanel(new MigLayout("insets 12, wrap 1, gapy 6", "[grow]"));
        guidePanel.setBackground(Theme.BG_PANEL);
        guidePanel.setBorder(BorderFactory.createCompoundBorder(
                new Theme.RoundedBorder(Theme.BORDER, 12),
                BorderFactory.createEmptyBorder(6, 6, 6, 6)));

        String[] steps = {
                "Configure your browser proxy to 127.0.0.1:" + SettingsPanel.port(),
                "Install the IronSuite CA certificate for TLS interception",
                "Navigate to your target application in the browser",
                "Use the Scanner tab to discover vulnerabilities automatically",
                "Review findings in the Organizer and generate reports",
                "Use the AI Assistant to analyze and validate findings"
        };
        for (int i = 0; i < steps.length; i++) {
            JLabel step = new JLabel();
            step.setText("<html><span style='color:#00d2ff;font-weight:bold'>" + (i + 1)
                    + ".</span>&nbsp; " + steps[i] + "</html>");
            step.setFont(Theme.getDefaultFont(14));
            step.setForeground(Theme.TEXT_PRIMARY);
            step.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
            guidePanel.add(step, "growx");
        }
        add(guidePanel, "growx");
    }

    // ── Public API ─────────────────────────────────────────────────

    public void updateRequestCount(int count) {
        totalRequestsValue.setText(String.valueOf(count));
    }

    public void updateInScopeCount(int count) {
        inScopeValue.setText(String.valueOf(count));
    }

    public void updateIssueCount(int count) {
        issuesValue.setText(String.valueOf(count));
    }

    /** Read-back used by tests and the status refresh; must run on the EDT. */
    public String getRequestCountText() { return totalRequestsValue.getText(); }
    public String getInScopeCountText() { return inScopeValue.getText(); }
    public String getIssueCountText() { return issuesValue.getText(); }

    public void addActivityLog(String message) {
        String ts = "[" + LocalTime.now().format(TIME_FMT) + "] ";
        activityLog.append(ts + message + "\n");
        activityLog.setCaretPosition(activityLog.getDocument().getLength());
    }

    public void setProxyStatus(boolean running) {
        proxyStatusValue.setText(running ? "Running" : "Stopped");
        proxyStatusValue.setForeground(running ? Theme.SUCCESS : Theme.ERROR);
    }

    /** Read-back of the activity log used by tests; must be called on the EDT. */
    String getActivityLogText() {
        return activityLog.getText();
    }

    // ── Card builder ───────────────────────────────────────────────

    private JPanel createCard(String title, JLabel valueLabel, Color gradTop, Color gradBot) {
        JPanel card = new JPanel(new MigLayout("insets 16, wrap 1, align center center", "[center]")) {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setPaint(new GradientPaint(0, 0, gradTop, 0, getHeight(), gradBot));
                g2.fill(new RoundRectangle2D.Float(0, 0, getWidth(), getHeight(), 16, 16));
                g2.dispose();
            }
        };
        card.setOpaque(false);
        card.setBorder(new Theme.RoundedBorder(Theme.BORDER, 16));
        card.setPreferredSize(new Dimension(0, 130));

        JLabel titleLabel = new JLabel(title);
        titleLabel.setFont(Theme.getDefaultFont(13));
        titleLabel.setForeground(Theme.TEXT_SECONDARY);

        valueLabel.setFont(Theme.getBoldFont(36));
        if (valueLabel.getForeground().equals(new JLabel().getForeground())) {
            valueLabel.setForeground(Theme.HIGHLIGHT);
        }

        card.add(titleLabel, "gapbottom 6");
        card.add(valueLabel);
        return card;
    }
}

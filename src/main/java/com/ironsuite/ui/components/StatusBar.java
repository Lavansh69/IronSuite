package com.ironsuite.ui.components;

import com.ironsuite.ui.Theme;

import javax.swing.*;
import javax.swing.Timer;
import java.awt.*;
import java.text.DecimalFormat;
import net.miginfocom.swing.MigLayout;

/**
 * Status bar displayed at the bottom of the MainFrame.
 * <p>
 * Shows proxy status, current activity, memory usage, and request count.
 * </p>
 */
public class StatusBar extends JPanel {

    private boolean proxyRunning = false;
    private final JLabel proxyStatusLabel;
    private final JLabel activityLabel;
    private final JLabel memoryLabel;
    private final JLabel requestCountLabel;
    private int requestCount = 0;
    private final StatusDot statusDot;

    public StatusBar() {
        setLayout(new MigLayout("insets 4 10 4 10, fillx", "[left][center, grow][right]"));
        setBackground(Theme.BG_PANEL);
        setBorder(BorderFactory.createMatteBorder(1, 0, 0, 0, Theme.BORDER));
        setPreferredSize(new Dimension(0, 28));

        // ── Left: proxy indicator ──
        JPanel leftPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        leftPanel.setOpaque(false);
        statusDot = new StatusDot();
        leftPanel.add(statusDot);
        proxyStatusLabel = new JLabel("Proxy: Stopped");
        proxyStatusLabel.setFont(Theme.getDefaultFont(12));
        proxyStatusLabel.setForeground(Theme.ERROR);
        leftPanel.add(proxyStatusLabel);
        add(leftPanel, "cell 0 0");

        // ── Center: activity ──
        activityLabel = new JLabel("Ready");
        activityLabel.setFont(Theme.getDefaultFont(12));
        activityLabel.setForeground(Theme.TEXT_SECONDARY);
        activityLabel.setHorizontalAlignment(SwingConstants.CENTER);
        add(activityLabel, "cell 1 0, growx");

        // ── Right: memory + requests ──
        JPanel rightPanel = new JPanel(new FlowLayout(FlowLayout.RIGHT, 12, 0));
        rightPanel.setOpaque(false);
        requestCountLabel = new JLabel("0 requests");
        requestCountLabel.setFont(Theme.getDefaultFont(12));
        requestCountLabel.setForeground(Theme.TEXT_SECONDARY);
        rightPanel.add(requestCountLabel);

        memoryLabel = new JLabel();
        memoryLabel.setFont(Theme.getDefaultFont(12));
        memoryLabel.setForeground(Theme.TEXT_SECONDARY);
        rightPanel.add(memoryLabel);
        add(rightPanel, "cell 2 0");

        updateMemory();
        // Refresh memory every 2 seconds
        Timer timer = new Timer(2000, e -> updateMemory());
        timer.start();
    }

    /** Update the proxy status indicator. */
    public void setProxyStatus(boolean running) {
        this.proxyRunning = running;
        statusDot.setRunning(running);
        proxyStatusLabel.setText("Proxy: " + (running ? "Running" : "Stopped"));
        proxyStatusLabel.setForeground(running ? Theme.SUCCESS : Theme.ERROR);
    }

    /** Set the central activity text. */
    public void setActivity(String text) {
        activityLabel.setText(text);
    }

    /** Increment the displayed request count. */
    public void incrementRequestCount() {
        requestCount++;
        requestCountLabel.setText(requestCount + " request" + (requestCount != 1 ? "s" : ""));
    }

    private void updateMemory() {
        Runtime rt = Runtime.getRuntime();
        long used  = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024);
        long total = rt.totalMemory() / (1024 * 1024);
        memoryLabel.setText(used + " / " + total + " MB");
    }

    /** Small painted circle indicating proxy state. */
    private static class StatusDot extends JComponent {
        private boolean running = false;
        StatusDot() {
            setPreferredSize(new Dimension(12, 12));
        }
        void setRunning(boolean r) {
            this.running = r;
            repaint();
        }
        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(running ? Theme.SUCCESS : Theme.ERROR);
            g2.fillOval(0, 0, 12, 12);
            g2.dispose();
        }
    }
}

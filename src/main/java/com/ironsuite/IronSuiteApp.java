package com.ironsuite;

import com.formdev.flatlaf.FlatDarkLaf;
import com.ironsuite.ui.MainFrame;
import com.ironsuite.ui.Theme;

import javax.swing.*;
import java.awt.*;

/**
 * IronSuite Application Entry Point.
 * Initializes the FlatLaf dark theme, configures custom UI properties,
 * and launches the main application window on the Event Dispatch Thread.
 */
public class IronSuiteApp {

    public static final String APP_NAME = "IronSuite";
    public static final String APP_VERSION = "2.1.0";
    public static final String APP_TITLE = "IronSuite v" + APP_VERSION + " \u2014 Enterprise Web Security Platform";

    public static void main(String[] args) {
        // Configure FlatLaf before any Swing component creation
        configureLookAndFeel();

        // Initialize default project database
        try {
            java.nio.file.Path dbPath = java.nio.file.Path.of(System.getProperty("user.home"), ".ironsuite", "project.irondb");
            if (args.length == 3 && ("--project".equals(args[0]) || "--new-project".equals(args[0]))) {
                dbPath = java.nio.file.Path.of(args[1]).toAbsolutePath();
                ProcessHandle previous = ProcessHandle.of(Long.parseLong(args[2])).orElse(null);
                if (previous != null) previous.onExit().get(30, java.util.concurrent.TimeUnit.SECONDS);
                if ("--project".equals(args[0]) || java.nio.file.Files.size(dbPath) != 0)
                    com.ironsuite.core.ProjectDatabase.validateProject(dbPath);
            }
            java.nio.file.Files.createDirectories(dbPath.getParent());
            com.ironsuite.core.ProjectDatabase db = com.ironsuite.core.ProjectDatabase.getInstance();
            db.open(dbPath.toString());
            // Notes and findings are written through to the same database as they are made, so the
            // workspace survives a restart. This also repopulates the store from earlier rows.
            com.ironsuite.core.OrganizerStore.getInstance().setPersistence(db);
            // SQLite keeps recent writes in its WAL until the connection closes cleanly; without
            // this hook an exit from the GUI can leave history and findings unflushed.
            Runtime.getRuntime().addShutdownHook(new Thread(db::close, "ironsuite-db-close"));
            System.out.println("[IronSuite] Default project database initialized.");
        } catch (Exception e) {
            JOptionPane.showMessageDialog(null, "Could not open project: " + e.getMessage(),
                "IronSuite", JOptionPane.ERROR_MESSAGE);
            return;
        }

        // Launch the main frame on the EDT
        SwingUtilities.invokeLater(() -> {
            try {
                System.out.println("[IronSuite] Creating main window...");
                MainFrame frame = new MainFrame();
                // The scanner panel registers its listener during construction, so persistence is
                // attached afterwards: the issues already in the database then replay into the
                // issues table instead of appearing only in the engine.
                if (com.ironsuite.core.ProjectDatabase.getInstance().isOpen()) {
                    frame.getScannerPanel().getEngine()
                            .setPersistence(com.ironsuite.core.ProjectDatabase.getInstance());
                }
                // Services start after construction so persistence is already attached when the
                // proxy begins feeding traffic into the scanner.
                frame.setTitle(APP_TITLE + "  |  " + com.ironsuite.core.ProjectDatabase.getInstance().currentFile());
                frame.start();
                frame.setVisible(true);
                frame.toFront();
                frame.requestFocus();
                System.out.println("[IronSuite] Window visible. Ready.");
            } catch (Exception ex) {
                System.err.println("[IronSuite] FATAL: Failed to create UI");
                ex.printStackTrace();
                javax.swing.JOptionPane.showMessageDialog(null,
                    "Failed to start IronSuite:\n" + ex.getMessage(),
                    "Startup Error", javax.swing.JOptionPane.ERROR_MESSAGE);
                System.exit(1);
            }
        });
    }

    /**
     * Configures FlatLaf dark theme with custom IronSuite color overrides.
     */
    private static void configureLookAndFeel() {
        // Set FlatLaf system properties for enhanced rendering
        System.setProperty("flatlaf.animation", "true");
        System.setProperty("flatlaf.useWindowDecorations", "true");

        try {
            UIManager.setLookAndFeel(new FlatDarkLaf());
        } catch (UnsupportedLookAndFeelException e) {
            System.err.println("[IronSuite] Failed to set FlatDarkLaf, falling back to system L&F");
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (Exception ex) {
                ex.printStackTrace();
            }
        }

        // Override FlatLaf defaults with IronSuite dark palette
        UIManager.put("Panel.background", Theme.BG_PRIMARY);
        UIManager.put("Panel.foreground", Theme.FG_PRIMARY);
        UIManager.put("TabbedPane.background", Theme.BG_PRIMARY);
        UIManager.put("TabbedPane.selectedBackground", Theme.BG_SECONDARY);
        UIManager.put("TabbedPane.foreground", Theme.FG_PRIMARY);
        UIManager.put("TabbedPane.selectedForeground", Theme.ACCENT_CYAN);
        UIManager.put("TabbedPane.underlineColor", Theme.ACCENT_CYAN);
        UIManager.put("TabbedPane.hoverColor", Theme.BG_TERTIARY);
        UIManager.put("TabbedPane.focusColor", Theme.ACCENT_CYAN);
        UIManager.put("TabbedPane.contentAreaColor", Theme.BG_PRIMARY);
        UIManager.put("Table.background", Theme.BG_PRIMARY);
        UIManager.put("Table.foreground", Theme.FG_PRIMARY);
        UIManager.put("Table.selectionBackground", new Color(0, 210, 255, 40));
        UIManager.put("Table.selectionForeground", Theme.FG_PRIMARY);
        UIManager.put("Table.gridColor", Theme.BORDER_COLOR);
        UIManager.put("Table.alternateRowColor", Theme.BG_TERTIARY);
        UIManager.put("TableHeader.background", Theme.BG_SECONDARY);
        UIManager.put("TableHeader.foreground", Theme.FG_SECONDARY);
        UIManager.put("Tree.background", Theme.BG_PRIMARY);
        UIManager.put("Tree.foreground", Theme.FG_PRIMARY);
        UIManager.put("Tree.selectionBackground", new Color(0, 210, 255, 40));
        UIManager.put("Tree.selectionForeground", Theme.ACCENT_CYAN);
        UIManager.put("TextField.background", Theme.BG_SECONDARY);
        UIManager.put("TextField.foreground", Theme.FG_PRIMARY);
        UIManager.put("TextArea.background", Theme.BG_SECONDARY);
        UIManager.put("TextArea.foreground", Theme.FG_PRIMARY);
        UIManager.put("Button.background", Theme.BG_TERTIARY);
        UIManager.put("Button.foreground", Theme.FG_PRIMARY);
        UIManager.put("Button.hoverBackground", Theme.ACCENT_BLUE);
        UIManager.put("ComboBox.background", Theme.BG_SECONDARY);
        UIManager.put("ComboBox.foreground", Theme.FG_PRIMARY);
        UIManager.put("List.background", Theme.BG_PRIMARY);
        UIManager.put("List.foreground", Theme.FG_PRIMARY);
        UIManager.put("List.selectionBackground", new Color(0, 210, 255, 40));
        UIManager.put("ScrollPane.background", Theme.BG_PRIMARY);
        UIManager.put("SplitPane.background", Theme.BG_PRIMARY);
        UIManager.put("SplitPane.dividerColor", Theme.BORDER_COLOR);
        UIManager.put("MenuBar.background", Theme.BG_SECONDARY);
        UIManager.put("MenuBar.foreground", Theme.FG_PRIMARY);
        UIManager.put("Menu.background", Theme.BG_SECONDARY);
        UIManager.put("Menu.foreground", Theme.FG_PRIMARY);
        UIManager.put("MenuItem.background", Theme.BG_SECONDARY);
        UIManager.put("MenuItem.foreground", Theme.FG_PRIMARY);
        UIManager.put("MenuItem.selectionBackground", Theme.ACCENT_BLUE);
        UIManager.put("PopupMenu.background", Theme.BG_SECONDARY);
        UIManager.put("ToolTip.background", Theme.BG_TERTIARY);
        UIManager.put("ToolTip.foreground", Theme.FG_PRIMARY);
        UIManager.put("ProgressBar.background", Theme.BG_TERTIARY);
        UIManager.put("ProgressBar.foreground", Theme.ACCENT_CYAN);
        UIManager.put("ProgressBar.selectionBackground", Theme.ACCENT_CYAN);
        UIManager.put("Separator.foreground", Theme.BORDER_COLOR);
        UIManager.put("ScrollBar.track", Theme.BG_PRIMARY);
        UIManager.put("ScrollBar.thumb", Theme.BG_TERTIARY);

        // Font configuration
        Font defaultFont = Theme.getDefaultFont();
        UIManager.put("defaultFont", defaultFont);

        // Anti-aliasing
        System.setProperty("awt.useSystemAAFontSettings", "on");
        System.setProperty("swing.aatext", "true");
    }

    /**
     * Creates a professional splash screen with IronSuite branding.
     */
    private static JWindow createSplashScreen() {
        JWindow splash = new JWindow();

        JPanel content = new JPanel(new BorderLayout()) {
            @Override
            protected void paintComponent(Graphics g) {
                super.paintComponent(g);
                Graphics2D g2d = (Graphics2D) g.create();
                g2d.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2d.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_LCD_HRGB);

                int w = getWidth(), h = getHeight();

                // Dark gradient background
                GradientPaint bgGrad = new GradientPaint(0, 0, new Color(0x0a, 0x0a, 0x1a),
                        w, h, new Color(0x16, 0x21, 0x3e));
                g2d.setPaint(bgGrad);
                g2d.fillRoundRect(0, 0, w, h, 20, 20);

                // Subtle grid pattern
                g2d.setColor(new Color(255, 255, 255, 8));
                for (int i = 0; i < w; i += 30) {
                    g2d.drawLine(i, 0, i, h);
                }
                for (int i = 0; i < h; i += 30) {
                    g2d.drawLine(0, i, w, i);
                }

                // Glowing accent line at top
                GradientPaint accentGrad = new GradientPaint(0, 0, new Color(0, 210, 255, 0),
                        w / 2, 0, new Color(0, 210, 255, 200));
                g2d.setPaint(accentGrad);
                g2d.fillRect(0, 0, w, 3);
                GradientPaint accentGrad2 = new GradientPaint(w / 2, 0, new Color(0, 210, 255, 200),
                        w, 0, new Color(0, 210, 255, 0));
                g2d.setPaint(accentGrad2);
                g2d.fillRect(w / 2, 0, w / 2, 3);

                // Shield icon
                int shieldX = w / 2 - 30, shieldY = 45;
                g2d.setColor(new Color(0, 210, 255, 60));
                int[] xPoints = {shieldX + 30, shieldX, shieldX, shieldX + 10, shieldX + 30, shieldX + 50, shieldX + 60, shieldX + 60};
                int[] yPoints = {shieldY, shieldY + 15, shieldY + 45, shieldY + 60, shieldY + 70, shieldY + 60, shieldY + 45, shieldY + 15};
                g2d.fillPolygon(xPoints, yPoints, 8);
                g2d.setColor(Theme.ACCENT_CYAN);
                g2d.setStroke(new BasicStroke(2f));
                g2d.drawPolygon(xPoints, yPoints, 8);

                // App name
                g2d.setFont(new Font("Segoe UI", Font.BOLD, 36));
                g2d.setColor(Color.WHITE);
                String title = "IronSuite";
                FontMetrics fm = g2d.getFontMetrics();
                g2d.drawString(title, (w - fm.stringWidth(title)) / 2, 155);

                // Tagline
                g2d.setFont(new Font("Segoe UI", Font.PLAIN, 14));
                g2d.setColor(new Color(160, 174, 192));
                String tagline = "Web Security Testing Platform";
                fm = g2d.getFontMetrics();
                g2d.drawString(tagline, (w - fm.stringWidth(tagline)) / 2, 178);

                // Version
                g2d.setFont(new Font("Segoe UI", Font.PLAIN, 11));
                g2d.setColor(new Color(100, 116, 139));
                String ver = "v" + APP_VERSION;
                fm = g2d.getFontMetrics();
                g2d.drawString(ver, (w - fm.stringWidth(ver)) / 2, 200);

                // Loading text with pulsing dots
                g2d.setFont(new Font("Segoe UI", Font.PLAIN, 12));
                g2d.setColor(Theme.ACCENT_CYAN);
                String loading = "Initializing engines...";
                fm = g2d.getFontMetrics();
                g2d.drawString(loading, (w - fm.stringWidth(loading)) / 2, h - 35);

                // Progress bar
                int barX = 60, barY = h - 20, barW = w - 120, barH = 4;
                g2d.setColor(new Color(42, 42, 74));
                g2d.fillRoundRect(barX, barY, barW, barH, 2, 2);
                // Animated progress gradient
                GradientPaint progressGrad = new GradientPaint(barX, barY, Theme.ACCENT_CYAN,
                        barX + barW * 3 / 4, barY, new Color(0, 230, 118));
                g2d.setPaint(progressGrad);
                g2d.fillRoundRect(barX, barY, barW * 3 / 4, barH, 2, 2);

                // Border glow
                g2d.setColor(new Color(0, 210, 255, 30));
                g2d.setStroke(new BasicStroke(1.5f));
                g2d.drawRoundRect(1, 1, w - 3, h - 3, 18, 18);

                g2d.dispose();
            }
        };
        content.setPreferredSize(new Dimension(480, 280));
        content.setOpaque(false);

        splash.setContentPane(content);
        splash.setBackground(new Color(0, 0, 0, 0));
        splash.pack();
        splash.setLocationRelativeTo(null);

        return splash;
    }
}

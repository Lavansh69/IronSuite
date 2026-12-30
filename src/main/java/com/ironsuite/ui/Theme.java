package com.ironsuite.ui;

import java.awt.*;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.awt.geom.RoundRectangle2D;
import javax.swing.*;
import javax.swing.border.AbstractBorder;
import javax.swing.border.EmptyBorder;
import javax.swing.table.*;

import org.fife.ui.rsyntaxtextarea.RSyntaxTextArea;
import org.fife.ui.rsyntaxtextarea.SyntaxConstants;
import org.fife.ui.rtextarea.RTextScrollPane;

/**
 * IronSuite Design System.
 * <p>
 * Central theme class providing color constants, font factories,
 * and styled component builders for a premium dark security-tool UI.
 * </p>
 */
public final class Theme {

    // ── Color Palette ──────────────────────────────────────────────
    /** Primary dark background */
    public static final Color BG_DARK    = new Color(0x1a1a2e);
    /** Panel / card background */
    public static final Color BG_PANEL   = new Color(0x16213e);
    /** Accent / interactive elements */
    public static final Color BG_ACCENT  = new Color(0x0f3460);
    /** Cyan highlight */
    public static final Color HIGHLIGHT  = new Color(0x00d2ff);
    /** Success green */
    public static final Color SUCCESS    = new Color(0x00e676);
    /** Warning orange */
    public static final Color WARNING    = new Color(0xff9100);
    /** Error red */
    public static final Color ERROR      = new Color(0xff1744);
    /** Primary text */
    public static final Color TEXT_PRIMARY   = new Color(0xe0e0e0);
    /** Secondary / muted text */
    public static final Color TEXT_SECONDARY = new Color(0xa0a0b0);
    /** Border color */
    public static final Color BORDER     = new Color(0x2a2a4a);
    /** Alternate table row */
    public static final Color TABLE_ALT  = new Color(0x1f1f3a);
    /** Transparent for overlays */
    public static final Color TRANSPARENT = new Color(0, 0, 0, 0);

    // ── Alias constants for cross-module compatibility ──────────────
    public static final Color BG_PRIMARY   = BG_DARK;
    public static final Color BG_SECONDARY = BG_PANEL;
    public static final Color BG_TERTIARY  = TABLE_ALT;
    public static final Color FG_PRIMARY   = TEXT_PRIMARY;
    public static final Color FG_SECONDARY = TEXT_SECONDARY;
    public static final Color ACCENT_CYAN  = HIGHLIGHT;
    public static final Color ACCENT_BLUE  = BG_ACCENT;
    public static final Color BORDER_COLOR = BORDER;

    private Theme() { /* utility class */ }

    // ── Fonts ──────────────────────────────────────────────────────

    private static String defaultFontFamily() {
        String os = System.getProperty("os.name", "").toLowerCase();
        if (os.contains("win")) return "Segoe UI";
        if (os.contains("mac")) return ".AppleSystemUIFont";
        return Font.SANS_SERIF;
    }

    private static String monoFontFamily() {
        GraphicsEnvironment ge = GraphicsEnvironment.getLocalGraphicsEnvironment();
        for (String name : ge.getAvailableFontFamilyNames()) {
            if (name.equalsIgnoreCase("JetBrains Mono")) return "JetBrains Mono";
        }
        return System.getProperty("os.name", "").startsWith("Windows")
                ? "Consolas" : Font.MONOSPACED;
    }

    /** Sans-serif font at the given size. */
    public static Font getDefaultFont(int size) {
        return new Font(defaultFontFamily(), Font.PLAIN, size);
    }

    /** Sans-serif font at default size (13). */
    public static Font getDefaultFont() {
        return getDefaultFont(13);
    }

    /** Bold sans-serif font at the given size. */
    public static Font getBoldFont(int size) {
        return new Font(defaultFontFamily(), Font.BOLD, size);
    }

    /** Bold sans-serif font at default size (13). */
    public static Font getBoldFont() {
        return getBoldFont(13);
    }

    /** Monospaced font at the given size. */
    public static Font getMonoFont(int size) {
        return new Font(monoFontFamily(), Font.PLAIN, size);
    }

    /** Monospaced font at default size (13). */
    public static Font getMonoFont() {
        return getMonoFont(13);
    }

    // ── UI Manager Defaults ────────────────────────────────────────

    /**
     * Override UIManager defaults to match IronSuite's design language.
     * Call once at startup after installing FlatDarkLaf.
     */
    public static void setupUIDefaults() {
        UIManager.put("Panel.background",          BG_DARK);
        UIManager.put("TextField.background",      BG_PANEL);
        UIManager.put("TextField.foreground",       TEXT_PRIMARY);
        UIManager.put("TextField.caretForeground",  HIGHLIGHT);
        UIManager.put("TextArea.background",        BG_PANEL);
        UIManager.put("TextArea.foreground",        TEXT_PRIMARY);
        UIManager.put("TextArea.caretForeground",   HIGHLIGHT);
        UIManager.put("Table.background",           BG_DARK);
        UIManager.put("Table.foreground",           TEXT_PRIMARY);
        UIManager.put("Table.selectionBackground",  new Color(0x00d2ff, false));
        UIManager.put("Table.selectionForeground",  BG_DARK);
        UIManager.put("Table.gridColor",            BORDER);
        UIManager.put("TableHeader.background",     BG_ACCENT);
        UIManager.put("TableHeader.foreground",     TEXT_PRIMARY);
        UIManager.put("Tree.background",            BG_DARK);
        UIManager.put("Tree.foreground",            TEXT_PRIMARY);
        UIManager.put("Tree.selectionBackground",   HIGHLIGHT);
        UIManager.put("Tree.selectionForeground",   BG_DARK);
        UIManager.put("List.background",            BG_DARK);
        UIManager.put("List.foreground",            TEXT_PRIMARY);
        UIManager.put("ScrollPane.background",      BG_DARK);
        UIManager.put("TabbedPane.selectedBackground", BG_PANEL);
        UIManager.put("TabbedPane.background",      BG_DARK);
        UIManager.put("TabbedPane.foreground",      TEXT_PRIMARY);
        UIManager.put("TabbedPane.underlineColor",  HIGHLIGHT);
        UIManager.put("TabbedPane.focusColor",      HIGHLIGHT);
        UIManager.put("SplitPane.background",       BG_DARK);
        UIManager.put("ToolBar.background",         BG_DARK);
        UIManager.put("MenuBar.background",         BG_PANEL);
        UIManager.put("Menu.background",            BG_PANEL);
        UIManager.put("Menu.foreground",            TEXT_PRIMARY);
        UIManager.put("MenuItem.background",        BG_PANEL);
        UIManager.put("MenuItem.foreground",        TEXT_PRIMARY);
        UIManager.put("MenuItem.selectionBackground", BG_ACCENT);
        UIManager.put("PopupMenu.background",       BG_PANEL);
        UIManager.put("ComboBox.background",        BG_PANEL);
        UIManager.put("ComboBox.foreground",        TEXT_PRIMARY);
        UIManager.put("Spinner.background",         BG_PANEL);
        UIManager.put("Spinner.foreground",         TEXT_PRIMARY);
        UIManager.put("CheckBox.foreground",        TEXT_PRIMARY);
        UIManager.put("ProgressBar.foreground",     HIGHLIGHT);
        UIManager.put("ProgressBar.background",     BG_PANEL);
        UIManager.put("ProgressBar.selectionForeground", BG_DARK);
        UIManager.put("ProgressBar.selectionBackground", HIGHLIGHT);
        UIManager.put("Button.foreground",          TEXT_PRIMARY);
        UIManager.put("Label.foreground",           TEXT_PRIMARY);
        UIManager.put("TitledBorder.titleColor",    TEXT_PRIMARY);
        UIManager.put("OptionPane.background",      BG_DARK);
        UIManager.put("OptionPane.messageForeground", TEXT_PRIMARY);
        UIManager.put("defaultFont",                getDefaultFont(13));
    }

    // ── Component Factories ────────────────────────────────────────

    /**
     * Creates a styled button with gradient background and hover effect.
     */
    public static JButton createStyledButton(String text) {
        JButton btn = new JButton(text) {
            private boolean hovered = false;

            {
                setContentAreaFilled(false);
                setFocusPainted(false);
                setBorderPainted(false);
                setOpaque(false);
                addMouseListener(new MouseAdapter() {
                    @Override public void mouseEntered(MouseEvent e) { hovered = true; repaint(); }
                    @Override public void mouseExited(MouseEvent e)  { hovered = false; repaint(); }
                });
            }

            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);

                Color top = hovered ? HIGHLIGHT : BG_ACCENT;
                Color bot = hovered ? BG_ACCENT : BG_ACCENT.darker();
                GradientPaint gp = new GradientPaint(0, 0, top, 0, getHeight(), bot);
                g2.setPaint(gp);
                g2.fill(new RoundRectangle2D.Float(0, 0, getWidth(), getHeight(), 10, 10));

                g2.dispose();
                super.paintComponent(g);
            }
        };
        btn.setForeground(HIGHLIGHT);
        btn.setFont(getBoldFont(13));
        btn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        btn.setBorder(BorderFactory.createEmptyBorder(8, 18, 8, 18));
        return btn;
    }

    /**
     * Creates a styled JTable with alternating row colors and cyan selection.
     */
    public static JTable createStyledTable(String[] columns, Object[][] data) {
        DefaultTableModel model = new DefaultTableModel(data, columns) {
            @Override public boolean isCellEditable(int row, int col) { return false; }
        };
        JTable table = new JTable(model) {
            @Override
            public Component prepareRenderer(TableCellRenderer renderer, int row, int column) {
                Component c = super.prepareRenderer(renderer, row, column);
                if (isRowSelected(row)) {
                    c.setBackground(HIGHLIGHT);
                    c.setForeground(BG_DARK);
                } else {
                    c.setBackground(row % 2 == 0 ? BG_DARK : TABLE_ALT);
                    c.setForeground(TEXT_PRIMARY);
                }
                return c;
            }
        };
        table.setBackground(BG_DARK);
        table.setForeground(TEXT_PRIMARY);
        table.setGridColor(BORDER);
        table.setSelectionBackground(HIGHLIGHT);
        table.setSelectionForeground(BG_DARK);
        table.setFont(getDefaultFont(13));
        table.setRowHeight(28);
        table.setShowHorizontalLines(true);
        table.setShowVerticalLines(false);
        table.setIntercellSpacing(new Dimension(0, 1));
        table.getTableHeader().setBackground(BG_ACCENT);
        table.getTableHeader().setForeground(TEXT_PRIMARY);
        table.getTableHeader().setFont(getBoldFont(13));
        table.getTableHeader().setBorder(BorderFactory.createMatteBorder(0, 0, 2, 0, HIGHLIGHT));
        table.getTableHeader().setReorderingAllowed(false);
        return table;
    }

    /**
     * Creates a themed JTabbedPane.
     */
    public static JTabbedPane createStyledTabbedPane() {
        JTabbedPane tp = new JTabbedPane();
        tp.setBackground(BG_DARK);
        tp.setForeground(TEXT_PRIMARY);
        tp.setFont(getBoldFont(13));
        tp.setBorder(BorderFactory.createEmptyBorder());
        return tp;
    }

    /**
     * Wraps a component in a themed JScrollPane.
     */
    public static JScrollPane createStyledScrollPane(Component view) {
        JScrollPane sp = new JScrollPane(view);
        sp.setBorder(BorderFactory.createLineBorder(BORDER));
        sp.getViewport().setBackground(BG_DARK);
        sp.setBackground(BG_DARK);
        return sp;
    }

    /**
     * Creates a large bold header label.
     */
    public static JLabel createHeaderLabel(String text) {
        JLabel lbl = new JLabel(text);
        lbl.setFont(getBoldFont(16));
        lbl.setForeground(TEXT_PRIMARY);
        lbl.setBorder(BorderFactory.createEmptyBorder(6, 2, 6, 2));
        return lbl;
    }

    /**
     * Creates a themed RSyntaxTextArea configured for HTTP / raw text editing.
     */
    public static RSyntaxTextArea createSyntaxTextArea() {
        RSyntaxTextArea area = new RSyntaxTextArea(20, 80);
        area.setSyntaxEditingStyle(SyntaxConstants.SYNTAX_STYLE_HTML);
        area.setBackground(BG_PANEL);
        area.setForeground(TEXT_PRIMARY);
        area.setCaretColor(HIGHLIGHT);
        area.setCurrentLineHighlightColor(new Color(0x22ffffff, true));
        area.setSelectionColor(new Color(HIGHLIGHT.getRed(), HIGHLIGHT.getGreen(), HIGHLIGHT.getBlue(), 80));
        area.setFont(getMonoFont(13));
        area.setAntiAliasingEnabled(true);
        area.setCodeFoldingEnabled(false);
        area.setAnimateBracketMatching(true);
        area.setBracketMatchingEnabled(true);
        area.setAutoIndentEnabled(true);
        area.setTabSize(4);
        area.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        // Attempt to apply built-in dark theme for syntax colours
        try {
            var themeStream = RSyntaxTextArea.class.getResourceAsStream(
                    "/org/fife/ui/rsyntaxtextarea/themes/dark.xml");
            if (themeStream != null) {
                org.fife.ui.rsyntaxtextarea.Theme syntaxTheme =
                        org.fife.ui.rsyntaxtextarea.Theme.load(themeStream);
                syntaxTheme.apply(area);
                // Override backgrounds after applying theme
                area.setBackground(BG_PANEL);
                area.setCurrentLineHighlightColor(new Color(0x22ffffff, true));
            }
        } catch (Exception ignored) { /* fallback to manual colours */ }
        return area;
    }

    /**
     * Creates a plain themed JTextArea.
     */
    public static JTextArea createTextArea() {
        JTextArea area = new JTextArea();
        area.setBackground(BG_PANEL);
        area.setForeground(TEXT_PRIMARY);
        area.setCaretColor(HIGHLIGHT);
        area.setFont(getDefaultFont(13));
        area.setSelectionColor(new Color(HIGHLIGHT.getRed(), HIGHLIGHT.getGreen(), HIGHLIGHT.getBlue(), 80));
        area.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        return area;
    }

    /**
     * Creates a JPanel that paints a vertical gradient from {@code c1} (top) to {@code c2} (bottom).
     */
    public static JPanel createGradientPanel(Color c1, Color c2) {
        return new JPanel() {
            {
                setOpaque(false);
            }
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setPaint(new GradientPaint(0, 0, c1, 0, getHeight(), c2));
                g2.fill(new RoundRectangle2D.Float(0, 0, getWidth(), getHeight(), 16, 16));
                g2.dispose();
            }
        };
    }

    /**
     * Creates a themed RTextScrollPane wrapping the given RSyntaxTextArea.
     */
    public static RTextScrollPane createRTextScrollPane(RSyntaxTextArea textArea) {
        RTextScrollPane sp = new RTextScrollPane(textArea);
        sp.setLineNumbersEnabled(true);
        sp.getGutter().setBackground(BG_DARK);
        sp.getGutter().setLineNumberColor(TEXT_SECONDARY);
        sp.getGutter().setBorderColor(BORDER);
        sp.setBorder(BorderFactory.createLineBorder(BORDER));
        return sp;
    }

    /**
     * A rounded-corner line border in theme colours.
     */
    public static class RoundedBorder extends AbstractBorder {
        private final Color color;
        private final int radius;
        public RoundedBorder(Color color, int radius) { this.color = color; this.radius = radius; }
        @Override
        public void paintBorder(Component c, Graphics g, int x, int y, int w, int h) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(color);
            g2.drawRoundRect(x, y, w - 1, h - 1, radius, radius);
            g2.dispose();
        }
        @Override
        public Insets getBorderInsets(Component c) { return new Insets(4, 8, 4, 8); }
    }

    /** Convenience border factory. */
    public static RoundedBorder roundedBorder() {
        return new RoundedBorder(BORDER, 10);
    }

    /** Creates a small colored dot icon for status indicators. */
    public static Icon createDotIcon(Color color, int size) {
        return new Icon() {
            @Override public void paintIcon(Component c, Graphics g, int x, int y) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(color);
                g2.fillOval(x, y, size, size);
                g2.dispose();
            }
            @Override public int getIconWidth()  { return size; }
            @Override public int getIconHeight() { return size; }
        };
    }
}

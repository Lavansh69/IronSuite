import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.swing.*;
import javax.swing.border.EmptyBorder;

/** Standalone desktop edition of IronSuite's text comparison and notes tools. */
public class IronSuite {
    static final Color BG_DARK = new Color(0x1a1a2e);
    static final Color BG_PANEL = new Color(0x16213e);
    static final Color HIGHLIGHT = new Color(0x00d2ff);
    static final Color TEXT_PRIMARY = new Color(0xe0e0e0);
    private final JFrame frame = new JFrame("IronSuite | Offline workspace");
    private final JTextArea left = editor(), right = editor(), notes = editor(), output = editor();
    private final JComboBox<String> format = new JComboBox<>(new String[]{"Lines", "16-byte hex"});
    private final JLabel status = label("Ready   /   Nothing is saved automatically");

    private static JTextArea editor() {
        JTextArea area = new JTextArea();
        area.setBackground(BG_PANEL);
        area.setForeground(TEXT_PRIMARY);
        area.setCaretColor(HIGHLIGHT);
        area.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 14));
        area.setMargin(new Insets(10, 10, 10, 10));
        return area;
    }

    private static JLabel label(String text) {
        JLabel result = new JLabel(text);
        result.setForeground(HIGHLIGHT);
        result.setBorder(new EmptyBorder(6, 0, 6, 0));
        return result;
    }

    private static JPanel panel(String title, JTextArea area) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBackground(BG_DARK);
        p.add(label(title), BorderLayout.NORTH);
        p.add(new JScrollPane(area));
        return p;
    }

    static String[] chunk(String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        String[] rows = new String[(bytes.length + 15) / 16];
        for (int i = 0; i < rows.length; i++) {
            int start = i * 16;
            rows[i] = "%04x  ".formatted(start) + java.util.HexFormat.ofDelimiter(" ")
                    .formatHex(bytes, start, Math.min(start + 16, bytes.length));
        }
        return rows;
    }

    // Adapted from ComparerPanel.runComparison. Match rows by position.
    static String diff(String before, String after, boolean bytes) {
        if (before.equals(after)) return "Identical inputs\n";
        String[] leftLines = bytes ? chunk(before) : before.split("\n", -1);
        String[] rightLines = bytes ? chunk(after) : after.split("\n", -1);
        StringBuilder sb = new StringBuilder();
        int maxLines = Math.max(leftLines.length, rightLines.length);
        for (int i = 0; i < maxLines; i++) {
            String l = i < leftLines.length ? leftLines[i] : null;
            String r = i < rightLines.length ? rightLines[i] : null;
            if (l != null && l.equals(r)) {
                sb.append("    ").append(l).append("\n");
            } else {
                if (l != null) sb.append("[-] ").append(l).append("\n");
                if (r != null) sb.append("[+] ").append(r).append("\n");
            }
        }
        return sb.toString();
    }

    private String compare() {
        String text = diff(left.getText(), right.getText(), format.getSelectedIndex() == 1);
        output.setText(text);
        output.setCaretPosition(0);
        status.setText("Comparison updated   /   [-] Original   [+] Revised");
        return text;
    }

    private void export() {
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new java.io.File("IronSuite-report.txt"));
        if (chooser.showSaveDialog(frame) != JFileChooser.APPROVE_OPTION) return;
        Path path = chooser.getSelectedFile().toPath();
        if (Files.exists(path) && JOptionPane.showConfirmDialog(frame, "Replace this file?",
                "Save report", JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) return;
        String report = "IronSuite | " + format.getSelectedItem() + "\n\n"
                + compare() + "\nNotes\n" + notes.getText() + "\n";
        try {
            Files.writeString(path, report, StandardCharsets.UTF_8);
            status.setText("Saved   /   " + path.getFileName());
        } catch (java.io.IOException e) {
            JOptionPane.showMessageDialog(frame, e.getMessage(), "Save failed", JOptionPane.ERROR_MESSAGE);
        }
    }

    private void show() {
        frame.setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);
        frame.addWindowListener(new java.awt.event.WindowAdapter() {
            public void windowClosing(java.awt.event.WindowEvent e) {
                if (left.getText().isEmpty() && right.getText().isEmpty() && notes.getText().isEmpty()
                        || JOptionPane.showConfirmDialog(frame, "Close this session? Unsaved text will be lost.",
                        "IronSuite", JOptionPane.YES_NO_OPTION) == JOptionPane.YES_OPTION) frame.dispose();
            }
        });
        if (Files.isRegularFile(Path.of("IronSuite.png")))
            frame.setIconImage(new ImageIcon("IronSuite.png").getImage());
        JPanel root = new JPanel(new BorderLayout(8, 8));
        root.setBackground(BG_DARK);
        root.setBorder(new EmptyBorder(12, 16, 12, 16));
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEADING, 10, 4));
        bar.setOpaque(false);
        JLabel brand = label("IronSuite    /    Offline");
        brand.setFont(brand.getFont().deriveFont(Font.BOLD, 18f));
        bar.add(brand);
        bar.add(format);
        JButton run = new JButton("Compare"), save = new JButton("Save report");
        run.addActionListener(e -> compare());
        save.addActionListener(e -> export());
        bar.add(run);
        bar.add(save);
        root.add(bar, BorderLayout.NORTH);
        JPanel inputs = new JPanel(new GridLayout(1, 2, 12, 0));
        inputs.setOpaque(false);
        inputs.add(panel("Original", left));
        inputs.add(panel("Revised", right));
        output.setEditable(false);
        notes.setLineWrap(true);
        notes.setWrapStyleWord(true);
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Comparison", panel("[-] Original    [+] Revised", output));
        tabs.addTab("Notes", panel("Session notes", notes));
        run.addActionListener(e -> tabs.setSelectedIndex(0));
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT, inputs, tabs);
        split.setResizeWeight(0.5);
        split.setDividerLocation(265);
        root.add(split);
        root.add(status, BorderLayout.SOUTH);
        frame.setContentPane(root);
        frame.setSize(980, 680);
        frame.setLocationRelativeTo(null);
        frame.setVisible(true);
    }

    public static void main(String[] args) {
        if (args.length == 1 && args[0].equals("--check")) {
            if (!diff("a\nb", "a\nc", false).equals("    a\n[-] b\n[+] c\n")
                    || !diff("a", "a\n", false).endsWith("[+] \n")
                    || !chunk("\u00e9")[0].equals("0000  c3 a9")
                    || !diff("", "", true).equals("Identical inputs\n"))
                throw new AssertionError("Comparison failed");
            System.out.println("IronSuite comparison checks passed.");
            return;
        }
        SwingUtilities.invokeLater(() -> new IronSuite().show());
    }
}


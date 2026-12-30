package com.ironsuite.ui.panels;

import com.ironsuite.ui.Theme;
import javax.swing.*;
import java.awt.*;
import java.io.File;

/**
 * Persistent desktop preferences and certificate management.
 */
public class SettingsPanel extends JPanel {

    public SettingsPanel() {
        setLayout(new BorderLayout(0, 4)); setBackground(Theme.BG_DARK);

        JPanel header = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        header.setBackground(Theme.BG_PANEL);
        header.add(Theme.createHeaderLabel("⚙ Settings & Preferences"));
        JButton saveBtn = Theme.createStyledButton("💾 Save Settings"); header.add(saveBtn);
        JButton resetBtn = Theme.createStyledButton("↻ Reset Defaults"); header.add(resetBtn);
        add(header, BorderLayout.NORTH);

        JTabbedPane tabs = Theme.createStyledTabbedPane();

        JPanel general = createSection();
        JSpinner listener = spinner(port(), 1024, 65535);
        JCheckBox confirm = checkbox("Confirm on exit");
        confirm.setSelected(confirmExit());
        general.add(label("Local listener port (127.0.0.1)"));
        general.add(listener);
        general.add(confirm);
        general.add(label("Changes to the listener port take effect on next launch."));
        general.add(label("Use Proxy > Options to change the current port. Configure AI in the AI Assistant tab."));
        tabs.addTab("General", general);
        JPanel tlsSettings = createSection();
        JButton exportCA = Theme.createStyledButton("Export CA Certificate");
        exportCA.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            chooser.setDialogTitle("Export CA Certificate");
            chooser.setSelectedFile(new File("ironsuite-ca.crt"));
            if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
                File file = chooser.getSelectedFile();
                try {
                    com.ironsuite.core.SSLContextManager sslMgr = com.ironsuite.core.SSLContextManager.getInstance();
                    if (file.getName().endsWith(".pem") || file.getName().endsWith(".txt")) {
                        sslMgr.exportCACertificate(file);
                    } else {
                        java.security.cert.X509Certificate cert = sslMgr.getCACertificate();
                        try (java.io.FileOutputStream fos = new java.io.FileOutputStream(file)) {
                            fos.write(cert.getEncoded());
                        }
                    }
                    JOptionPane.showMessageDialog(this,
                            "CA Certificate exported to:\n" + file.getAbsolutePath(),
                            "Certificate Exported", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(this,
                            "Failed to export CA Certificate: " + ex.getMessage(),
                            "Error", JOptionPane.ERROR_MESSAGE);
                }
            }
        });
        tlsSettings.add(exportCA, "wrap");

        JButton regenCA = Theme.createStyledButton("Regenerate CA Certificate");
        regenCA.addActionListener(e -> {
            int decision = JOptionPane.showConfirmDialog(this,
                    "Are you sure you want to regenerate the CA certificate?\n" +
                    "This will invalidate any previously installed certificates in your browsers/OS.",
                    "Regenerate CA Certificate", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE);
            if (decision == JOptionPane.YES_OPTION) {
                try {
                    com.ironsuite.core.SSLContextManager.getInstance().generateCACertificate();
                    JOptionPane.showMessageDialog(this,
                            "CA Certificate regenerated successfully!",
                            "Certificate Regenerated", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(this,
                            "Failed to regenerate CA Certificate: " + ex.getMessage(),
                            "Error", JOptionPane.ERROR_MESSAGE);
                }
            }
        });
        tlsSettings.add(regenCA, "wrap");
        tabs.addTab("TLS / SSL", tlsSettings);

        add(tabs, BorderLayout.CENTER);

        saveBtn.addActionListener(e -> {
            try {
                listener.commitEdit();
                save((int)listener.getValue(), confirm.isSelected());
                JOptionPane.showMessageDialog(this,"Saved. Port changes apply on next launch.");
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this,ex.getMessage(),"Save failed",JOptionPane.ERROR_MESSAGE);
            }
        });
        resetBtn.addActionListener(e -> {
            listener.setValue(8080);
            confirm.setSelected(true);
            JOptionPane.showMessageDialog(this,"Defaults restored in this form. Click Save Settings to apply.");
        });
    }

    private static final java.nio.file.Path FILE = java.nio.file.Path.of(System.getProperty("user.home"),".ironsuite","desktop.properties");
    private static final java.util.Properties prefs = load();
    private static java.util.Properties load() {
        var p = new java.util.Properties();
        if (java.nio.file.Files.exists(FILE)) try(var in=java.nio.file.Files.newInputStream(FILE)){p.load(in);}
        catch (Exception ex) { System.err.println("Cannot load preferences: "+ex); }
        return p;
    }
    public static int port() {
        try { int p=Integer.parseInt(prefs.getProperty("port","8080")); if(p>=1024 && p<=65535)return p; }
        catch(NumberFormatException ignored) {}
        return 8080;
    }
    public static boolean confirmExit(){return !"false".equals(prefs.getProperty("confirmExit"));}
    static void save(int port,boolean confirm) throws java.io.IOException {
        if(port<1024 || port>65535) throw new IllegalArgumentException("Choose a port from 1024 to 65535.");
        java.nio.file.Files.createDirectories(FILE.getParent());
        var next=new java.util.Properties();
        next.setProperty("port",Integer.toString(port));
        next.setProperty("confirmExit",Boolean.toString(confirm));
        var tmp=java.nio.file.Files.createTempFile(FILE.getParent(),"desktop",".tmp");
        try {
            try(var out=java.nio.file.Files.newOutputStream(tmp)){next.store(out,"IronSuite");}
            java.nio.file.Files.move(tmp,FILE,java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            prefs.putAll(next);
        } finally { java.nio.file.Files.deleteIfExists(tmp); }
    }

    private JPanel createSection() {
        JPanel p = new JPanel(new net.miginfocom.swing.MigLayout("insets 12, wrap 1, gapy 4", "[grow, fill]"));
        p.setBackground(Theme.BG_DARK);
        return p;
    }
    private JLabel label(String t) { JLabel l = new JLabel(t); l.setForeground(Theme.TEXT_SECONDARY); l.setFont(Theme.getDefaultFont(12)); return l; }
    private JTextField field(String d) { JTextField f = new JTextField(d); f.setFont(Theme.getMonoFont(12)); return f; }
    private JSpinner spinner(int v, int min, int max) { return new JSpinner(new SpinnerNumberModel(v, min, max, 1)); }
    private JCheckBox checkbox(String t) { JCheckBox c = new JCheckBox(t); c.setForeground(Theme.TEXT_PRIMARY); c.setBackground(Theme.BG_DARK); c.setFont(Theme.getDefaultFont(12)); return c; }
}


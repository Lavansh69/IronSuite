package com.ironsuite.ui.panels;

import com.ironsuite.core.smuggling.SmugglingEngine;
import com.ironsuite.core.smuggling.SmugglingEngine.SmugglingResult;
import com.ironsuite.ui.Theme;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ExecutionException;

/**
 * HTTP Request Smuggling test panel.
 *
 * <p>"Run Tests" fires the selected CL.TE / TE.CL / TE.TE probes on a background
 * {@link SwingWorker} (never on the EDT), then renders each {@link SmugglingResult} as a row.
 * TLS is used automatically when the port is 443. Selecting a row shows its evidence.
 */
public class SmugglingPanel extends JPanel {

    private final JTextField hostField, portField, pathField;
    private final JCheckBox clte, tecl, tete;
    final JButton startBtn;
    private final DefaultTableModel model;
    final JTable table;
    private final JTextArea detail;

    private final SmugglingEngine engine = new SmugglingEngine();
    private final List<SmugglingResult> results = new ArrayList<>(); // EDT-only

    public SmugglingPanel() {
        setLayout(new BorderLayout(0,4)); setBackground(Theme.BG_DARK);
        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT,6,6)); top.setBackground(Theme.BG_PANEL);
        top.add(Theme.createHeaderLabel("⇋ HTTP Smuggling"));
        top.add(label("Host:")); hostField=field("example.com",20); top.add(hostField);
        top.add(label("Port:")); portField=field("443",5); top.add(portField);
        top.add(label("Path:")); pathField=field("/",10); top.add(pathField);
        clte=new JCheckBox("CL.TE",true); clte.setForeground(Theme.TEXT_PRIMARY); clte.setBackground(Theme.BG_PANEL);
        tecl=new JCheckBox("TE.CL",true); tecl.setForeground(Theme.TEXT_PRIMARY); tecl.setBackground(Theme.BG_PANEL);
        tete=new JCheckBox("TE.TE",true); tete.setForeground(Theme.TEXT_PRIMARY); tete.setBackground(Theme.BG_PANEL);
        top.add(clte); top.add(tecl); top.add(tete);
        startBtn = Theme.createStyledButton("▶ Run Tests");
        startBtn.addActionListener(e -> runTests());
        top.add(startBtn);
        add(top, BorderLayout.NORTH);

        String[] cols={"Attack Type","Vulnerable","Timing (ms)","Evidence"};
        model = new DefaultTableModel(cols,0){public boolean isCellEditable(int r,int c){return false;}};
        table = new JTable(model); table.setBackground(Theme.BG_DARK); table.setForeground(Theme.TEXT_PRIMARY);
        table.setSelectionBackground(Theme.HIGHLIGHT); table.setRowHeight(24);
        detail = Theme.createTextArea(); detail.setRows(8);
        table.getSelectionModel().addListSelectionListener(e -> {
            if (e.getValueIsAdjusting()) return;
            int row = table.getSelectedRow();
            if (row >= 0 && row < results.size()) { detail.setText(results.get(row).evidence()); detail.setCaretPosition(0); }
        });

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,Theme.createStyledScrollPane(table),Theme.createStyledScrollPane(detail));
        split.setDividerLocation(250); split.setBackground(Theme.BG_DARK); add(split,BorderLayout.CENTER);
    }

    private void runTests() {
        final String host = hostField.getText().trim();
        if (host.isEmpty()) { warn("Host is required."); return; }
        final int port;
        try {
            port = Integer.parseInt(portField.getText().trim());
        } catch (NumberFormatException ex) { warn("Port must be a number."); return; }
        final String path = pathField.getText().trim().isEmpty() ? "/" : pathField.getText().trim();
        final boolean ssl = port == 443;
        final boolean cCl = clte.isSelected(), cTe = tecl.isSelected(), cT = tete.isSelected();
        if (!cCl && !cTe && !cT) { warn("Select at least one test."); return; }

        model.setRowCount(0);
        results.clear();
        startBtn.setEnabled(false);
        detail.setText("Running probes against " + host + ":" + port + path + " …");

        new SwingWorker<List<SmugglingResult>, Void>() {
            protected List<SmugglingResult> doInBackground() {
                return runSelected(engine, host, port, path, ssl, cCl, cTe, cT);
            }
            protected void done() {
                startBtn.setEnabled(true);
                try {
                    for (SmugglingResult r : get()) {
                        results.add(r);
                        model.addRow(new Object[]{ r.type(), r.vulnerable() ? "YES" : "no", r.timingMs(), r.evidence() });
                    }
                    detail.setText(results.isEmpty()
                            ? "No tests selected."
                            : results.size() + " probe(s) completed. Select a row for evidence.");
                } catch (ExecutionException ex) {
                    warn("Smuggling test failed: " + ex.getCause().getMessage());
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                }
            }
        }.execute();
    }

    /** Package-private, blocking: runs the selected probes in order and collects results (for tests). */
    static List<SmugglingResult> runSelected(SmugglingEngine engine, String host, int port, String path,
                                             boolean ssl, boolean clte, boolean tecl, boolean tete) {
        List<SmugglingResult> out = new ArrayList<>();
        if (clte) out.add(engine.testClTe(host, port, path, ssl));
        if (tecl) out.add(engine.testTeCl(host, port, path, ssl));
        if (tete) out.add(engine.testTeTe(host, port, path, ssl));
        return out;
    }

    private void warn(String msg) { JOptionPane.showMessageDialog(this, msg, "Smuggling", JOptionPane.WARNING_MESSAGE); }
    private JLabel label(String t){JLabel l=new JLabel(t);l.setForeground(Theme.TEXT_SECONDARY);l.setFont(Theme.getDefaultFont(12));return l;}
    private JTextField field(String d,int c){JTextField f=new JTextField(d,c);f.setFont(Theme.getDefaultFont(12));return f;}
}

package com.ironsuite.ui.panels;

import com.ironsuite.core.LoggerEngine;
import com.ironsuite.core.LoggerEngine.*;
import com.ironsuite.ui.Theme;
import javax.swing.*;
import javax.swing.table.*;
import java.awt.*;
import java.util.List;

/**
 * Real-time log viewer panel with severity/source filtering and search.
 */
public class LoggerPanel extends JPanel implements LogListener {

    private final DefaultTableModel tableModel;
    private final JTable logTable;
    private final JTextArea detailArea;
    private final JComboBox<String> severityFilter;
    private final JComboBox<String> sourceFilter;
    private final JTextField searchField;

    public LoggerPanel() {
        setLayout(new BorderLayout(0, 4));
        setBackground(Theme.BG_DARK);

        // ── Toolbar ──
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        toolbar.setBackground(Theme.BG_DARK);

        toolbar.add(createLabel("Severity:"));
        severityFilter = new JComboBox<>(new String[]{"ALL", "TRACE", "DEBUG", "INFO", "WARN", "ERROR", "FATAL"});
        severityFilter.setFont(Theme.getDefaultFont(12));
        severityFilter.addActionListener(e -> refreshTable());
        toolbar.add(severityFilter);

        toolbar.add(createLabel("Source:"));
        sourceFilter = new JComboBox<>(new String[]{"ALL", "PROXY", "SCANNER", "INTRUDER", "CRAWLER", "COLLABORATOR", "EXTENSION", "SYSTEM", "AI", "REPORT"});
        sourceFilter.setFont(Theme.getDefaultFont(12));
        sourceFilter.addActionListener(e -> refreshTable());
        toolbar.add(sourceFilter);

        toolbar.add(createLabel("Search:"));
        searchField = new JTextField(20);
        searchField.setFont(Theme.getDefaultFont(12));
        searchField.addActionListener(e -> refreshTable());
        toolbar.add(searchField);

        JButton clearBtn = Theme.createStyledButton("Clear");
        clearBtn.addActionListener(e -> { LoggerEngine.getInstance().clear(); refreshTable(); });
        toolbar.add(clearBtn);

        JButton exportBtn = Theme.createStyledButton("Export");
        exportBtn.addActionListener(e -> exportLogs());
        toolbar.add(exportBtn);

        add(toolbar, BorderLayout.NORTH);

        // ── Log Table ──
        String[] cols = {"Time", "Severity", "Source", "Message"};
        tableModel = new DefaultTableModel(cols, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        logTable = new JTable(tableModel);
        logTable.setBackground(Theme.BG_DARK);
        logTable.setForeground(Theme.TEXT_PRIMARY);
        logTable.setSelectionBackground(Theme.HIGHLIGHT);
        logTable.setFont(Theme.getDefaultFont(12));
        logTable.setRowHeight(22);
        logTable.getColumnModel().getColumn(0).setPreferredWidth(80);
        logTable.getColumnModel().getColumn(1).setPreferredWidth(60);
        logTable.getColumnModel().getColumn(2).setPreferredWidth(90);
        logTable.getColumnModel().getColumn(3).setPreferredWidth(500);
        logTable.setDefaultRenderer(Object.class, new SeverityRenderer());
        logTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showDetail();
        });

        // ── Detail Area ──
        detailArea = new JTextArea(4, 0);
        detailArea.setEditable(false);
        detailArea.setBackground(Theme.BG_PANEL);
        detailArea.setForeground(Theme.TEXT_PRIMARY);
        detailArea.setFont(Theme.getMonoFont(12));

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                Theme.createStyledScrollPane(logTable),
                Theme.createStyledScrollPane(detailArea));
        split.setDividerLocation(400);
        split.setBackground(Theme.BG_DARK);
        add(split, BorderLayout.CENTER);

        // Register listener
        LoggerEngine.getInstance().addListener(this);
        refreshTable();
    }

    @Override
    public void onLogEntry(LogEntry entry) {
        SwingUtilities.invokeLater(() -> {
            if (matchesFilters(entry)) {
                tableModel.addRow(new Object[]{
                        entry.formattedTime(), entry.severity().name(),
                        entry.source().name(), entry.message()
                });
                // Auto-scroll to bottom
                int last = logTable.getRowCount() - 1;
                if (last >= 0) logTable.scrollRectToVisible(logTable.getCellRect(last, 0, true));
            }
        });
    }

    private void refreshTable() {
        tableModel.setRowCount(0);
        List<LogEntry> entries = LoggerEngine.getInstance().getAll();
        for (LogEntry entry : entries) {
            if (matchesFilters(entry)) {
                tableModel.addRow(new Object[]{
                        entry.formattedTime(), entry.severity().name(),
                        entry.source().name(), entry.message()
                });
            }
        }
    }

    private boolean matchesFilters(LogEntry entry) {
        String sev = (String) severityFilter.getSelectedItem();
        if (!"ALL".equals(sev) && !entry.severity().name().equals(sev)) return false;
        String src = (String) sourceFilter.getSelectedItem();
        if (!"ALL".equals(src) && !entry.source().name().equals(src)) return false;
        String search = searchField.getText().trim().toLowerCase();
        if (!search.isEmpty() && !entry.message().toLowerCase().contains(search)) return false;
        return true;
    }

    private void showDetail() {
        int row = logTable.getSelectedRow();
        if (row < 0) { detailArea.setText(""); return; }
        List<LogEntry> entries = LoggerEngine.getInstance().getAll().stream()
                .filter(this::matchesFilters).toList();
        if (row < entries.size()) {
            LogEntry e = entries.get(row);
            detailArea.setText(String.format("[%s] %s | %s\n%s%s",
                    e.formattedTime(), e.severity(), e.source(), e.message(),
                    e.detail() != null ? "\n\nDetail:\n" + e.detail() : ""));
        }
    }

    private void exportLogs() {
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new java.io.File("ironsuite-logs.json"));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;

        java.io.File target = fc.getSelectedFile();
        // Serialization + disk I/O off the EDT; the buffer holds up to 50k entries.
        new SwingWorker<Void, Void>() {
            @Override
            protected Void doInBackground() throws Exception {
                LoggerEngine.getInstance().exportAsJson(target);
                return null;
            }

            @Override
            protected void done() {
                try {
                    get();
                    JOptionPane.showMessageDialog(LoggerPanel.this,
                            "Exported " + LoggerEngine.getInstance().size() + " log entries to\n"
                                    + target.getAbsolutePath(),
                            "Export complete", JOptionPane.INFORMATION_MESSAGE);
                } catch (java.util.concurrent.ExecutionException ex) {
                    // A failed export must be visible, not swallowed to stderr.
                    JOptionPane.showMessageDialog(LoggerPanel.this,
                            "Export failed: " + ex.getCause().getMessage(),
                            "Export failed", JOptionPane.ERROR_MESSAGE);
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                }
            }
        }.execute();
    }

    private JLabel createLabel(String text) {
        JLabel lbl = new JLabel(text);
        lbl.setForeground(Theme.TEXT_SECONDARY);
        lbl.setFont(Theme.getDefaultFont(12));
        return lbl;
    }

    private class SeverityRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean sel, boolean focus, int row, int col) {
            Component c = super.getTableCellRendererComponent(table, value, sel, focus, row, col);
            if (!sel && col == 1 && value != null) {
                String sev = value.toString();
                c.setForeground(switch (sev) {
                    case "FATAL", "ERROR" -> Theme.ERROR;
                    case "WARN" -> Theme.WARNING;
                    case "INFO" -> Theme.HIGHLIGHT;
                    case "DEBUG" -> Theme.TEXT_SECONDARY;
                    default -> Theme.TEXT_PRIMARY;
                });
            } else if (!sel) {
                c.setForeground(Theme.TEXT_PRIMARY);
            }
            c.setBackground(sel ? Theme.HIGHLIGHT : (row % 2 == 0 ? Theme.BG_DARK : Theme.TABLE_ALT));
            return c;
        }
    }
}

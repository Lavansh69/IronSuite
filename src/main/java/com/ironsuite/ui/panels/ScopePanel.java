package com.ironsuite.ui.panels;

import com.ironsuite.core.ScopeManager;
import com.ironsuite.ui.Theme;
import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.util.List;

/**
 * Scope Management panel — define include/exclude rules for target scope.
 */
public class ScopePanel extends JPanel {

    private final DefaultTableModel includeModel, excludeModel;
    private final ScopeManager scopeManager = ScopeManager.getInstance();

    public ScopePanel() {
        setLayout(new BorderLayout(0, 4));
        setBackground(Theme.BG_DARK);

        // Pre-init models used in lambdas
        includeModel = new DefaultTableModel(new String[]{"#", "Pattern"}, 0) { public boolean isCellEditable(int r,int c) { return false; } };
        excludeModel = new DefaultTableModel(new String[]{"#", "Pattern"}, 0) { public boolean isCellEditable(int r,int c) { return false; } };

        // Header
        JPanel header = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        header.setBackground(Theme.BG_PANEL);
        header.add(Theme.createHeaderLabel("🎯 Scope Manager"));

        JButton addInclude = Theme.createStyledButton("+ Include Rule");
        addInclude.addActionListener(e -> addRule(true));
        header.add(addInclude);

        JButton addExclude = Theme.createStyledButton("+ Exclude Rule");
        addExclude.addActionListener(e -> addRule(false));
        header.add(addExclude);

        JButton removeBtn = Theme.createStyledButton("Remove Selected");
        removeBtn.addActionListener(e -> removeSelected());
        header.add(removeBtn);

        JButton clearBtn = Theme.createStyledButton("Clear All");
        clearBtn.addActionListener(e -> {
            scopeManager.clearRules();
            includeModel.setRowCount(0);
            excludeModel.setRowCount(0);
        });
        header.add(clearBtn);

        // Test URL field
        header.add(new JSeparator(SwingConstants.VERTICAL));
        JLabel testLabel = new JLabel("Test URL:");
        testLabel.setForeground(Theme.TEXT_SECONDARY);
        testLabel.setFont(Theme.getDefaultFont(12));
        header.add(testLabel);
        JTextField testUrl = new JTextField("https://example.com/api/users", 25);
        testUrl.setFont(Theme.getDefaultFont(12));
        header.add(testUrl);
        JButton testBtn = Theme.createStyledButton("Test");
        testBtn.addActionListener(e -> {
            boolean inScope = scopeManager.isInScope(testUrl.getText());
            JOptionPane.showMessageDialog(this,
                    testUrl.getText() + "\n\n" + (inScope ? "✅ IN SCOPE" : "❌ OUT OF SCOPE"),
                    "Scope Test", JOptionPane.INFORMATION_MESSAGE);
        });
        header.add(testBtn);

        add(header, BorderLayout.NORTH);

        // Split: Include | Exclude
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        split.setBackground(Theme.BG_DARK);

        // Include rules
        JPanel includePanel = new JPanel(new BorderLayout());
        includePanel.setBackground(Theme.BG_DARK);
        JLabel incLabel = Theme.createHeaderLabel("✅ Include Rules (Regex)");
        incLabel.setForeground(Theme.SUCCESS);
        includePanel.add(incLabel, BorderLayout.NORTH);
        // Already initialized above
        JTable includeTable = createTable(includeModel);
        includePanel.add(Theme.createStyledScrollPane(includeTable), BorderLayout.CENTER);

        // Exclude rules
        JPanel excludePanel = new JPanel(new BorderLayout());
        excludePanel.setBackground(Theme.BG_DARK);
        JLabel excLabel = Theme.createHeaderLabel("❌ Exclude Rules (Regex)");
        excLabel.setForeground(Theme.ERROR);
        excludePanel.add(excLabel, BorderLayout.NORTH);
        // Already initialized above
        JTable excludeTable = createTable(excludeModel);
        excludePanel.add(Theme.createStyledScrollPane(excludeTable), BorderLayout.CENTER);

        split.setLeftComponent(includePanel);
        split.setRightComponent(excludePanel);
        split.setDividerLocation(500);
        add(split, BorderLayout.CENTER);

        // Info bar
        JPanel info = new JPanel(new FlowLayout(FlowLayout.LEFT));
        info.setBackground(Theme.BG_PANEL);
        JLabel infoLabel = new JLabel("Scope rules use Java regex. Use .* for wildcard. URL matching is case-insensitive. Include rules are checked first, then exclude rules filter them out.");
        infoLabel.setForeground(Theme.TEXT_SECONDARY);
        infoLabel.setFont(Theme.getDefaultFont(11));
        info.add(infoLabel);
        add(info, BorderLayout.SOUTH);

        refreshTables();
    }

    private void addRule(boolean include) {
        String pattern = JOptionPane.showInputDialog(this,
                "Enter regex pattern:" + (include ? "\n\nExamples:\n.*example\\.com.*\nhttps://api\\.target\\.com/.*" : "\n\nExamples:\n.*\\.jpg$\n.*\\.css$\n.*logout.*"),
                include ? "Add Include Rule" : "Add Exclude Rule", JOptionPane.PLAIN_MESSAGE);
        if (pattern != null && !pattern.trim().isEmpty()) {
            if (include) scopeManager.addIncludeRule(pattern.trim());
            else scopeManager.addExcludeRule(pattern.trim());
            refreshTables();
        }
    }

    private void removeSelected() {
        // Try include table first
        // We need references to the tables, so find them from the models
        // Since we don't have direct references, use model-based removal
        // Check include model first - find selected row by iterating components
        // Simpler approach: remove by checking which table has a selection
        boolean removed = false;

        // Find tables from the split pane
        for (Component c : getComponents()) {
            if (c instanceof JSplitPane split) {
                Component left = split.getLeftComponent();
                Component right = split.getRightComponent();
                if (left instanceof JPanel lp) {
                    for (Component lc : lp.getComponents()) {
                        if (lc instanceof JScrollPane sp && sp.getViewport().getView() instanceof JTable t) {
                            int sel = t.getSelectedRow();
                            if (sel >= 0 && t.getModel() == includeModel) {
                                String pattern = (String) includeModel.getValueAt(sel, 1);
                                scopeManager.removeIncludeRule(pattern);
                                removed = true;
                            }
                        }
                    }
                }
                if (!removed && right instanceof JPanel rp) {
                    for (Component rc : rp.getComponents()) {
                        if (rc instanceof JScrollPane sp && sp.getViewport().getView() instanceof JTable t) {
                            int sel = t.getSelectedRow();
                            if (sel >= 0 && t.getModel() == excludeModel) {
                                String pattern = (String) excludeModel.getValueAt(sel, 1);
                                scopeManager.removeExcludeRule(pattern);
                                removed = true;
                            }
                        }
                    }
                }
            }
        }

        if (removed) {
            refreshTables();
        } else {
            JOptionPane.showMessageDialog(this, "Please select a rule to remove.", "No Selection", JOptionPane.WARNING_MESSAGE);
        }
    }

    public void refreshTables() {
        includeModel.setRowCount(0);
        List<String> includes = scopeManager.getIncludeRules();
        for (int i = 0; i < includes.size(); i++) {
            includeModel.addRow(new Object[]{i + 1, includes.get(i)});
        }
        excludeModel.setRowCount(0);
        List<String> excludes = scopeManager.getExcludeRules();
        for (int i = 0; i < excludes.size(); i++) {
            excludeModel.addRow(new Object[]{i + 1, excludes.get(i)});
        }
    }

    private JTable createTable(DefaultTableModel model) {
        JTable table = new JTable(model);
        table.setBackground(Theme.BG_DARK);
        table.setForeground(Theme.TEXT_PRIMARY);
        table.setSelectionBackground(Theme.HIGHLIGHT);
        table.setFont(Theme.getMonoFont(13));
        table.setRowHeight(26);
        table.getColumnModel().getColumn(0).setPreferredWidth(40);
        table.getColumnModel().getColumn(1).setPreferredWidth(400);
        return table;
    }
}

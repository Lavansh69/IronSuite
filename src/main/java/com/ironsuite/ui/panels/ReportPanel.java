package com.ironsuite.ui.panels;

import com.ironsuite.core.reporting.*;
import com.ironsuite.core.reporting.ReportGenerator.*;
import com.ironsuite.ui.Theme;
import javax.swing.*;
import java.awt.*;
import java.io.File;
import java.util.*;
import java.util.List;

/**
 * Report generation panel with report wizard, template selection, and CVSS calculator.
 */
public class ReportPanel extends JPanel {

    private final JTextField projectField, clientField, testerField, scopeField, startDateField, endDateField;
    private final JComboBox<String> reportTypeCombo;
    private final DefaultListModel<String> findingsModel;
    private final JList<String> findingsList;
    private JLabel findingsLabel;
    private final List<ReportGenerator.Finding> findings = new ArrayList<>();
    private final ReportGenerator generator = new ReportGenerator();
    /** The engine whose issues "Import from Scanner" pulls from; null in tests and stand-alone use. */
    private com.ironsuite.core.ScannerEngine scannerEngine;

    public ReportPanel() {
        setLayout(new BorderLayout(0, 4));
        setBackground(Theme.BG_DARK);

        // ── Header ──
        JPanel header = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
        header.setBackground(Theme.BG_PANEL);
        header.add(Theme.createHeaderLabel("📄 Report Generator"));

        reportTypeCombo = new JComboBox<>(new String[]{"Full Technical", "Executive Summary", "OWASP Top 10", "Compliance"});
        reportTypeCombo.setFont(Theme.getDefaultFont(12));
        header.add(reportTypeCombo);

        JButton genPdf = Theme.createStyledButton("Generate PDF");
        genPdf.addActionListener(e -> generateReport(Format.PDF));
        header.add(genPdf);

        JButton genHtml = Theme.createStyledButton("Generate HTML");
        genHtml.addActionListener(e -> generateReport(Format.HTML));
        header.add(genHtml);

        JButton genMd = Theme.createStyledButton("Generate Markdown");
        genMd.addActionListener(e -> generateReport(Format.MARKDOWN));
        header.add(genMd);

        add(header, BorderLayout.NORTH);

        // ── Main content: split into config and findings ──
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        split.setBackground(Theme.BG_DARK);

        // Left: Report Config
        JPanel configPanel = new JPanel(new GridBagLayout());
        configPanel.setBackground(Theme.BG_DARK);
        configPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.fill = GridBagConstraints.HORIZONTAL;
        gbc.insets = new Insets(4, 4, 4, 4);

        projectField = addField(configPanel, gbc, "Project Name:", "Web Application Security Assessment", 0);
        clientField = addField(configPanel, gbc, "Client Name:", "ACME Corp", 1);
        testerField = addField(configPanel, gbc, "Tester:", "Security Team", 2);
        scopeField = addField(configPanel, gbc, "Scope:", "https://example.com/*", 3);
        startDateField = addField(configPanel, gbc, "Start Date:", java.time.LocalDate.now().minusDays(7).toString(), 4);
        endDateField = addField(configPanel, gbc, "End Date:", java.time.LocalDate.now().toString(), 5);

        // CVSS Calculator section
        gbc.gridx = 0; gbc.gridy = 6; gbc.gridwidth = 2;
        JButton cvssBtn = Theme.createStyledButton("🧮 CVSS Calculator");
        cvssBtn.addActionListener(e -> showCvssDialog());
        configPanel.add(cvssBtn, gbc);

        // Add sample findings button
        gbc.gridy = 7;
        JButton addFinding = Theme.createStyledButton("+ Add Finding");
        addFinding.addActionListener(e -> showAddFindingDialog());
        configPanel.add(addFinding, gbc);

        gbc.gridy = 8;
        JButton importFindings = Theme.createStyledButton("Import from Scanner");
        importFindings.addActionListener(e -> importFromScanner());
        configPanel.add(importFindings, gbc);

        // Spacer
        gbc.gridy = 9; gbc.weighty = 1.0;
        configPanel.add(Box.createGlue(), gbc);

        split.setLeftComponent(Theme.createStyledScrollPane(configPanel));

        // Right: Findings List
        JPanel findingsPanel = new JPanel(new BorderLayout(0, 4));
        findingsPanel.setBackground(Theme.BG_DARK);
        findingsPanel.setBorder(BorderFactory.createEmptyBorder(10, 4, 10, 10));

        findingsLabel = Theme.createHeaderLabel("Findings (" + findings.size() + ")");
        findingsPanel.add(findingsLabel, BorderLayout.NORTH);

        findingsModel = new DefaultListModel<>();
        findingsList = new JList<>(findingsModel);
        findingsList.setBackground(Theme.BG_DARK);
        findingsList.setForeground(Theme.TEXT_PRIMARY);
        findingsList.setFont(Theme.getDefaultFont(13));
        findingsList.setSelectionBackground(Theme.HIGHLIGHT);
        findingsPanel.add(Theme.createStyledScrollPane(findingsList), BorderLayout.CENTER);

        JPanel findingBtns = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        findingBtns.setBackground(Theme.BG_DARK);
        JButton removeBtn = Theme.createStyledButton("Remove");
        removeBtn.addActionListener(e -> {
            int idx = findingsList.getSelectedIndex();
            if (idx >= 0) { findings.remove(idx); findingsModel.remove(idx); updateFindingsLabel(); }
        });
        findingBtns.add(removeBtn);
        findingsPanel.add(findingBtns, BorderLayout.SOUTH);

        split.setRightComponent(findingsPanel);
        split.setDividerLocation(350);
        add(split, BorderLayout.CENTER);
    }

    private JTextField addField(JPanel panel, GridBagConstraints gbc, String label, String defaultVal, int row) {
        gbc.gridx = 0; gbc.gridy = row; gbc.gridwidth = 1; gbc.weightx = 0.3;
        JLabel lbl = new JLabel(label);
        lbl.setForeground(Theme.TEXT_SECONDARY);
        lbl.setFont(Theme.getDefaultFont(13));
        panel.add(lbl, gbc);

        gbc.gridx = 1; gbc.weightx = 0.7;
        JTextField field = new JTextField(defaultVal);
        field.setFont(Theme.getDefaultFont(13));
        field.setBackground(Theme.BG_PANEL);
        field.setForeground(Theme.TEXT_PRIMARY);
        field.setCaretColor(Theme.HIGHLIGHT);
        panel.add(field, gbc);
        return field;
    }

    /** The three on-disk formats the panel can write. */
    private enum Format { PDF, HTML, MARKDOWN }

    /** Reports are written off the EDT so a large PDF can't freeze the UI. */
    private void generateReport(Format format) {
        ReportType type = switch (reportTypeCombo.getSelectedIndex()) {
            case 1 -> ReportType.EXECUTIVE;
            case 2 -> ReportType.OWASP_TOP_10;
            case 3 -> ReportType.COMPLIANCE;
            default -> ReportType.FULL;
        };

        ReportConfig config = new ReportConfig(type, projectField.getText(), clientField.getText(),
                testerField.getText(), scopeField.getText(), startDateField.getText(),
                endDateField.getText(), List.copyOf(findings), Map.of());

        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File("IronSuite-Report" + switch (format) {
            case PDF -> ".pdf";
            case HTML -> ".html";
            case MARKDOWN -> ".md";
        }));
        if (fc.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;

        File output = fc.getSelectedFile();
        new SwingWorker<Void, Void>() {
            @Override
            protected Void doInBackground() throws Exception {
                switch (format) {
                    case PDF -> generator.generatePdf(config, output);
                    case HTML -> generator.generateHtmlFile(config, output);
                    case MARKDOWN -> generator.generateMarkdownFile(config, output);
                }
                return null;
            }

            @Override
            protected void done() {
                try {
                    get();
                    JOptionPane.showMessageDialog(ReportPanel.this,
                            "Report saved: " + output.getName(), "Success",
                            JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) {
                    JOptionPane.showMessageDialog(ReportPanel.this, "Error: " + ex.getMessage(),
                            "Report Generation Failed", JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    /** Connects this panel to the engine whose issues "Import from Scanner" reads. */
    public void setScannerEngine(com.ironsuite.core.ScannerEngine engine) {
        this.scannerEngine = engine;
    }

    private void showAddFindingDialog() {
        JDialog dlg = new JDialog((Frame) SwingUtilities.getWindowAncestor(this), "Add Finding", true);
        dlg.setSize(500, 450);
        dlg.setLocationRelativeTo(this);
        JPanel p = new JPanel(new GridLayout(8, 2, 6, 6));
        p.setBackground(Theme.BG_DARK);
        p.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));

        JTextField title = new JTextField(); JTextField url = new JTextField();
        JTextArea desc = new JTextArea(3, 20); JTextArea remed = new JTextArea(3, 20);
        JComboBox<String> sev = new JComboBox<>(new String[]{"Critical", "High", "Medium", "Low", "Info"});
        JTextField cwe = new JTextField("CWE-79");
        JComboBox<String> cvssPreset = new JComboBox<>(CvssCalculator.PRESETS.keySet().toArray(new String[0]));

        p.add(label("Title:")); p.add(title);
        p.add(label("URL:")); p.add(url);
        p.add(label("Severity:")); p.add(sev);
        p.add(label("CWE ID:")); p.add(cwe);
        p.add(label("CVSS Preset:")); p.add(cvssPreset);
        p.add(label("Description:")); p.add(new JScrollPane(desc));
        p.add(label("Remediation:")); p.add(new JScrollPane(remed));

        JButton add = Theme.createStyledButton("Add Finding");
        add.addActionListener(e -> {
            String cvssVector = CvssCalculator.PRESETS.getOrDefault(cvssPreset.getSelectedItem(), "");
            Finding f = new Finding(title.getText(), desc.getText(), (String) sev.getSelectedItem(),
                    "FIRM", url.getText(), cwe.getText(), cvssVector, remed.getText(), "", "", List.of());
            findings.add(f);
            findingsModel.addElement("[" + sev.getSelectedItem() + "] " + title.getText());
            updateFindingsLabel();
            dlg.dispose();
        });
        p.add(new JLabel()); p.add(add);

        dlg.setContentPane(p);
        dlg.setVisible(true);
    }

    private void showCvssDialog() {
        String input = JOptionPane.showInputDialog(this, "Enter CVSS v3.1 vector string:",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
        if (input != null && !input.isEmpty()) {
            CvssCalculator.CvssResult result = CvssCalculator.calculate(input);
            JOptionPane.showMessageDialog(this,
                    String.format("Score: %.1f (%s)\nImpact: %.1f\nExploitability: %.1f\nVector: %s",
                            result.baseScore(), result.severity(), result.impactScore(),
                            result.exploitabilityScore(), result.vectorString()),
                    "CVSS Calculator Result", JOptionPane.INFORMATION_MESSAGE);
        }
    }

    private void importFromScanner() {
        if (scannerEngine == null) {
            JOptionPane.showMessageDialog(this,
                    "The scanner is not connected to this report.", "Import unavailable",
                    JOptionPane.WARNING_MESSAGE);
            return;
        }
        List<com.ironsuite.core.ScannerEngine.ScanIssue> issues = scannerEngine.getIssues();
        if (issues.isEmpty()) {
            // Tell the operator the real reason nothing was imported, not a fake "imported".
            JOptionPane.showMessageDialog(this,
                    "The scanner has not recorded any findings yet.\nRun a scan and try again.",
                    "Nothing to import", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        int added = 0;
        for (com.ironsuite.core.ScannerEngine.ScanIssue issue : issues) {
            String severity = switch (issue.getSeverity()) {
                case HIGH -> "High";
                case MEDIUM -> "Medium";
                case LOW -> "Low";
                case INFO -> "Info";
            };
            String evidence = issue.getRequest() != null
                    ? issue.getRequest().toString() : (issue.getDetail() != null ? issue.getDetail() : "");
            String remediation = issue.getRemediation();
            findings.add(new Finding(
                    issue.getName(),
                    issue.getDetail() != null ? issue.getDetail() : issue.getName(),
                    severity,
                    "FIRM",
                    issue.getUrl(),
                    issue.getCweId(),
                    "",                         // no CVSS vector recorded on the issue itself
                    remediation != null && !remediation.isEmpty()
                            ? remediation : "No remediation guidance recorded for this finding.",
                    evidence,
                    "", List.of()));
            findingsModel.addElement("[" + severity + "] " + issue.getName());
            added++;
        }
        updateFindingsLabel();
        JOptionPane.showMessageDialog(this, "Imported " + added + " finding(s) from the scanner.",
                "Import Complete", JOptionPane.INFORMATION_MESSAGE);
    }

    private void updateFindingsLabel() {
        findingsLabel.setText("Findings (" + findings.size() + ")");
    }

    private JLabel label(String text) {
        JLabel l = new JLabel(text);
        l.setForeground(Theme.TEXT_SECONDARY);
        l.setFont(Theme.getDefaultFont(12));
        return l;
    }
}

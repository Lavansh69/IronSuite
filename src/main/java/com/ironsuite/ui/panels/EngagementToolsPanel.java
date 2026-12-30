package com.ironsuite.ui.panels;

import com.ironsuite.core.tools.CsrfPocGenerator;
import com.ironsuite.core.tools.ClickjackPocGenerator;
import com.ironsuite.ui.Theme;
import javax.swing.*;
import java.awt.*;
import java.util.*;

/**
 * Engagement tools panel — CSRF PoC, Clickjacking PoC, and content discovery generators.
 */
public class EngagementToolsPanel extends JPanel {

    public EngagementToolsPanel() {
        setLayout(new BorderLayout(0, 4)); setBackground(Theme.BG_DARK);

        JPanel header = new JPanel(new FlowLayout(FlowLayout.LEFT)); header.setBackground(Theme.BG_PANEL);
        header.add(Theme.createHeaderLabel("🛠 Engagement Tools"));
        add(header, BorderLayout.NORTH);

        JTabbedPane tabs = Theme.createStyledTabbedPane();

        // CSRF PoC Generator
        JPanel csrfPanel = new JPanel(new BorderLayout(4, 4)); csrfPanel.setBackground(Theme.BG_DARK);
        csrfPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        JPanel csrfConfig = new JPanel(new GridLayout(5, 2, 6, 6)); csrfConfig.setBackground(Theme.BG_DARK);
        JTextField csrfUrl = field("https://example.com/api/update", 30);
        JComboBox<String> csrfMethod = new JComboBox<>(new String[]{"POST", "GET"});
        JTextArea csrfParams = Theme.createTextArea(); csrfParams.setText("username=admin\nemail=hacker@evil.com");
        JCheckBox csrfAuto = new JCheckBox("Auto-submit", true); csrfAuto.setForeground(Theme.TEXT_PRIMARY); csrfAuto.setBackground(Theme.BG_DARK);
        csrfConfig.add(label("Target URL:")); csrfConfig.add(csrfUrl);
        csrfConfig.add(label("Method:")); csrfConfig.add(csrfMethod);
        csrfConfig.add(label("Auto-Submit:")); csrfConfig.add(csrfAuto);
        csrfPanel.add(csrfConfig, BorderLayout.NORTH);
        JPanel paramsPanel = new JPanel(new BorderLayout()); paramsPanel.setBackground(Theme.BG_DARK);
        paramsPanel.add(label("Parameters (name=value per line):"), BorderLayout.NORTH);
        paramsPanel.add(Theme.createStyledScrollPane(csrfParams), BorderLayout.CENTER);
        csrfPanel.add(paramsPanel, BorderLayout.CENTER);
        JTextArea csrfOutput = Theme.createTextArea(); csrfOutput.setEditable(false);
        JButton csrfGen = Theme.createStyledButton("Generate CSRF PoC");
        csrfGen.addActionListener(e -> {
            Map<String, String> params = new LinkedHashMap<>();
            for (String line : csrfParams.getText().split("\n")) {
                String[] kv = line.split("=", 2);
                if (kv.length == 2) params.put(kv[0].trim(), kv[1].trim());
            }
            CsrfPocGenerator.Method method = "GET".equals(csrfMethod.getSelectedItem()) ?
                    CsrfPocGenerator.Method.GET : CsrfPocGenerator.Method.POST;
            CsrfPocGenerator.CsrfConfig config = new CsrfPocGenerator.CsrfConfig(
                    csrfUrl.getText(), method, CsrfPocGenerator.ContentType.FORM_URLENCODED, params, csrfAuto.isSelected(), null);
            csrfOutput.setText(CsrfPocGenerator.generate(config));
        });
        JPanel csrfBottom = new JPanel(new BorderLayout(4, 4)); csrfBottom.setBackground(Theme.BG_DARK);
        csrfBottom.add(csrfGen, BorderLayout.NORTH);
        csrfBottom.add(Theme.createStyledScrollPane(csrfOutput), BorderLayout.CENTER);
        csrfPanel.add(csrfBottom, BorderLayout.SOUTH);
        tabs.addTab("CSRF PoC", csrfPanel);

        // Clickjacking PoC Generator
        JPanel clickPanel = new JPanel(new BorderLayout(4, 4)); clickPanel.setBackground(Theme.BG_DARK);
        clickPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        JPanel clickConfig = new JPanel(new GridLayout(4, 2, 6, 6)); clickConfig.setBackground(Theme.BG_DARK);
        JTextField clickUrl = field("https://example.com/settings", 30);
        JSpinner clickOpacity = new JSpinner(new SpinnerNumberModel(30, 0, 100, 5));
        JTextField clickBait = field("Click here to claim your prize!", 30);
        clickConfig.add(label("Target URL:")); clickConfig.add(clickUrl);
        clickConfig.add(label("Iframe Opacity %:")); clickConfig.add(clickOpacity);
        clickConfig.add(label("Bait Text:")); clickConfig.add(clickBait);
        JButton clickGen = Theme.createStyledButton("Generate Clickjacking PoC");
        clickConfig.add(new JLabel()); clickConfig.add(clickGen);
        clickPanel.add(clickConfig, BorderLayout.NORTH);
        JTextArea clickOutput = Theme.createTextArea(); clickOutput.setEditable(false);
        clickGen.addActionListener(e -> {
            ClickjackPocGenerator.ClickjackConfig config = new ClickjackPocGenerator.ClickjackConfig(
                    clickUrl.getText(), (Integer) clickOpacity.getValue(), 400, 300, clickBait.getText(), false);
            clickOutput.setText(ClickjackPocGenerator.generate(config));
        });
        clickPanel.add(Theme.createStyledScrollPane(clickOutput), BorderLayout.CENTER);
        tabs.addTab("Clickjacking PoC", clickPanel);

        // Content Discovery
        JPanel discPanel = new JPanel(new BorderLayout(4, 4)); discPanel.setBackground(Theme.BG_DARK);
        discPanel.setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));
        JPanel discTop = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6)); discTop.setBackground(Theme.BG_DARK);
        discTop.add(label("Base URL:")); JTextField discUrl = field("https://example.com", 30); discTop.add(discUrl);
        discTop.add(label("Threads:")); JSpinner discThreads = new JSpinner(new SpinnerNumberModel(10, 1, 50, 5)); discTop.add(discThreads);
        JButton discStart = Theme.createStyledButton("▶ Start Discovery"); discTop.add(discStart);
        discPanel.add(discTop, BorderLayout.NORTH);
        JTextArea wordlistArea = Theme.createTextArea();
        wordlistArea.setText("/admin\n/login\n/api\n/config\n/debug\n/.env\n/.git\n/backup\n/wp-admin\n/phpmyadmin\n/robots.txt\n/sitemap.xml\n/.htaccess\n/server-status\n/swagger.json\n/api/v1\n/graphql");
        discPanel.add(Theme.createStyledScrollPane(wordlistArea), BorderLayout.CENTER);
        tabs.addTab("Content Discovery", discPanel);

        add(tabs, BorderLayout.CENTER);
    }

    private JLabel label(String t) { JLabel l = new JLabel(t); l.setForeground(Theme.TEXT_SECONDARY); l.setFont(Theme.getDefaultFont(12)); return l; }
    private JTextField field(String d, int c) { JTextField f = new JTextField(d, c); f.setFont(Theme.getDefaultFont(12)); f.setBackground(Theme.BG_DARK); f.setForeground(Theme.TEXT_PRIMARY); return f; }
}

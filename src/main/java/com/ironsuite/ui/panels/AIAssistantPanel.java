package com.ironsuite.ui.panels;

import com.ironsuite.core.ai.AISecurityAssistant;
import com.ironsuite.core.ai.AISecurityAssistant.*;
import com.ironsuite.ui.Theme;
import javax.swing.*;
import java.awt.*;
import java.util.*;
import java.util.List;

/**
 * AI Security Assistant chat panel with context-aware security analysis.
 */
public class AIAssistantPanel extends JPanel {

    private final JTextArea chatArea;
    private final JTextField inputField;
    private final JButton sendBtn;
    private final JComboBox<String> modeSelector;
    private final JLabel statusLabel;
    private final AISecurityAssistant ai;
    private final List<ChatMessage> conversationHistory = new ArrayList<>();

    public AIAssistantPanel() {
        setLayout(new BorderLayout(0, 4));
        setBackground(Theme.BG_DARK);
        ai = new AISecurityAssistant();

        // Pre-initialize fields referenced in lambdas
        chatArea = new JTextArea();
        inputField = new JTextField();

        // ── Header ──
        JPanel header = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 6));
        header.setBackground(Theme.BG_PANEL);
        header.add(Theme.createHeaderLabel("🤖 AI Security Assistant"));

        modeSelector = new JComboBox<>(new String[]{"Local (Ollama)", "Cloud (OpenAI)", "Cloud (Anthropic)", "Hybrid"});
        modeSelector.setFont(Theme.getDefaultFont(12));
        header.add(modeSelector);

        JButton settingsBtn = Theme.createStyledButton("⚙ Settings");
        settingsBtn.addActionListener(e -> showSettings());
        header.add(settingsBtn);

        statusLabel = new JLabel("● Offline Rule-Based Mode");
        statusLabel.setForeground(Theme.ERROR);
        statusLabel.setFont(Theme.getDefaultFont(11));
        header.add(statusLabel);

        JButton clearBtn = Theme.createStyledButton("Clear");
        clearBtn.addActionListener(e -> { chatArea.setText(""); conversationHistory.clear(); });
        header.add(clearBtn);

        add(header, BorderLayout.NORTH);

        // ── Chat Area (configure) ──
        chatArea.setEditable(false);
        chatArea.setBackground(Theme.BG_DARK);
        chatArea.setForeground(Theme.TEXT_PRIMARY);
        chatArea.setFont(Theme.getMonoFont(13));
        chatArea.setLineWrap(true);
        chatArea.setWrapStyleWord(true);
        chatArea.setText("""
                ═══════════════════════════════════════════════════════
                  🤖 IronSuite AI Security Assistant
                ═══════════════════════════════════════════════════════
                
                I can help you with:
                • Explain vulnerabilities and their impact
                • Validate findings (true/false positive analysis)
                • Suggest attack payloads for specific contexts
                • Analyze attack surfaces from traffic data
                • Generate remediation guidance
                • Write report sections
                
                Quick commands:
                  /explain <vuln>  — Explain a vulnerability
                  /validate        — Validate current finding
                  /payloads <type> — Suggest payloads
                  /surface         — Analyze attack surface
                  /remediate <vuln>— Generate fix guidance
                
                Configure your AI provider in Settings.
                ═══════════════════════════════════════════════════════
                
                """);
        add(Theme.createStyledScrollPane(chatArea), BorderLayout.CENTER);

        // ── Input Bar ──
        JPanel inputPanel = new JPanel(new BorderLayout(4, 0));
        inputPanel.setBackground(Theme.BG_PANEL);
        inputPanel.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));

        // Quick action buttons
        JPanel quickActions = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        quickActions.setBackground(Theme.BG_PANEL);
        for (String action : new String[]{"Explain", "Validate", "Payloads", "Surface", "Remediate"}) {
            JButton btn = Theme.createStyledButton(action);
            btn.setFont(Theme.getDefaultFont(11));
            btn.addActionListener(e -> {
                inputField.setText("/" + action.toLowerCase() + " ");
                inputField.requestFocus();
            });
            quickActions.add(btn);
        }
        inputPanel.add(quickActions, BorderLayout.NORTH);

        // Configure inputField
        inputField.setFont(Theme.getDefaultFont(14));
        inputField.setBackground(Theme.BG_DARK);
        inputField.setForeground(Theme.TEXT_PRIMARY);
        inputField.setCaretColor(Theme.HIGHLIGHT);
        inputField.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER, 1),
                BorderFactory.createEmptyBorder(6, 8, 6, 8)));
        inputField.addActionListener(e -> sendMessage());
        inputPanel.add(inputField, BorderLayout.CENTER);

        sendBtn = Theme.createStyledButton("Send ▶");
        sendBtn.addActionListener(e -> sendMessage());
        inputPanel.add(sendBtn, BorderLayout.EAST);

        add(inputPanel, BorderLayout.SOUTH);

        // Check connection
        SwingUtilities.invokeLater(this::checkConnection);
    }

    private void sendMessage() {
        String text = inputField.getText().trim();
        if (text.isEmpty()) return;
        inputField.setText("");
        inputField.setEnabled(false);
        sendBtn.setEnabled(false);

        appendChat("YOU", text, Theme.HIGHLIGHT);

        // Handle quick commands
        if (text.startsWith("/explain ")) {
            String vuln = text.substring(9).trim();
            appendChat("AI", "Analyzing vulnerability: " + vuln + "...", Theme.TEXT_SECONDARY);
            ai.explainVulnerability(vuln, "").thenAccept(r -> showResponse(r)).exceptionally(e -> { showError(e); return null; });
        } else if (text.startsWith("/payloads ")) {
            String type = text.substring(10).trim();
            appendChat("AI", "Generating payloads for: " + type + "...", Theme.TEXT_SECONDARY);
            ai.suggestPayloads(type, "web application").thenAccept(r -> showResponse(r)).exceptionally(e -> { showError(e); return null; });
        } else if (text.startsWith("/remediate ")) {
            String vuln = text.substring(11).trim();
            appendChat("AI", "Generating remediation for: " + vuln + "...", Theme.TEXT_SECONDARY);
            ai.generateRemediation(vuln, "").thenAccept(r -> showResponse(r)).exceptionally(e -> { showError(e); return null; });
        } else {
            conversationHistory.add(new ChatMessage("user", text));
            appendChat("AI", "Thinking...", Theme.TEXT_SECONDARY);
            ai.ask(text).thenAccept(r -> showResponse(r)).exceptionally(e -> { showError(e); return null; });
        }
    }

    private void showResponse(AIResponse response) {
        SwingUtilities.invokeLater(() -> {
            // Remove "Thinking..." line
            String current = chatArea.getText();
            int thinkIdx = current.lastIndexOf("Thinking...");
            if (thinkIdx > 0) {
                int lineStart = current.lastIndexOf("\n", thinkIdx - 2);
                chatArea.setText(current.substring(0, Math.max(0, lineStart + 1)));
            }

            appendChat("AI", response.content(), Theme.SUCCESS);
            appendChat("", String.format("  [%s | %d tokens | %dms]",
                    response.provider(), response.tokensUsed(), response.latencyMs()), Theme.TEXT_SECONDARY);
            updateStatusFromAssistant();

            conversationHistory.add(new ChatMessage("assistant", response.content()));
            inputField.setEnabled(true);
            sendBtn.setEnabled(true);
            inputField.requestFocus();
        });
    }

    private void showError(Throwable e) {
        SwingUtilities.invokeLater(() -> {
            String msg = e.getCause() != null ? e.getCause().getMessage() : e.getMessage();
            appendChat("ERROR", msg, Theme.ERROR);
            inputField.setEnabled(true);
            sendBtn.setEnabled(true);
        });
    }

    private void appendChat(String sender, String message, Color color) {
        SwingUtilities.invokeLater(() -> {
            if (!sender.isEmpty()) chatArea.append("[" + sender + "] ");
            chatArea.append(message + "\n\n");
            chatArea.setCaretPosition(chatArea.getDocument().getLength());
        });
    }

    private void checkConnection() {
        ai.testConnection();
        updateStatusFromAssistant();
    }

    private void updateStatusFromAssistant() {
        switch (ai.getStatus()) {
            case ONLINE_AI -> {
                statusLabel.setText("● Online AI");
                statusLabel.setForeground(Theme.SUCCESS);
            }
            case OFFLINE_RULE_BASED -> {
                statusLabel.setText("● Offline Rule-Based Mode");
                statusLabel.setForeground(Theme.HIGHLIGHT);
            }
            case PROVIDER_UNAVAILABLE -> {
                statusLabel.setText("● Provider Unavailable");
                statusLabel.setForeground(Theme.ERROR);
            }
        }
    }

    private void showSettings() {
        JDialog dialog = new JDialog((Frame) SwingUtilities.getWindowAncestor(this), "AI Settings", true);
        dialog.setSize(500, 400);
        dialog.setLocationRelativeTo(this);
        JPanel content = new JPanel(new GridLayout(8, 2, 8, 8));
        content.setBackground(Theme.BG_DARK);
        content.setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));

        content.add(createLabel("Ollama URL:")); JTextField ollamaUrl = new JTextField("http://localhost:11434"); content.add(ollamaUrl);
        content.add(createLabel("Local Model:")); JTextField localModel = new JTextField("llama3"); content.add(localModel);
        content.add(createLabel("Cloud Provider:")); JComboBox<String> provider = new JComboBox<>(new String[]{"OpenAI", "Anthropic", "Google"}); content.add(provider);
        content.add(createLabel("API Key:")); JPasswordField apiKey = new JPasswordField(); content.add(apiKey);
        content.add(createLabel("Cloud Model:")); JTextField cloudModel = new JTextField("gpt-4o"); content.add(cloudModel);
        content.add(createLabel("Max Tokens:")); JSpinner maxTokens = new JSpinner(new SpinnerNumberModel(2048, 256, 16384, 256)); content.add(maxTokens);
        content.add(createLabel("Temperature:")); JSpinner temp = new JSpinner(new SpinnerNumberModel(0.3, 0.0, 2.0, 0.1)); content.add(temp);

        JButton saveBtn = Theme.createStyledButton("Save & Connect");
        content.add(new JLabel()); content.add(saveBtn);

        saveBtn.addActionListener(e -> {
            AISecurityAssistant.Mode mode = switch (modeSelector.getSelectedIndex()) {
                case 1, 2 -> AISecurityAssistant.Mode.CLOUD;
                case 3 -> AISecurityAssistant.Mode.HYBRID;
                default -> AISecurityAssistant.Mode.LOCAL;
            };
            AISecurityAssistant.Provider selectedProvider = switch (provider.getSelectedIndex()) {
                case 1 -> AISecurityAssistant.Provider.ANTHROPIC;
                case 2 -> AISecurityAssistant.Provider.GOOGLE;
                default -> AISecurityAssistant.Provider.OPENAI;
            };
            ai.setConfig(new AISecurityAssistant.AIConfig(
                    mode,
                    ollamaUrl.getText().trim(),
                    localModel.getText().trim(),
                    selectedProvider,
                    new String(apiKey.getPassword()),
                    cloudModel.getText().trim(),
                    "",
                    ((Number) maxTokens.getValue()).intValue(),
                    ((Number) temp.getValue()).doubleValue()));
            dialog.dispose();
            checkConnection();
        });

        dialog.setContentPane(content);
        dialog.setVisible(true);
    }

    private JLabel createLabel(String text) {
        JLabel lbl = new JLabel(text);
        lbl.setForeground(Theme.TEXT_SECONDARY);
        lbl.setFont(Theme.getDefaultFont(13));
        return lbl;
    }
}

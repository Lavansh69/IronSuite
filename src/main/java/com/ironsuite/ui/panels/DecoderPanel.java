package com.ironsuite.ui.panels;

import com.ironsuite.ui.Theme;
import net.miginfocom.swing.MigLayout;

import javax.swing.*;
import java.awt.*;
import java.util.ArrayList;
import java.util.List;

/**
 * Decoder panel for encoding, decoding, and hashing data
 * with a chainable transform pipeline.
 */
public class DecoderPanel extends JPanel {

    private final JTextArea inputArea;
    private final JTextArea outputArea;
    private final JPanel transformsContainer;
    private final List<JPanel> transformRows = new ArrayList<>();

    public DecoderPanel() {
        setLayout(new MigLayout("insets 14, fill, wrap 1, gapy 10", "[grow, fill]"));
        setBackground(Theme.BG_DARK);

        // ── Input ──
        add(Theme.createHeaderLabel("📥  Input"), "");
        inputArea = Theme.createTextArea();
        inputArea.setFont(Theme.getMonoFont(13));
        inputArea.setRows(8);
        inputArea.setText("SGVsbG8gV29ybGQhIFRoaXMgaXMgSXJvblN1aXRlLg==");
        add(Theme.createStyledScrollPane(inputArea), "growx, h 160!");

        // ── Transforms ──
        add(Theme.createHeaderLabel("🔧  Transform Chain"), "gaptop 4");

        transformsContainer = new JPanel(new MigLayout("insets 0, wrap 1, gapy 4, fillx", "[grow]"));
        transformsContainer.setOpaque(false);

        // Add 3 initial rows
        addTransformRow("Decode", "Base64");
        addTransformRow("Decode", "URL");
        addTransformRow("Encode", "HTML");

        JScrollPane transformScroll = new JScrollPane(transformsContainer);
        transformScroll.setBorder(BorderFactory.createLineBorder(Theme.BORDER));
        transformScroll.getViewport().setBackground(Theme.BG_DARK);
        transformScroll.setBackground(Theme.BG_DARK);
        transformScroll.setPreferredSize(new Dimension(0, 160));
        add(transformScroll, "growx");

        // Buttons
        JPanel btnPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        btnPanel.setOpaque(false);

        JButton addTransform = Theme.createStyledButton("+ Add Transform");
        addTransform.addActionListener(e -> {
            addTransformRow("Encode", "Base64");
            transformsContainer.revalidate();
            transformsContainer.repaint();
        });
        btnPanel.add(addTransform);

        JButton smartDecode = Theme.createStyledButton("⚡ Smart Decode");
        smartDecode.setForeground(Theme.HIGHLIGHT);
        smartDecode.setFont(Theme.getBoldFont(14));
        // Initialize outputArea before it's captured by the lambda below
        outputArea = Theme.createTextArea();
        smartDecode.addActionListener(e -> {
            // Placeholder smart decode logic
            String input = inputArea.getText();
            try {
                byte[] decoded = java.util.Base64.getDecoder().decode(input.trim());
                outputArea.setText(new String(decoded));
            } catch (Exception ex) {
                try {
                    outputArea.setText(java.net.URLDecoder.decode(input.trim(), "UTF-8"));
                } catch (Exception ex2) {
                    outputArea.setText("(Could not auto-detect encoding)");
                }
            }
        });
        btnPanel.add(smartDecode);

        add(btnPanel, "");

        // ── Output ──
        add(Theme.createHeaderLabel("📤  Output"), "gaptop 4");
        // outputArea already created above; configure it here
        outputArea.setFont(Theme.getMonoFont(13));
        outputArea.setEditable(false);
        outputArea.setRows(8);
        add(Theme.createStyledScrollPane(outputArea), "growx, h 160!");

        // Copy to Input button
        JPanel outBtnPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        outBtnPanel.setOpaque(false);
        JButton copyToInput = Theme.createStyledButton("↑ Copy to Input");
        copyToInput.addActionListener(e -> {
            inputArea.setText(outputArea.getText());
        });
        outBtnPanel.add(copyToInput);
        add(outBtnPanel, "");
    }

    private void addTransformRow(String operation, String format) {
        JPanel row = new JPanel(new MigLayout("insets 4 8 4 8", "[]8[]16[]8[]"));
        row.setBackground(Theme.BG_PANEL);
        row.setBorder(new Theme.RoundedBorder(Theme.BORDER, 8));

        JComboBox<String> opCombo = new JComboBox<>(new String[]{"Encode", "Decode", "Hash"});
        opCombo.setSelectedItem(operation);
        opCombo.setBackground(Theme.BG_ACCENT);
        opCombo.setForeground(Theme.TEXT_PRIMARY);
        opCombo.setFont(Theme.getDefaultFont(12));
        row.add(opCombo);

        JComboBox<String> fmtCombo = new JComboBox<>(new String[]{
                "Base64", "URL", "HTML", "Hex", "ASCII Hex", "Gzip", "MD5", "SHA-1", "SHA-256"
        });
        fmtCombo.setSelectedItem(format);
        fmtCombo.setBackground(Theme.BG_ACCENT);
        fmtCombo.setForeground(Theme.TEXT_PRIMARY);
        fmtCombo.setFont(Theme.getDefaultFont(12));
        row.add(fmtCombo);

        JButton applyBtn = Theme.createStyledButton("▶");
        applyBtn.setBorder(BorderFactory.createEmptyBorder(4, 10, 4, 10));
        row.add(applyBtn);
        applyBtn.addActionListener(ev -> {
            String input = inputArea.getText();
            String op = (String) opCombo.getSelectedItem();
            String fmt = (String) fmtCombo.getSelectedItem();
            try {
                String result = applyTransform(input, op, fmt);
                outputArea.setText(result);
            } catch (Exception ex) {
                outputArea.setText("Error: " + ex.getMessage());
            }
        });

        JButton removeBtn = new JButton("✕");
        removeBtn.setFont(Theme.getBoldFont(12));
        removeBtn.setForeground(Theme.ERROR);
        removeBtn.setContentAreaFilled(false);
        removeBtn.setFocusPainted(false);
        removeBtn.setBorderPainted(false);
        removeBtn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        removeBtn.addActionListener(e -> {
            transformsContainer.remove(row);
            transformRows.remove(row);
            transformsContainer.revalidate();
            transformsContainer.repaint();
        });
        row.add(removeBtn);

        transformRows.add(row);
        transformsContainer.add(row, "growx");
    }

    private String applyTransform(String input, String operation, String format) throws Exception {
        if (input == null || input.isEmpty()) return "";
        byte[] inputBytes = input.getBytes(java.nio.charset.StandardCharsets.UTF_8);

        if (operation.equals("Hash")) {
            java.security.MessageDigest md;
            switch (format) {
                case "MD5": md = java.security.MessageDigest.getInstance("MD5"); break;
                case "SHA-1": md = java.security.MessageDigest.getInstance("SHA-1"); break;
                case "SHA-256": md = java.security.MessageDigest.getInstance("SHA-256"); break;
                default: return "Unsupported hash: " + format;
            }
            byte[] hash = md.digest(inputBytes);
            StringBuilder hex = new StringBuilder();
            for (byte b : hash) hex.append(String.format("%02x", b));
            return hex.toString();
        }

        if (operation.equals("Encode")) {
            switch (format) {
                case "Base64": return java.util.Base64.getEncoder().encodeToString(inputBytes);
                case "URL": return java.net.URLEncoder.encode(input, "UTF-8");
                case "HTML":
                    return input.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                                .replace("\"", "&quot;").replace("'", "&#x27;");
                case "Hex":
                    StringBuilder hexEnc = new StringBuilder();
                    for (byte b : inputBytes) hexEnc.append(String.format("%02x", b));
                    return hexEnc.toString();
                case "ASCII Hex":
                    StringBuilder ascHex = new StringBuilder();
                    for (byte b : inputBytes) ascHex.append(String.format("\\x%02x", b));
                    return ascHex.toString();
                default: return "Unsupported encode format: " + format;
            }
        }

        if (operation.equals("Decode")) {
            switch (format) {
                case "Base64": return new String(java.util.Base64.getDecoder().decode(input.trim()), java.nio.charset.StandardCharsets.UTF_8);
                case "URL": return java.net.URLDecoder.decode(input, "UTF-8");
                case "HTML":
                    return input.replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
                                .replace("&quot;", "\"").replace("&#x27;", "'").replace("&#39;", "'");
                case "Hex":
                    String hexStr = input.replaceAll("\\s+", "");
                    byte[] hexBytes = new byte[hexStr.length() / 2];
                    for (int i = 0; i < hexBytes.length; i++) {
                        hexBytes[i] = (byte) Integer.parseInt(hexStr.substring(i * 2, i * 2 + 2), 16);
                    }
                    return new String(hexBytes, java.nio.charset.StandardCharsets.UTF_8);
                default: return "Unsupported decode format: " + format;
            }
        }
        return input;
    }
}

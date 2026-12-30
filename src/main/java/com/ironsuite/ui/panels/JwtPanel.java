package com.ironsuite.ui.panels;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.ironsuite.core.jwt.JwtAnalyzer;
import com.ironsuite.core.jwt.JwtAnalyzer.JwtToken;
import com.ironsuite.ui.Theme;
import org.fife.ui.rsyntaxtextarea.RSyntaxTextArea;
import org.fife.ui.rsyntaxtextarea.SyntaxConstants;

import javax.swing.*;
import java.awt.*;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;

/** JWT Security Suite panel for JWT decoding, manipulation, and attack simulation. */
public class JwtPanel extends JPanel {

    private static final Gson PRETTY = new GsonBuilder().setPrettyPrinting().create();

    private final JwtAnalyzer analyzer = new JwtAnalyzer();

    final JTextField tokenInput;
    final RSyntaxTextArea headerArea, payloadArea;
    final JTextArea sigArea;
    final JTextField secretField;
    final JButton decodeBtn, noneBtn, confuseBtn, bruteBtn, resignBtn, expireBtn;

    public JwtPanel() {
        setLayout(new BorderLayout(0, 4)); setBackground(Theme.BG_DARK);
        JPanel top = new JPanel(new BorderLayout(4, 0)); top.setBackground(Theme.BG_PANEL);
        top.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        top.add(Theme.createHeaderLabel("🔑 JWT Security Suite"), BorderLayout.WEST);
        tokenInput = new JTextField("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c");
        tokenInput.setFont(Theme.getMonoFont(11));
        top.add(tokenInput, BorderLayout.CENTER);
        decodeBtn = Theme.createStyledButton("Decode");
        decodeBtn.addActionListener(e -> decode());
        top.add(decodeBtn, BorderLayout.EAST);
        add(top, BorderLayout.NORTH);

        JTabbedPane tabs = Theme.createStyledTabbedPane();
        headerArea = Theme.createSyntaxTextArea();
        headerArea.setSyntaxEditingStyle(SyntaxConstants.SYNTAX_STYLE_JSON);
        headerArea.setText("{\n  \"alg\": \"HS256\",\n  \"typ\": \"JWT\"\n}");
        tabs.addTab("Header", Theme.createRTextScrollPane(headerArea));
        payloadArea = Theme.createSyntaxTextArea();
        payloadArea.setSyntaxEditingStyle(SyntaxConstants.SYNTAX_STYLE_JSON);
        payloadArea.setText("{\n  \"sub\": \"1234567890\",\n  \"name\": \"John Doe\",\n  \"iat\": 1516239022\n}");
        tabs.addTab("Payload", Theme.createRTextScrollPane(payloadArea));
        sigArea = Theme.createTextArea();
        sigArea.setText("Decode a token to inspect its signature.");
        tabs.addTab("Signature", Theme.createStyledScrollPane(sigArea));
        add(tabs, BorderLayout.CENTER);

        // Attack buttons
        JPanel attacks = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6)); attacks.setBackground(Theme.BG_PANEL);
        attacks.setBorder(BorderFactory.createTitledBorder(BorderFactory.createLineBorder(Theme.BORDER), "Attacks",
                javax.swing.border.TitledBorder.LEFT, javax.swing.border.TitledBorder.TOP, Theme.getDefaultFont(12), Theme.TEXT_SECONDARY));
        noneBtn = Theme.createStyledButton("None Algorithm");
        noneBtn.addActionListener(e -> runNone());
        attacks.add(noneBtn);
        confuseBtn = Theme.createStyledButton("Alg Confusion (RS→HS)");
        confuseBtn.addActionListener(e -> runConfusion());
        attacks.add(confuseBtn);
        bruteBtn = Theme.createStyledButton("Brute Force Secret");
        bruteBtn.addActionListener(e -> runBrute());
        attacks.add(bruteBtn);
        resignBtn = Theme.createStyledButton("Edit & Re-sign");
        resignBtn.addActionListener(e -> runResign());
        attacks.add(resignBtn);
        expireBtn = Theme.createStyledButton("Expire Check");
        expireBtn.addActionListener(e -> runExpire());
        attacks.add(expireBtn);

        JLabel secretLabel = new JLabel("Secret:"); secretLabel.setForeground(Theme.TEXT_SECONDARY);
        attacks.add(secretLabel);
        secretField = new JTextField("secret", 15); secretField.setFont(Theme.getMonoFont(12));
        attacks.add(secretField);
        add(attacks, BorderLayout.SOUTH);
    }

    // ── Actions ─────────────────────────────────────────────────────────

    private void decode() {
        try {
            JwtToken t = analyzer.decode(tokenInput.getText().trim());
            headerArea.setText(PRETTY.toJson(t.header()));
            payloadArea.setText(PRETTY.toJson(t.payload()));
            String sigB64 = t.rawParts().length == 3 ? t.rawParts()[2] : "";
            sigArea.setText("Algorithm : " + t.header().getOrDefault("alg", "?")
                    + "\nSignature : " + t.signature().length + " bytes"
                    + "\nBase64URL : " + (sigB64.isEmpty() ? "(none)" : sigB64));
        } catch (IllegalArgumentException ex) {
            error("Invalid JWT: " + ex.getMessage());
        }
    }

    /** Replace the working token with a crafted one and refresh the decoded views (no dialog on success). */
    private void applyToken(String token) {
        tokenInput.setText(token);
        decode();
    }

    private void runNone() {
        try { applyToken(analyzer.noneAlgorithm(tokenInput.getText().trim())); }
        catch (IllegalArgumentException ex) { error("None-algorithm attack failed: " + ex.getMessage()); }
    }

    private void runConfusion() {
        try {
            byte[] key = secretField.getText().getBytes(StandardCharsets.UTF_8);
            applyToken(analyzer.algorithmConfusion(tokenInput.getText().trim(), key));
        } catch (IllegalArgumentException ex) { error("Algorithm-confusion attack failed: " + ex.getMessage()); }
    }

    private void runResign() {
        try { applyToken(analyzer.sign(headerArea.getText(), payloadArea.getText(), secretField.getText())); }
        catch (IllegalArgumentException ex) { error("Re-sign failed: " + ex.getMessage()); }
    }

    private void runExpire() {
        try {
            JwtToken t = analyzer.decode(tokenInput.getText().trim());
            info(expiryStatus(t.payload(), Instant.now().getEpochSecond()));
        } catch (IllegalArgumentException ex) { error("Expire check failed: " + ex.getMessage()); }
    }

    private void runBrute() {
        final String token = tokenInput.getText().trim();
        final List<String> wordlist = defaultSecrets(secretField.getText());
        bruteBtn.setEnabled(false);
        new SwingWorker<String, Void>() {
            protected String doInBackground() { return analyzer.bruteForceSecret(token, wordlist); }
            protected void done() {
                bruteBtn.setEnabled(true);
                try {
                    String found = get();
                    if (found != null) {
                        secretField.setText(found);
                        info("Secret found: \"" + found + "\"\nPlaced in the Secret field.");
                    } else {
                        info("No secret in the built-in wordlist (" + wordlist.size()
                                + " candidates) matched this token's signature.");
                    }
                } catch (ExecutionException ex) {
                    error("Brute force failed: " + ex.getCause().getMessage());
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                }
            }
        }.execute();
    }

    // ── Testable pure helpers ───────────────────────────────────────────

    /** Human-readable expiry verdict from a payload's {@code exp} claim (Gson types it as a Double). */
    static String expiryStatus(Map<String, Object> payload, long nowEpochSec) {
        Object exp = payload.get("exp");
        if (exp == null) return "No \"exp\" claim — this token does not expire.";
        long expSec;
        try { expSec = (long) Double.parseDouble(String.valueOf(exp)); }
        catch (NumberFormatException e) { return "Invalid \"exp\" claim: " + exp; }
        long delta = expSec - nowEpochSec;
        return delta < 0
                ? "EXPIRED " + (-delta) + "s ago (exp=" + expSec + ", now=" + nowEpochSec + ")."
                : "Valid — expires in " + delta + "s (exp=" + expSec + ", now=" + nowEpochSec + ").";
    }

    /** Built-in brute-force wordlist, with the user's Secret-field value tried first. */
    static List<String> defaultSecrets(String extra) {
        List<String> list = new ArrayList<>(List.of(
                "secret", "password", "123456", "changeme", "admin", "key", "jwt", "token",
                "your-256-bit-secret", "supersecret", "secretkey", "private", "test", "1234567890"));
        if (extra != null && !extra.isBlank() && !list.contains(extra)) list.add(0, extra);
        return list;
    }

    private void error(String msg) { JOptionPane.showMessageDialog(this, msg, "JWT", JOptionPane.ERROR_MESSAGE); }
    private void info(String msg)  { JOptionPane.showMessageDialog(this, msg, "JWT", JOptionPane.INFORMATION_MESSAGE); }
}

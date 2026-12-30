package com.ironsuite.ui.panels;

import com.ironsuite.ui.Theme;
import com.ironsuite.ui.components.RequestEditor;
import com.ironsuite.ui.components.ResponseViewer;
import net.miginfocom.swing.MigLayout;

import javax.swing.*;
import java.awt.*;
import java.awt.event.MouseAdapter;
import java.util.HashMap;
import java.util.Map;
import java.awt.event.MouseEvent;

/**
 * Repeater panel for manual request editing and re-sending.
 * Supports multiple tabbed sessions with a '+' tab to add new ones.
 */
public class RepeaterPanel extends JPanel {

    private final JTabbedPane sessionTabs;
    private int sessionCounter = 0;
    private final Map<Integer, RequestEditor> sessionEditors = new HashMap<>();
    private final Map<Integer, JTextField> sessionTargets = new HashMap<>();

    public RepeaterPanel() {
        setLayout(new BorderLayout());
        setBackground(Theme.BG_DARK);

        sessionTabs = Theme.createStyledTabbedPane();
        sessionTabs.setTabLayoutPolicy(JTabbedPane.SCROLL_TAB_LAYOUT);

        // Add first session
        addNewSession();

        // Add the '+' tab
        sessionTabs.addTab("+", new JPanel());
        sessionTabs.addChangeListener(e -> {
            int idx = sessionTabs.getSelectedIndex();
            if (idx == sessionTabs.getTabCount() - 1 && sessionTabs.getTabCount() > 1) {
                // Clicked the '+' tab
                addNewSession();
                sessionTabs.setSelectedIndex(sessionTabs.getTabCount() - 2);
            }
        });

        add(sessionTabs, BorderLayout.CENTER);
    }

    private void addNewSession() {
        sessionCounter++;
        String title = "Request " + sessionCounter;
        JPanel session = createSessionPanel(sessionCounter);

        // Insert before the '+' tab
        int insertIdx = Math.max(0, sessionTabs.getTabCount() - 1);
        sessionTabs.insertTab(title, null, session, null, insertIdx);
    }

    private JPanel createSessionPanel(int number) {
        JPanel panel = new JPanel(new BorderLayout(0, 0));
        panel.setBackground(Theme.BG_DARK);

        // ── Top: Target bar ──
        JPanel topBar = new JPanel(new MigLayout("insets 6 10 6 10", "[]8[grow]8[]"));
        topBar.setBackground(Theme.BG_PANEL);
        topBar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER));

        JLabel targetLabel = new JLabel("Target:");
        targetLabel.setFont(Theme.getDefaultFont(13));
        targetLabel.setForeground(Theme.TEXT_SECONDARY);
        topBar.add(targetLabel);

        JTextField targetField = new JTextField("https://example.com/");
        targetField.setBackground(Theme.BG_DARK);
        targetField.setForeground(Theme.TEXT_PRIMARY);
        targetField.setCaretColor(Theme.HIGHLIGHT);
        targetField.setFont(Theme.getDefaultFont(13));
        targetField.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER),
                BorderFactory.createEmptyBorder(4, 8, 4, 8)));
        topBar.add(targetField, "growx");

        // History dropdown
        JComboBox<String> history = new JComboBox<>(new String[]{"Request 1"});
        history.setBackground(Theme.BG_PANEL);
        history.setForeground(Theme.TEXT_PRIMARY);
        history.setFont(Theme.getDefaultFont(12));
        topBar.add(history);

        panel.add(topBar, BorderLayout.NORTH);

        // ── Center: Request | Send | Response ──

        // Request editor
        JPanel reqPanel = new JPanel(new BorderLayout());
        reqPanel.setBackground(Theme.BG_DARK);
        JLabel reqLabel = Theme.createHeaderLabel("Request");
        reqPanel.add(reqLabel, BorderLayout.NORTH);
        RequestEditor reqEditor = new RequestEditor();
        reqEditor.setText(
                "GET / HTTP/1.1\r\n" +
                "Host: example.com\r\n" +
                "User-Agent: IronSuite/1.0\r\n" +
                "Accept: */*\r\n" +
                "Connection: close\r\n");
        sessionEditors.put(number, reqEditor);
        sessionTargets.put(number, targetField);
        reqPanel.add(reqEditor, BorderLayout.CENTER);

        // Response viewer
        JPanel respPanel = new JPanel(new BorderLayout());
        respPanel.setBackground(Theme.BG_DARK);
        JLabel respLabel = Theme.createHeaderLabel("Response");
        respPanel.add(respLabel, BorderLayout.NORTH);
        ResponseViewer respViewer = new ResponseViewer();
        respPanel.add(respViewer, BorderLayout.CENTER);

        // Send button column
        JPanel sendColumn = new JPanel(new MigLayout("insets 0, wrap 1, align center center", "[center]"));
        sendColumn.setBackground(Theme.BG_PANEL);
        sendColumn.setPreferredSize(new Dimension(80, 0));
        sendColumn.setBorder(BorderFactory.createMatteBorder(0, 1, 0, 1, Theme.BORDER));

        JButton sendBtn = new JButton("Send") {
            {
                setContentAreaFilled(false);
                setFocusPainted(false);
                setBorderPainted(false);
                setOpaque(false);

            }
            private boolean isHover = false;
            {
                addMouseListener(new MouseAdapter() {
                    @Override public void mouseEntered(MouseEvent e) { isHover = true; repaint(); }
                    @Override public void mouseExited(MouseEvent e)  { isHover = false; repaint(); }
                });
            }
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                Color c = isHover ? Theme.HIGHLIGHT : Theme.BG_ACCENT;
                g2.setColor(c);
                g2.fillRoundRect(0, 0, getWidth(), getHeight(), 10, 10);
                g2.dispose();
                super.paintComponent(g);
            }
        };
        sendBtn.setFont(Theme.getBoldFont(14));
        sendBtn.setForeground(Theme.HIGHLIGHT);
        sendBtn.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        sendBtn.setBorder(BorderFactory.createEmptyBorder(12, 8, 12, 8));
        sendBtn.setToolTipText("Send request (Ctrl+Enter)");
        sendBtn.addActionListener(ev -> {
            new Thread(() -> {
                try {
                    String rawRequest = reqEditor.getText();
                    if (rawRequest == null || rawRequest.isBlank()) return;
                    
                    // Parse the target URL
                    String target = targetField.getText().trim();
                    java.net.URL url = new java.net.URL(target);
                    String host = url.getHost();
                    int port = url.getPort() > 0 ? url.getPort() : (url.getProtocol().equals("https") ? 443 : 80);
                    boolean useSSL = url.getProtocol().equals("https");
                    
                    // Parse request lines
                    String[] lines = rawRequest.split("\\r?\\n");
                    if (lines.length == 0) return;
                    String[] reqLine = lines[0].split(" ", 3);
                    String method = reqLine[0];
                    String path = reqLine.length > 1 ? reqLine[1] : "/";
                    
                    // Build connection
                    java.net.URL requestUrl = new java.net.URL(url.getProtocol(), host, port, path);
                    java.net.HttpURLConnection conn = (java.net.HttpURLConnection) requestUrl.openConnection();
                    if (useSSL && conn instanceof javax.net.ssl.HttpsURLConnection httpsConn) {
                        // Validate the target certificate unless insecure upstream TLS has
                        // been explicitly enabled. Hostname verification is only relaxed in
                        // that same explicit case.
                        com.ironsuite.core.SSLContextManager ssl = com.ironsuite.core.SSLContextManager.getInstance();
                        javax.net.ssl.SSLContext sslCtx = ssl.createUpstreamClientSSLContext();
                        httpsConn.setSSLSocketFactory(sslCtx.getSocketFactory());
                        if (ssl.isAllowInsecureUpstreamTls()) {
                            httpsConn.setHostnameVerifier((h, s) -> true);
                        }
                    }
                    conn.setRequestMethod(method);
                    conn.setConnectTimeout(10000);
                    conn.setReadTimeout(15000);
                    conn.setInstanceFollowRedirects(false);
                    
                    // Set headers from raw request
                    StringBuilder bodyBuilder = new StringBuilder();
                    boolean inBody = false;
                    for (int i = 1; i < lines.length; i++) {
                        if (lines[i].isEmpty() && !inBody) { inBody = true; continue; }
                        if (inBody) {
                            bodyBuilder.append(lines[i]).append("\r\n");
                        } else {
                            int colonIdx = lines[i].indexOf(':');
                            if (colonIdx > 0) {
                                conn.setRequestProperty(lines[i].substring(0, colonIdx).trim(),
                                        lines[i].substring(colonIdx + 1).trim());
                            }
                        }
                    }
                    
                    // Send body for POST/PUT
                    String bodyStr = bodyBuilder.toString().trim();
                    if (!bodyStr.isEmpty() && (method.equals("POST") || method.equals("PUT") || method.equals("PATCH"))) {
                        conn.setDoOutput(true);
                        try (java.io.OutputStream os = conn.getOutputStream()) {
                            os.write(bodyStr.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                        }
                    }
                    
                    // Read response
                    int statusCode = conn.getResponseCode();
                    String statusMessage = conn.getResponseMessage();
                    StringBuilder respHeaders = new StringBuilder();
                    for (java.util.Map.Entry<String, java.util.List<String>> entry : conn.getHeaderFields().entrySet()) {
                        if (entry.getKey() != null) {
                            for (String v : entry.getValue()) {
                                respHeaders.append(entry.getKey()).append(": ").append(v).append("\r\n");
                            }
                        }
                    }
                    
                    java.io.InputStream is;
                    try { is = conn.getInputStream(); } catch (Exception e2) { is = conn.getErrorStream(); }
                    String respBody = "";
                    if (is != null) {
                        respBody = new String(is.readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
                        is.close();
                    }
                    
                    String statusLine = "HTTP/1.1 " + statusCode + " " + (statusMessage != null ? statusMessage : "");
                    final String fStatusLine = statusLine;
                    final String fHeaders = respHeaders.toString();
                    final String fBody = respBody;
                    
                    SwingUtilities.invokeLater(() -> {
                        respViewer.setResponse(fStatusLine, fHeaders, fBody);
                    });
                    
                    conn.disconnect();
                } catch (Exception ex) {
                    SwingUtilities.invokeLater(() -> {
                        respViewer.setResponse("ERROR", "", "Error: " + ex.getMessage());
                    });
                }
            }, "Repeater-Send").start();
        });
        sendColumn.add(sendBtn, "growx");

        JLabel shortcutLabel = new JLabel("Ctrl+Enter");
        shortcutLabel.setFont(Theme.getDefaultFont(10));
        shortcutLabel.setForeground(Theme.TEXT_SECONDARY);
        sendColumn.add(shortcutLabel);



        // Swap: put sendColumn between the two in a more natural way
        // Actually let's put request on left, send in middle via a 3-column MigLayout
        JPanel threeCol = new JPanel(new MigLayout("insets 0, fill", "[grow, 50%][80!][grow, 50%]", "[grow]"));
        threeCol.setBackground(Theme.BG_DARK);
        threeCol.add(reqPanel, "grow");
        threeCol.add(sendColumn, "growy");
        threeCol.add(respPanel, "grow");
        panel.add(threeCol, BorderLayout.CENTER);

        return panel;
    }

    /**
     * Public method to send a request to a new Repeater session.
     * Called from ProxyPanel "Send to Repeater" context menu.
     */
    public void sendToRepeater(String targetUrl, String requestText) {
        addNewSession();
        int lastIdx = sessionTabs.getTabCount() - 2; // before '+' tab
        sessionTabs.setSelectedIndex(lastIdx);

        RequestEditor editor = sessionEditors.get(sessionCounter);
        JTextField target = sessionTargets.get(sessionCounter);
        if (editor != null && requestText != null) {
            editor.setText(requestText);
        }
        if (target != null && targetUrl != null) {
            target.setText(targetUrl);
        }
    }
}

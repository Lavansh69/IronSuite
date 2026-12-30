package com.ironsuite.ui.panels;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.ProxyServer;
import com.ironsuite.core.ProjectDatabase;
import com.ironsuite.core.SSLContextManager;
import com.ironsuite.ui.Theme;
import com.ironsuite.ui.MainFrame;
import com.ironsuite.ui.components.RequestEditor;
import com.ironsuite.ui.components.ResponseViewer;
import com.ironsuite.ui.components.StatusBar;
import net.miginfocom.swing.MigLayout;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import javax.swing.table.TableRowSorter;
import javax.swing.RowFilter;
import java.awt.*;
import java.awt.datatransfer.StringSelection;
import java.awt.event.*;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

public class ProxyPanel extends JPanel {

    private volatile boolean interceptOn = false;
    private JToggleButton interceptToggle;
    private JButton forwardBtn;
    private JButton dropBtn;

    private final List<HttpRequestResponse> historyList = new CopyOnWriteArrayList<>();
    private DefaultTableModel historyModel;
    private JTable historyTable;
    private RequestEditor historyRequestEditor;
    private ResponseViewer historyResponseViewer;
    private JTextField filterField;
    private TableRowSorter<DefaultTableModel> historySorter;

    private final Object interceptLock = new Object();
    private HttpRequestResponse currentInterceptedRequest = null;
    private boolean interceptActionPending = false;
    private boolean interceptActionDropped = false;
    private RequestEditor interceptRequestEditor;
    private ResponseViewer interceptResponseViewer;

    private SiteMapPanel siteMapPanel;

    public void setSiteMapPanel(SiteMapPanel siteMapPanel) {
        this.siteMapPanel = siteMapPanel;
        loadHistoryFromDatabase();
    }

    /** Number of request/response pairs currently held in the in-memory history. */
    public int getHistoryCount() {
        return historyList.size();
    }

    /** Number of history items whose URL satisfies the current scope rules. */
    public int countInScope() {
        com.ironsuite.core.ScopeManager scope = com.ironsuite.core.ScopeManager.getInstance();
        int count = 0;
        for (HttpRequestResponse hrr : historyList) {
            if (scope.isInScope(hrr.getUrl())) count++;
        }
        return count;
    }

    private void loadHistoryFromDatabase() {
        Thread loader = new Thread(() -> {
            try {
                List<HttpRequestResponse> list = ProjectDatabase.getInstance().getAllHistory();
                if (list != null) {
                    java.util.List<HttpRequestResponse> reversed = new java.util.ArrayList<>(list);
                    java.util.Collections.reverse(reversed);
                    for (HttpRequestResponse hrr : reversed) {
                        SwingUtilities.invokeLater(() -> addHistoryItem(hrr));
                    }
                }
            } catch (Exception e) {
                System.err.println("[ProxyPanel] Failed to load history: " + e.getMessage());
            }
        }, "IronSuite-HistoryLoader");
        loader.setDaemon(true);
        loader.start();
    }

    public ProxyPanel() {
        setLayout(new BorderLayout());
        setBackground(Theme.BG_DARK);

        JTabbedPane tabs = Theme.createStyledTabbedPane();
        tabs.addTab("Intercept", createInterceptTab());
        tabs.addTab("HTTP History", createHttpHistoryTab());
        tabs.addTab("WebSocket History", createWebSocketTab());
        tabs.addTab("Options", createOptionsTab());
        add(tabs, BorderLayout.CENTER);

        ProxyServer.getInstance().addListener(new ProxyServer.ProxyListener() {
            @Override
            public HttpRequestResponse onRequest(HttpRequestResponse request) {
                try { ProjectDatabase.getInstance().saveRequest(request); } catch (Exception ignored) {}
                SwingUtilities.invokeLater(() -> { addHistoryItem(request); incrementStatusBarCount(); });
                if (interceptOn) { return handleInterception(request); }
                return request;
            }
            @Override
            public HttpRequestResponse onResponse(HttpRequestResponse response) {
                try { ProjectDatabase.getInstance().saveRequest(response); } catch (Exception ignored) {}
                SwingUtilities.invokeLater(() -> updateHistoryItem(response));
                return response;
            }
        });
    }

    static String preview(HttpRequestResponse item) {
        byte[] bytes = item.getResponseBody();
        if (bytes == null || bytes.length == 0) return item.getContentLength() > 0
                ? "[Downloaded directly. " + item.getContentLength() + " bytes. Body omitted from history.]" : "";
        String type = java.util.Objects.toString(item.getMimeType(), "").toLowerCase(java.util.Locale.ROOT);
        if (type.startsWith("image/") || type.startsWith("video/") || type.startsWith("audio/")
                || type.contains("octet-stream") || type.contains("zip") || type.contains("pdf"))
            return "[Binary response, " + bytes.length + " bytes. Open the file in your browser.]";
        int n = Math.min(bytes.length, 65536);
        return new String(bytes, 0, n, StandardCharsets.UTF_8)
                + (bytes.length > n ? "\n[Preview limited to 64 KiB]" : "");
    }

    private void incrementStatusBarCount() {
        Window window = SwingUtilities.getWindowAncestor(this);
        if (window instanceof MainFrame mf) {
            StatusBar sb = mf.getStatusBar();
            if (sb != null) sb.incrementRequestCount();
        }
    }
    // Keep the displayed request stable while the EDT signals a decision.
    private final Object displaySlot = new Object();
    private HttpRequestResponse handleInterception(HttpRequestResponse request) {
        synchronized (displaySlot) {
            if (!interceptOn) return request;
            return awaitDecision(request);
        }
    }

    private HttpRequestResponse awaitDecision(HttpRequestResponse request) {
        synchronized (interceptLock) {
            if (!interceptOn) return request;
            currentInterceptedRequest = request;
            interceptActionPending = true;
            interceptActionDropped = false;
            SwingUtilities.invokeLater(() -> {
                interceptRequestEditor.setText(request.getRequestAsString());
                interceptResponseViewer.setResponse("", "", "(Waiting for forward...)");
                forwardBtn.setEnabled(true);
                dropBtn.setEnabled(true);
                Component parent = getComponent(0);
                if (parent instanceof JTabbedPane tp) tp.setSelectedIndex(0);
            });
            while (interceptActionPending) {
                try { interceptLock.wait(); } catch (InterruptedException e) {
                    interceptActionPending = false; currentInterceptedRequest = null; Thread.currentThread().interrupt(); return null;
                }
            }
            boolean dropped = interceptActionDropped;
            SwingUtilities.invokeLater(() -> {
                forwardBtn.setEnabled(false);
                dropBtn.setEnabled(false);
                if (dropped) {
                    interceptRequestEditor.setText("(Request dropped)");
                } else {
                    interceptRequestEditor.setText("(Forwarded - waiting for next request)");
                }
            });
            HttpRequestResponse result = interceptActionDropped ? null : currentInterceptedRequest;
            currentInterceptedRequest = null;
            return result;
        }
    }

    private void onForwardClicked() {
        synchronized (interceptLock) {
            if (currentInterceptedRequest != null && interceptActionPending) {
                String modifiedText = interceptRequestEditor.getText();
                if (modifiedText.equals(currentInterceptedRequest.getRequestAsString().replace("\r\n","\n"))
                        || modifiedText.equals(currentInterceptedRequest.getRequestAsString())) {
                    interceptActionPending = false;
                    interceptLock.notifyAll();
                    return;
                }
                byte[] rawBytes = modifiedText.getBytes(StandardCharsets.UTF_8);
                HttpRequestResponse newHrr = new HttpRequestResponse(rawBytes);
                newHrr.setId(currentInterceptedRequest.getId());
                newHrr.setHost(currentInterceptedRequest.getHost());
                newHrr.setPort(currentInterceptedRequest.getPort());
                newHrr.setProtocol(currentInterceptedRequest.getProtocol());
                newHrr.setUrl(currentInterceptedRequest.getUrl());
                currentInterceptedRequest = newHrr;
                interceptActionPending = false;
                interceptLock.notifyAll();
            }
        }
    }

    private void onDropClicked() {
        synchronized (interceptLock) {
            if (currentInterceptedRequest != null && interceptActionPending) {
                interceptActionDropped = true;
                interceptActionPending = false;
                interceptLock.notifyAll();
            }
        }
    }

    private void addHistoryItem(HttpRequestResponse hrr) {
        historyList.add(hrr);
        historyModel.addRow(new Object[]{
                hrr.getId(), hrr.getMethod(), hrr.getHost(), hrr.getUrl(),
                hrr.getStatusCode() > 0 ? hrr.getStatusCode() : "",
                hrr.getContentLength() > 0 ? hrr.getContentLength() : "0",
                hrr.getMimeType() != null ? hrr.getMimeType() : "",
                hrr.getDuration() > 0 ? hrr.getDuration() + "ms" : ""
        });
        int last = historyModel.getRowCount() - 1;
        if (last >= 0 && historyTable != null && historyTable.getSelectedRow() < 0 && historyTable.getRowCount() > 0) {
            historyTable.scrollRectToVisible(historyTable.getCellRect(historyTable.getRowCount()-1, 0, true));
        }
        if (siteMapPanel != null) { siteMapPanel.addRequest(hrr); }
        else {
            Window w = SwingUtilities.getWindowAncestor(this);
            if (w instanceof MainFrame mf) { SiteMapPanel s = mf.getSiteMapPanel(); if (s != null) s.addRequest(hrr); }
        }
    }

    private void updateHistoryItem(HttpRequestResponse hrr) {
        for (int i = 0; i < historyList.size(); i++) {
            if (historyList.get(i).getId() == hrr.getId()) {
                historyList.set(i, hrr);
                historyModel.setValueAt(hrr.getStatusCode() > 0 ? hrr.getStatusCode() : "", i, 4);
                historyModel.setValueAt(hrr.getContentLength() > 0 ? hrr.getContentLength() : "0", i, 5);
                historyModel.setValueAt(hrr.getMimeType() != null ? hrr.getMimeType() : "", i, 6);
                historyModel.setValueAt(hrr.getDuration() > 0 ? hrr.getDuration() + "ms" : "", i, 7);
                int selected = historyTable.getSelectedRow();
                if (selected >= 0 && historyTable.convertRowIndexToModel(selected) == i) showHistory(i);
                if (siteMapPanel != null) { siteMapPanel.addRequest(hrr); }
                else {
                    Window w = SwingUtilities.getWindowAncestor(this);
                    if (w instanceof MainFrame mf) { SiteMapPanel s = mf.getSiteMapPanel(); if (s != null) s.addRequest(hrr); }
                }
                break;
            }
        }
    }

    public void clearHistory() {
        try { ProjectDatabase.getInstance().clearHistory(); } catch (Exception e) { System.err.println("[ProxyPanel] clear DB: " + e.getMessage()); }
        historyList.clear();
        if (historyModel != null) historyModel.setRowCount(0);
        if (historyRequestEditor != null) historyRequestEditor.setText("");
        if (historyResponseViewer != null) historyResponseViewer.setResponse("", "", "");
        if (siteMapPanel != null) { siteMapPanel.clear(); }
        else {
            Window w = SwingUtilities.getWindowAncestor(this);
            if (w instanceof MainFrame mf) { SiteMapPanel s = mf.getSiteMapPanel(); if (s != null) s.clear(); }
        }
    }

    private void sendToRepeater(HttpRequestResponse hrr) {
        Window w = SwingUtilities.getWindowAncestor(this);
        if (w instanceof MainFrame mf) {
            RepeaterPanel rp = mf.getRepeaterPanel();
            if (rp != null) {
                String url = hrr.getUrl() != null ? hrr.getUrl() : "https://" + hrr.getHost() + "/";
                rp.sendToRepeater(url, hrr.getRequestAsString());
                mf.switchToTab(5);
            }
        }
    }

    private void copyUrlToClipboard(HttpRequestResponse hrr) {
        if (hrr.getUrl() != null)
            Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(hrr.getUrl()), null);
    }

    private void copyAsCurl(HttpRequestResponse hrr) {
        StringBuilder sb = new StringBuilder("curl -X ").append(hrr.getMethod()).append(" ");
        if (hrr.getRequestHeaders() != null) {
            for (var e : hrr.getRequestHeaders().entrySet()) {
                if (e.getKey().equalsIgnoreCase("Host")) continue;
                for (String v : e.getValue()) sb.append("-H \"").append(e.getKey()).append(": ").append(v).append("\" ");
            }
        }
        sb.append("\"").append(hrr.getUrl()).append("\"");
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(sb.toString()), null);
    }

    private JPopupMenu createHistoryContextMenu(HttpRequestResponse hrr) {
        JPopupMenu menu = new JPopupMenu();
        JMenuItem sr = new JMenuItem("Send to Repeater"); sr.addActionListener(e -> sendToRepeater(hrr)); menu.add(sr);
        JMenuItem cu = new JMenuItem("Copy URL"); cu.addActionListener(e -> copyUrlToClipboard(hrr)); menu.add(cu);
        JMenuItem cc = new JMenuItem("Copy as cURL"); cc.addActionListener(e -> copyAsCurl(hrr)); menu.add(cc);
        menu.addSeparator();
        JMenu hl = new JMenu("Highlight");
        Color[] colors = {Color.RED, Color.ORANGE, Color.YELLOW, Color.GREEN, Color.CYAN, Color.MAGENTA};
        String[] names = {"Red", "Orange", "Yellow", "Green", "Cyan", "Magenta"};
        for (int i = 0; i < colors.length; i++) {
            final Color c = colors[i]; JMenuItem ci = new JMenuItem(names[i]); ci.setForeground(c);
            ci.addActionListener(e -> hrr.setHighlight(c)); hl.add(ci);
        }
        JMenuItem clr = new JMenuItem("None"); clr.addActionListener(e -> hrr.setHighlight(null)); hl.add(clr);
        menu.add(hl);
        return menu;
    }
    // ==== TAB BUILDERS ==========================================================

    private JPanel createInterceptTab() {
        JPanel panel = new JPanel(new BorderLayout(0, 0));
        panel.setBackground(Theme.BG_DARK);

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        toolbar.setBackground(Theme.BG_PANEL);
        toolbar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER));

        JToggleButton toggle = new JToggleButton("Intercept is OFF") {
            @Override protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(isSelected() ? Theme.SUCCESS.darker() : new Color(0x3a1a1a));
                g2.fillRoundRect(0, 0, getWidth(), getHeight(), 10, 10);
                g2.dispose();
                super.paintComponent(g);
            }
        };
        toggle.setFont(Theme.getBoldFont(14));
        toggle.setForeground(Theme.TEXT_PRIMARY);
        toggle.setContentAreaFilled(false);
        toggle.setFocusPainted(false);
        toggle.setBorderPainted(false);
        toggle.setOpaque(false);
        toggle.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        toggle.setBorder(BorderFactory.createEmptyBorder(10, 24, 10, 24));
        toggle.addActionListener(e -> {
            interceptOn = toggle.isSelected();
            toggle.setText(interceptOn ? "Intercept is ON" : "Intercept is OFF");
            toggle.setForeground(interceptOn ? Theme.BG_DARK : Theme.TEXT_PRIMARY);
            ProxyServer.getInstance().setInterceptEnabled(interceptOn);
            if (!interceptOn) {
                synchronized (interceptLock) {
                    interceptActionPending = false;
                    interceptLock.notifyAll();
                }
                forwardBtn.setEnabled(false);
                dropBtn.setEnabled(false);
            }
        });
        toolbar.add(toggle);
        interceptToggle = toggle;

        forwardBtn = Theme.createStyledButton("Forward");
        forwardBtn.setEnabled(false);
        forwardBtn.addActionListener(e -> onForwardClicked());
        toolbar.add(forwardBtn);

        dropBtn = Theme.createStyledButton("Drop");
        dropBtn.setForeground(Theme.ERROR);
        dropBtn.setEnabled(false);
        dropBtn.addActionListener(e -> onDropClicked());
        toolbar.add(dropBtn);

        JButton actionBtn = Theme.createStyledButton("Action \u25BE");
        actionBtn.addActionListener(e -> {
            JPopupMenu am = new JPopupMenu();
            JMenuItem sr = new JMenuItem("Send to Repeater");
            sr.addActionListener(ev -> { if (currentInterceptedRequest != null) sendToRepeater(currentInterceptedRequest); });
            am.add(sr);
            JMenuItem cu = new JMenuItem("Copy URL");
            cu.addActionListener(ev -> { if (currentInterceptedRequest != null) copyUrlToClipboard(currentInterceptedRequest); });
            am.add(cu);
            am.show(actionBtn, 0, actionBtn.getHeight());
        });
        toolbar.add(actionBtn);

        panel.add(toolbar, BorderLayout.NORTH);

        interceptRequestEditor = new RequestEditor();
        interceptResponseViewer = new ResponseViewer();
        interceptResponseViewer.setResponse("", "", "(No intercepted request)");
        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, interceptRequestEditor, interceptResponseViewer);
        split.setDividerLocation(600);
        split.setBackground(Theme.BG_DARK);
        split.setBorder(null);
        panel.add(split, BorderLayout.CENTER);
        return panel;
    }
    private JPanel createHttpHistoryTab() {
        JPanel panel = new JPanel(new BorderLayout());
        panel.setBackground(Theme.BG_DARK);

        JPanel toolbar = new JPanel(new MigLayout("insets 4 8 4 8", "[]8[grow]8[]8[]"));
        toolbar.setBackground(Theme.BG_PANEL);
        toolbar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER));

        JLabel fl = new JLabel("Filter:"); fl.setForeground(Theme.TEXT_SECONDARY); fl.setFont(Theme.getDefaultFont(12));
        toolbar.add(fl);

        filterField = new JTextField();
        filterField.setBackground(Theme.BG_DARK);
        filterField.setForeground(Theme.TEXT_PRIMARY);
        filterField.setCaretColor(Theme.HIGHLIGHT);
        filterField.setFont(Theme.getDefaultFont(12));
        filterField.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createLineBorder(Theme.BORDER), BorderFactory.createEmptyBorder(2, 6, 2, 6)));
        filterField.setToolTipText("Type to filter by host or URL");
        filterField.addKeyListener(new KeyAdapter() {
            @Override public void keyReleased(KeyEvent e) { applyFilter(filterField.getText().trim()); }
        });
        toolbar.add(filterField, "growx");

        JButton cfb = Theme.createStyledButton("Clear Filter");
        cfb.addActionListener(e -> { filterField.setText(""); applyFilter(""); });
        toolbar.add(cfb);

        JButton clrBtn = Theme.createStyledButton("Clear History");
        clrBtn.setForeground(Theme.ERROR);
        clrBtn.addActionListener(e -> {
            if (JOptionPane.showConfirmDialog(panel, "Clear all HTTP history?", "Clear", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) == JOptionPane.YES_OPTION)
                clearHistory();
        });
        toolbar.add(clrBtn);
        panel.add(toolbar, BorderLayout.NORTH);

        String[] cols = {"#", "Method", "Host", "URL", "Status", "Length", "MIME Type", "Time"};
        historyModel = new DefaultTableModel(cols, 0) {
            @Override public boolean isCellEditable(int r, int c) { return false; }
        };
        historyTable = Theme.createStyledTable(cols, new Object[0][0]);
        historyTable.setModel(historyModel);
        historyTable.getColumnModel().getColumn(0).setPreferredWidth(40);
        historyTable.getColumnModel().getColumn(1).setPreferredWidth(60);
        historyTable.getColumnModel().getColumn(2).setPreferredWidth(120);
        historyTable.getColumnModel().getColumn(3).setPreferredWidth(300);
        historyTable.getColumnModel().getColumn(4).setPreferredWidth(55);
        historyTable.getColumnModel().getColumn(5).setPreferredWidth(60);
        historyTable.getColumnModel().getColumn(6).setPreferredWidth(90);
        historyTable.getColumnModel().getColumn(7).setPreferredWidth(60);
        historyTable.setAutoResizeMode(JTable.AUTO_RESIZE_LAST_COLUMN);

        historySorter = new TableRowSorter<>(historyModel);
        historyTable.setRowSorter(historySorter);

        historyTable.addMouseListener(new MouseAdapter() {
            @Override public void mousePressed(MouseEvent e) { showPop(e); }
            @Override public void mouseReleased(MouseEvent e) { showPop(e); }
            private void showPop(MouseEvent e) {
                if (e.isPopupTrigger()) {
                    int row = historyTable.rowAtPoint(e.getPoint());
                    if (row >= 0) {
                        historyTable.setRowSelectionInterval(row, row);
                        int mr = historyTable.convertRowIndexToModel(row);
                        if (mr >= 0 && mr < historyList.size())
                            createHistoryContextMenu(historyList.get(mr)).show(historyTable, e.getX(), e.getY());
                    }
                }
            }
        });

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
        split.setBackground(Theme.BG_DARK); split.setBorder(null);
        split.setTopComponent(Theme.createStyledScrollPane(historyTable));

        historyRequestEditor = new RequestEditor();
        historyResponseViewer = new ResponseViewer();
        JSplitPane detail = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, historyRequestEditor, historyResponseViewer);
        detail.setDividerLocation(500); detail.setBackground(Theme.BG_DARK); detail.setBorder(null);
        split.setBottomComponent(detail);
        split.setDividerLocation(280);

        historyTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                int vr = historyTable.getSelectedRow();
                int row = vr >= 0 ? historyTable.convertRowIndexToModel(vr) : -1;
                if (row >= 0 && row < historyList.size()) {
                    showHistory(row);
                }
            }
        });

        panel.add(split, BorderLayout.CENTER);
        return panel;
    }

    private void showHistory(int row) {
        HttpRequestResponse hrr = historyList.get(row);
        historyRequestEditor.setText(hrr.getRequestAsString());
        String sl = (hrr.getProtocol() != null ? hrr.getProtocol() : "HTTP/1.1") + " " + hrr.getStatusCode() + " " + (hrr.getStatusReason() != null ? hrr.getStatusReason() : "");
        StringBuilder sb = new StringBuilder();
        if (hrr.getResponseHeaders() != null) {
            for (var en : hrr.getResponseHeaders().entrySet())
                for (String v : en.getValue()) sb.append(en.getKey()).append(": ").append(v).append("\r\n");
        }
        String body = ProxyPanel.preview(hrr);
        historyResponseViewer.setResponse(sl, sb.toString(), body);
    }

    public void endPause() {
        if (interceptToggle.isSelected()) interceptToggle.doClick(0);
    }

    public void filterHistory(String query) {
        if (getComponent(0) instanceof JTabbedPane tabs) tabs.setSelectedIndex(1);
        filterField.setText(query);
        applyFilter(query);
    }

    private void applyFilter(String text) {
        if (text == null || text.isEmpty()) { historySorter.setRowFilter(null); return; }
        try {
            String q = java.util.regex.Pattern.quote(text);
            historySorter.setRowFilter(RowFilter.orFilter(List.of(
                    RowFilter.regexFilter("(?i)" + q, 2), RowFilter.regexFilter("(?i)" + q, 3))));
        } catch (Exception ignored) { historySorter.setRowFilter(null); }
    }

    private JPanel createWebSocketTab() {
        return new WebSocketPanel(ProxyServer.getInstance().getWebSocketHandler());
    }
    private JPanel createOptionsTab() {
        JPanel panel = new JPanel(new MigLayout("insets 16, wrap 2, gapy 8", "[right]12[250!, grow]"));
        panel.setBackground(Theme.BG_DARK);

        panel.add(Theme.createHeaderLabel("Proxy Listener"), "span 2, gapbottom 4");
        panel.add(label("Bind Address:"));
        JTextField addrField = styledField("127.0.0.1"); addrField.setEditable(false); panel.add(addrField, "growx");

        panel.add(label("Port:"));
        int curPort = ProxyServer.getInstance().getPort();
        JTextField portField = styledField(String.valueOf(curPort > 0 ? curPort : SettingsPanel.port()));
        panel.add(portField, "growx");

        JButton applyBtn = Theme.createStyledButton("Apply & Restart Proxy");
        applyBtn.setForeground(Theme.HIGHLIGHT);
        applyBtn.addActionListener(e -> {
            try {
                int newPort = Integer.parseInt(portField.getText().trim());
                if (newPort < 1 || newPort > 65535) { JOptionPane.showMessageDialog(this, "Port must be 1-65535", "Error", JOptionPane.ERROR_MESSAGE); return; }
                Window w = SwingUtilities.getWindowAncestor(this);
                if (w instanceof MainFrame mf) { mf.restartProxyServer(newPort); }
            } catch (NumberFormatException ex) { JOptionPane.showMessageDialog(this, "Invalid port", "Error", JOptionPane.ERROR_MESSAGE); }
        });
        panel.add(applyBtn, "span 2, growx");

        panel.add(new JSeparator() {{ setForeground(Theme.BORDER); }}, "span 2, growx, gaptop 8, gapbottom 8");
        panel.add(Theme.createHeaderLabel("TLS Settings"), "span 2, gapbottom 4");

        panel.add(label("Certificate settings apply to this IronSuite profile."), "span 2");
        JButton exportCA = Theme.createStyledButton("Export CA Certificate");
        JButton regenCA = Theme.createStyledButton("Regenerate CA Certificate");
        exportCA.addActionListener(e -> {
            JFileChooser ch = new JFileChooser(); ch.setDialogTitle("Export CA Certificate");
            ch.setSelectedFile(new java.io.File("ironsuite-ca.crt"));
            if (ch.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
                java.io.File file = ch.getSelectedFile();
                try {
                    SSLContextManager sm = SSLContextManager.getInstance();
                    if (file.getName().endsWith(".pem") || file.getName().endsWith(".txt")) { sm.exportCACertificate(file); }
                    else { try (java.io.FileOutputStream fos = new java.io.FileOutputStream(file)) { fos.write(sm.getCACertificate().getEncoded()); } }
                    JOptionPane.showMessageDialog(this, "Exported to:\n" + file.getAbsolutePath(), "Exported", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) { JOptionPane.showMessageDialog(this, "Failed: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE); }
            }
        });
        regenCA.addActionListener(e -> {
            if (JOptionPane.showConfirmDialog(this, "Regenerate CA? Previously installed certs will be invalidated.", "Regenerate", JOptionPane.YES_NO_OPTION, JOptionPane.WARNING_MESSAGE) == JOptionPane.YES_OPTION) {
                try { SSLContextManager.getInstance().generateCACertificate();
                    JOptionPane.showMessageDialog(this, "CA regenerated!", "Success", JOptionPane.INFORMATION_MESSAGE);
                } catch (Exception ex) { JOptionPane.showMessageDialog(this, "Failed: " + ex.getMessage(), "Error", JOptionPane.ERROR_MESSAGE); }
            }
        });
        panel.add(exportCA, "span 2, split 2, growx"); panel.add(regenCA, "growx");

        panel.add(new JSeparator() {{ setForeground(Theme.BORDER); }}, "span 2, growx, gaptop 8, gapbottom 8");
        panel.add(Theme.createHeaderLabel("Interception Rules"), "span 2, gapbottom 4");

        panel.add(label("Use the Intercept tab to pause or resume requests."), "span 2");
        return panel;
    }

    private static JLabel label(String t) {
        JLabel l = new JLabel(t); l.setFont(Theme.getDefaultFont(13)); l.setForeground(Theme.TEXT_SECONDARY); return l;
    }

    private static JTextField styledField(String t) {
        JTextField tf = new JTextField(t); tf.setBackground(Theme.BG_PANEL); tf.setForeground(Theme.TEXT_PRIMARY);
        tf.setCaretColor(Theme.HIGHLIGHT); tf.setFont(Theme.getDefaultFont(13));
        tf.setBorder(BorderFactory.createCompoundBorder(BorderFactory.createLineBorder(Theme.BORDER), BorderFactory.createEmptyBorder(4, 8, 4, 8)));
        return tf;
    }
}

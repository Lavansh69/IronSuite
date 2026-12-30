package com.ironsuite.ui;

import com.ironsuite.IronSuiteApp;
import com.ironsuite.ui.components.StatusBar;
import com.ironsuite.ui.panels.*;
import com.ironsuite.extensions.ExtensionService;
import com.ironsuite.core.api.ApiTestingPanel;

import javax.swing.*;
import java.awt.*;
import java.awt.event.*;

/**
 * Main application window containing the primary tabbed interface,
 * menu bar, and status bar for IronSuite.
 */
public class MainFrame extends JFrame {

    private JTabbedPane mainTabs;
    private StatusBar statusBar;

    // Tab panels
    private DashboardPanel dashboardPanel;
    private ProxyPanel proxyPanel;
    private SiteMapPanel siteMapPanel;
    private ScannerPanel scannerPanel;
    private IntruderPanel intruderPanel;
    private RepeaterPanel repeaterPanel;
    private DecoderPanel decoderPanel;
    private ComparerPanel comparerPanel;
    private CrawlerPanel crawlerPanel;
    private ExtenderPanel extenderPanel;

    /** The repeating timer that polls live metrics into the Dashboard; stopped when the window closes. */
    private javax.swing.Timer dashboardTimer;

    public MainFrame() {
        super(IronSuiteApp.APP_TITLE);
        initializeFrame();
        createMenuBar();
        createMainContent();
        createStatusBar();
        // Network services start in start(), not here: construction must stay free of side effects
        // so the window can be built in a test without binding a port.
    }

    /**
     * Starts the background services — the MITM proxy and the Dashboard refresh poll. Construction
     * only builds components; this is what makes the window usable, so the application calls it once
     * the frame exists and its panels have had persistence attached.
     */
    public void start() {
        startProxyServer(SettingsPanel.port());
        startDashboardRefresh();
    }

    /**
     * Poll live metrics into the Dashboard every couple of seconds. Runs entirely on the EDT via
     * {@link javax.swing.Timer}, so the counters it reads (proxy history, scanner issues) are read
     * under the same single-threaded discipline that writes them. The timer is stopped when the
     * window closes so a disposed frame stops polling.
     */
    private void startDashboardRefresh() {
        dashboardTimer = new javax.swing.Timer(2000, e -> refreshDashboard());
        dashboardTimer.setRepeats(true);
        dashboardTimer.setCoalesce(true);
        dashboardTimer.start();
        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosed(WindowEvent e) {
                if (dashboardTimer != null) dashboardTimer.stop();
            }
        });
    }

    private void refreshDashboard() {
        if (dashboardPanel == null) return;
        int requests = proxyPanel != null ? proxyPanel.getHistoryCount() : 0;
        dashboardPanel.updateRequestCount(requests);
        dashboardPanel.updateInScopeCount(proxyPanel != null ? proxyPanel.countInScope() : 0);
        dashboardPanel.updateIssueCount(scannerPanel != null ? scannerPanel.getIssueCount() : 0);
    }

    private void initializeFrame() {
        setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
        setSize(1400, 900);
        setMinimumSize(new Dimension(1100, 700));
        setLocationRelativeTo(null);
        getContentPane().setBackground(Theme.BG_PRIMARY);
        setLayout(new BorderLayout(0, 0));

        // Window icon — create a simple shield icon programmatically
        var icon = MainFrame.class.getResource("/IronSuite.png");
        if (icon == null) {
            setIconImage(createAppIcon());
        } else {
            Image logo = new ImageIcon(icon).getImage();
            setIconImages(java.util.stream.IntStream.of(16, 24, 32, 48, 64, 128, 256)
                    .mapToObj(size -> logo.getScaledInstance(size, size, Image.SCALE_SMOOTH))
                    .toList());
        }

        // Confirm exit
        addWindowListener(new WindowAdapter() {
            @Override
            public void windowClosing(WindowEvent e) {
                if (!SettingsPanel.confirmExit()) { dispose(); System.exit(0); return; }
                int choice = JOptionPane.showConfirmDialog(
                        MainFrame.this,
                        "Are you sure you want to exit IronSuite?",
                        "Confirm Exit",
                        JOptionPane.YES_NO_OPTION,
                        JOptionPane.QUESTION_MESSAGE
                );
                if (choice == JOptionPane.YES_OPTION) {
                    dispose();
                    System.exit(0);
                }
            }
        });
        setDefaultCloseOperation(JFrame.DO_NOTHING_ON_CLOSE);
    }

    private Image createAppIcon() {
        int size = 64;
        java.awt.image.BufferedImage img = new java.awt.image.BufferedImage(size, size,
                java.awt.image.BufferedImage.TYPE_INT_ARGB);
        Graphics2D g2d = img.createGraphics();
        g2d.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);

        // Shield shape
        int[] xPoints = {32, 6, 6, 16, 32, 48, 58, 58};
        int[] yPoints = {4, 14, 38, 52, 60, 52, 38, 14};
        g2d.setColor(new Color(0x0f, 0x34, 0x60));
        g2d.fillPolygon(xPoints, yPoints, 8);
        g2d.setColor(Theme.ACCENT_CYAN);
        g2d.setStroke(new BasicStroke(2.5f));
        g2d.drawPolygon(xPoints, yPoints, 8);

        // "I" letter inside shield
        g2d.setFont(new Font("Segoe UI", Font.BOLD, 28));
        g2d.setColor(Theme.ACCENT_CYAN);
        FontMetrics fm = g2d.getFontMetrics();
        g2d.drawString("I", (size - fm.stringWidth("I")) / 2, 42);

        g2d.dispose();
        return img;
    }

    private void createMenuBar() {
        JMenuBar menuBar = new JMenuBar();
        menuBar.setBackground(Theme.BG_SECONDARY);
        menuBar.setBorder(BorderFactory.createMatteBorder(0, 0, 1, 0, Theme.BORDER_COLOR));

        // ── File Menu ──
        JMenu fileMenu = new JMenu("File");
        fileMenu.setMnemonic(KeyEvent.VK_F);

        JMenuItem newProject = new JMenuItem("New Project");
        newProject.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_N, InputEvent.CTRL_DOWN_MASK));
        newProject.addActionListener(e -> onNewProject());

        JMenuItem openProject = new JMenuItem("Open Project...");
        openProject.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_O, InputEvent.CTRL_DOWN_MASK));
        openProject.addActionListener(e -> onOpenProject());

        JMenuItem saveProject = new JMenuItem("Save Project");
        saveProject.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_S, InputEvent.CTRL_DOWN_MASK));
        saveProject.addActionListener(e -> onSaveProject());

        JMenuItem saveAs = new JMenuItem("Save Project As...");
        saveAs.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_S,
                InputEvent.CTRL_DOWN_MASK | InputEvent.SHIFT_DOWN_MASK));
        saveAs.addActionListener(e -> selectProject("Save As"));

        JMenuItem exit = new JMenuItem("Exit");
        exit.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_Q, InputEvent.CTRL_DOWN_MASK));
        exit.addActionListener(e -> dispatchEvent(new WindowEvent(this, WindowEvent.WINDOW_CLOSING)));

        fileMenu.add(newProject);
        fileMenu.add(openProject);
        fileMenu.addSeparator();
        fileMenu.add(saveProject);
        fileMenu.add(saveAs);
        fileMenu.addSeparator();
        fileMenu.add(exit);

        // ── Proxy Menu ──
        JMenu proxyMenu = new JMenu("Proxy");
        proxyMenu.setMnemonic(KeyEvent.VK_P);

        JMenuItem startProxy = new JMenuItem("Start Proxy");
        startProxy.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_F5, 0));
        startProxy.addActionListener(e -> startProxyServer(SettingsPanel.port()));

        JMenuItem stopProxy = new JMenuItem("Stop Proxy");
        stopProxy.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_F6, 0));
        stopProxy.addActionListener(e -> stopProxyServer());

        JMenuItem proxySettings = new JMenuItem("Listener Settings...");
        proxySettings.addActionListener(e -> showProxySettings());

        proxyMenu.add(startProxy);
        proxyMenu.add(stopProxy);
        proxyMenu.addSeparator();
        proxyMenu.add(proxySettings);

        // ── Scope Menu ──
        JMenu scopeMenu = new JMenu("Scope");
        scopeMenu.setMnemonic(KeyEvent.VK_S);

        JMenuItem editScope = new JMenuItem("Edit Scope Rules...");
        editScope.addActionListener(e -> showScopeEditor());

        JMenuItem clearScope = new JMenuItem("Clear All Scope Rules");
        clearScope.addActionListener(e -> {
            int choice = JOptionPane.showConfirmDialog(this,
                    "Clear all scope rules?", "Confirm", JOptionPane.YES_NO_OPTION);
            if (choice == JOptionPane.YES_OPTION) {
                com.ironsuite.core.ScopeManager.getInstance().clearRules();
                for (Component c : mainTabs.getComponents()) if (c instanceof ScopePanel scope) scope.refreshTables();
                statusBar.setActivity("Scope rules cleared");
            }
        });

        scopeMenu.add(editScope);
        scopeMenu.add(clearScope);

        // ── Tools Menu ──
        JMenu toolsMenu = new JMenu("Tools");
        toolsMenu.setMnemonic(KeyEvent.VK_T);

        JMenuItem searchAll = new JMenuItem("Filter HTTP History...");
        searchAll.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_F,
                InputEvent.CTRL_DOWN_MASK | InputEvent.SHIFT_DOWN_MASK));
        searchAll.addActionListener(e -> { String query = JOptionPane.showInputDialog(this, "Filter history by host or URL:", "Search", JOptionPane.PLAIN_MESSAGE); if (query != null && !query.isBlank()) { switchToTab(1); proxyPanel.filterHistory(query); } });

        JMenuItem exportCert = new JMenuItem("Export CA Certificate...");
        exportCert.addActionListener(e -> onExportCACert());

        toolsMenu.add(searchAll);
        toolsMenu.addSeparator();
        toolsMenu.add(exportCert);

        // ── Help Menu ──
        JMenu helpMenu = new JMenu("Help");
        helpMenu.setMnemonic(KeyEvent.VK_H);

        JMenuItem about = new JMenuItem("About IronSuite");
        about.addActionListener(e -> showAboutDialog());

        JMenuItem shortcuts = new JMenuItem("Keyboard Shortcuts");
        shortcuts.setAccelerator(KeyStroke.getKeyStroke(KeyEvent.VK_F1, 0));
        shortcuts.addActionListener(e -> { JOptionPane.showMessageDialog(this, "Ctrl+1-0: Switch tabs\nCtrl+N: New Project\nCtrl+O: Open Project\nCtrl+S: Save Project\nF5: Start Proxy\nF6: Stop Proxy", "Keyboard Shortcuts", JOptionPane.INFORMATION_MESSAGE); });

        helpMenu.add(shortcuts);
        helpMenu.addSeparator();
        helpMenu.add(about);

        menuBar.add(fileMenu);
        menuBar.add(proxyMenu);
        menuBar.add(scopeMenu);
        menuBar.add(toolsMenu);
        menuBar.add(helpMenu);
        setJMenuBar(menuBar);
    }

    private void createMainContent() {
        mainTabs = new JTabbedPane(JTabbedPane.TOP);
        mainTabs.setBackground(Theme.BG_PRIMARY);
        mainTabs.setForeground(Theme.FG_PRIMARY);
        mainTabs.setFont(Theme.getDefaultFont().deriveFont(13f));
        mainTabs.setBorder(BorderFactory.createEmptyBorder(0, 0, 0, 0));

        // Tab definitions: label, tooltip
        String[][] tabDefs = {
                {"\u2b21 Dashboard",       "Overview and statistics"},
                {"\u21c4 Proxy",           "HTTP/HTTPS proxy interceptor"},
                {"\u25c9 Site Map",        "Hierarchical target site map"},
                {"\u26a0 Scanner",         "Vulnerability scanner"},
                {"\u2694 Intruder",        "Automated attack/fuzzer"},
                {"\u21bb Repeater",        "Manual request replay"},
                {"\ud83d\udd17 Collaborator",  "OOB interaction server"},
                {"\ud83d\udcca Sequencer",     "Token entropy analysis"},
                {"\ud83d\udd11 JWT Suite",     "JWT security testing"},
                {"\u25c6 GraphQL",         "GraphQL security testing"},
                {"\u21cb Smuggling",       "HTTP request smuggling"},
                {"\u26a1 Race Condition",  "Race condition testing"},
                {"\u26d4 WebSocket",       "WebSocket transport testing"},
                {"{ } Decoder",            "Encode/Decode utilities"},
                {"\u21d4 Comparer",        "Request/Response comparison"},
                {"\u2042 Crawler",         "Web spider/crawler"},
                {"\ud83d\udccb Organizer",     "Notes, findings, evidence"},
                {"\ud83d\udcdd Logger",        "Event log viewer"},
                {"\ud83e\udd16 AI Assistant",  "AI-powered security analysis"},
                {"\ud83d\udcc4 Reports",       "Report generation"},
                {"🛠 Engagement",    "PoC generators & tools"},
                {"🔌 API Testing",   "API specification testing"},
                {"🎯 Scope",         "Target scope management"},
                {"🔎 Param Discovery", "Hidden parameter finder"},
                {"⚙ Extender",        "Extensions and plugins"},
                {"⚙ Settings",        "Application settings"}
        };

        // Initialize panels
        dashboardPanel = new DashboardPanel();
        proxyPanel = new ProxyPanel();
        siteMapPanel = new SiteMapPanel();
        proxyPanel.setSiteMapPanel(siteMapPanel);
        scannerPanel = new ScannerPanel();
        intruderPanel = new IntruderPanel();
        repeaterPanel = new RepeaterPanel();
        decoderPanel = new DecoderPanel();
        comparerPanel = new ComparerPanel();
        crawlerPanel = new CrawlerPanel();

        // The extension subsystem owns one loader for the whole process. It is created before the
        // Extender panel so that JARs dropped in the extensions directory are offered for
        // approval during startup; the panel then observes the loader it was built against.
        ExtensionService extensionService = new ExtensionService(
                scannerPanel.getEngine(),
                new com.ironsuite.core.net.IronHttpClient(),
                ExtensionService.defaultConfigDir(),
                new com.ironsuite.ui.extensions.SwingApprovalPrompt(this));
        extensionService.start();
        extenderPanel = new ExtenderPanel(extensionService);

        // The report panel reads the scanner's findings, so it needs the same engine.
        ReportPanel reportPanel = new ReportPanel();
        reportPanel.setScannerEngine(scannerPanel.getEngine());

        JPanel[] panels = {
                dashboardPanel, proxyPanel, siteMapPanel, scannerPanel,
                intruderPanel, repeaterPanel,
                new CollaboratorPanel(), new SequencerPanel(), new JwtPanel(),
                new GraphQLPanel(), new SmugglingPanel(), new RaceConditionPanel(),
                new WebSocketPanel(),
                decoderPanel, comparerPanel, crawlerPanel,
                new OrganizerPanel(), new LoggerPanel(), new AIAssistantPanel(),
                reportPanel, new EngagementToolsPanel(),
                new ApiTestingPanel(), new ScopePanel(), new ParamDiscoveryPanel(), extenderPanel,
                new SettingsPanel()
        };

        for (int i = 0; i < panels.length; i++) {
            tabDefs[i][0] = tabDefs[i][0].replaceFirst("^[^A-Za-z0-9]+", "");
            mainTabs.addTab(tabDefs[i][0], panels[i]);
            mainTabs.setToolTipTextAt(i, tabDefs[i][1]);
        }

        // Custom tab styling — bold selected tab, color coding
        mainTabs.addChangeListener(e -> {
            int selected = mainTabs.getSelectedIndex();
            statusBar.setActivity("Active: " + tabDefs[selected][0].trim());
        });

        // Keyboard shortcuts for tab switching (Ctrl+1 through Ctrl+0)
        InputMap inputMap = mainTabs.getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW);
        ActionMap actionMap = mainTabs.getActionMap();
        for (int i = 0; i < Math.min(10, panels.length); i++) {
            final int tabIndex = i;
            int key = (i < 9) ? KeyEvent.VK_1 + i : KeyEvent.VK_0;
            inputMap.put(KeyStroke.getKeyStroke(key, InputEvent.CTRL_DOWN_MASK), "switchTab" + i);
            actionMap.put("switchTab" + i, new AbstractAction() {
                @Override
                public void actionPerformed(ActionEvent e) {
                    mainTabs.setSelectedIndex(tabIndex);
                }
            });
        }

        add(mainTabs, BorderLayout.CENTER);
    }

    private void createStatusBar() {
        statusBar = new StatusBar();
        add(statusBar, BorderLayout.SOUTH);
    }

    private final java.util.concurrent.ExecutorService lifecycle =
        java.util.concurrent.Executors.newSingleThreadExecutor(r -> {
            Thread worker = new Thread(r,"Local listener");
            worker.setDaemon(true);
            return worker;
        });

    public void restartProxyServer(int port) {
        stopProxyServer();
        startProxyServer(port);
    }

    public void startProxyServer(int port) {
        // ProxyServer.start() calls Netty bind().sync() which blocks — run off EDT.
        com.ironsuite.core.ProxyServer proxy = com.ironsuite.core.ProxyServer.getInstance();
        proxy.setPassiveScanHandler(
                scannerPanel != null ? scannerPanel.getEngine()::scanPassive : null);
        lifecycle.execute(() -> {
            try {
                proxy.start(port);
                javax.swing.SwingUtilities.invokeLater(() -> {
                    statusBar.setProxyStatus(true);
                    statusBar.setActivity("Proxy server running on port " + proxy.getPort());
                    if (dashboardPanel != null) dashboardPanel.setProxyStatus(true);
                });
            } catch (Exception e) {
                javax.swing.SwingUtilities.invokeLater(() -> {
                    JOptionPane.showMessageDialog(this,
                            "Failed to start proxy server: " + e.getMessage(),
                            "Proxy Error", JOptionPane.ERROR_MESSAGE);
                    statusBar.setProxyStatus(false);
                    if (dashboardPanel != null) dashboardPanel.setProxyStatus(false);
                });
            }
        });
    }

    public void stopProxyServer() {
        if (proxyPanel != null) proxyPanel.endPause();
        // ProxyServer.stop() calls syncUninterruptibly() — run off EDT.
        lifecycle.execute(() -> {
            try {
                com.ironsuite.core.ProxyServer.getInstance().stop();
                javax.swing.SwingUtilities.invokeLater(() -> {
                    statusBar.setProxyStatus(false);
                    if (dashboardPanel != null) dashboardPanel.setProxyStatus(false);
                    statusBar.setActivity("Proxy server stopped");
                });
            } catch (Exception e) {
                javax.swing.SwingUtilities.invokeLater(() -> {
                    JOptionPane.showMessageDialog(this,
                            "Failed to stop proxy server: " + e.getMessage(),
                            "Proxy Error", JOptionPane.ERROR_MESSAGE);
                });
            }
        });
    }

    // ── Menu Action Handlers ──

    private void onNewProject() { selectProject("New"); }
    private void onOpenProject() { selectProject("Open"); }

    private void onSaveProject() {
        var db = com.ironsuite.core.ProjectDatabase.getInstance();
        try {
            db.checkpoint();
            statusBar.setActivity("Saved: " + db.currentFile());
        } catch (Exception ex) { projectError(ex); }
    }

    private void projectError(Exception ex) {
        JOptionPane.showMessageDialog(this,ex.getMessage(),"Project error",JOptionPane.ERROR_MESSAGE);
    }

    private void selectProject(String action) {
        var db = com.ironsuite.core.ProjectDatabase.getInstance();
        JFileChooser chooser = new JFileChooser(new java.io.File(db.currentFile()).getParentFile());
        chooser.setDialogTitle(action + " IronSuite project");
        chooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("IronSuite (*.irondb)","irondb"));
        boolean open = action.equals("Open");
        boolean copy = action.equals("Save As");
        if ((open ? chooser.showOpenDialog(this) : chooser.showSaveDialog(this)) != JFileChooser.APPROVE_OPTION) return;
        var selected = chooser.getSelectedFile().toPath().toAbsolutePath();
        if (!open && !selected.toString().toLowerCase(java.util.Locale.ROOT).endsWith(".irondb"))
            selected = java.nio.file.Path.of(selected + ".irondb");
        final var file = selected;
        if (!open && java.nio.file.Files.exists(file)) {
            JOptionPane.showMessageDialog(this,"Choose a new filename. Existing projects are preserved.");
            return;
        }
        if (JOptionPane.showConfirmDialog(this,"Switch to " + file +
                "? IronSuite will restart. Unsaved editor text and active connections will close.",
                action,JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) return;
        setEnabled(false);
        new SwingWorker<Void,Void>() {
            protected Void doInBackground() throws Exception {
                if (open) com.ironsuite.core.ProjectDatabase.validateProject(file);
                else if (copy) db.snapshot(file);
                else {
                    if (!java.nio.file.Files.isWritable(file.getParent()))
                        throw new java.io.IOException("Folder is not writable.");
                    java.nio.file.Files.createFile(file);
                }
                String exe = ProcessHandle.current().info().command().orElseThrow();
                var command = new java.util.ArrayList<String>();
                command.add(exe);
                // Native app-image launchers already supply the JVM options and classpath.
                if (System.getProperty("jpackage.app-path") == null) {
                    command.addAll(java.util.List.of("-Xmx2g","-Duser.home="+System.getProperty("user.home"),
                            "-cp",System.getProperty("java.class.path"),IronSuiteApp.class.getName()));
                }
                command.addAll(java.util.List.of(open || copy ? "--project" : "--new-project",
                        file.toString(),Long.toString(ProcessHandle.current().pid())));
                new ProcessBuilder(command).start();
                return null;
            }
            protected void done() {
                try { get(); dispose(); System.exit(0); }
                catch (Exception ex) { setEnabled(true); projectError(ex); }
            }
        }.execute();
    }

    private void onExportCACert() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export CA Certificate");
        chooser.setSelectedFile(new java.io.File("ironsuite-ca.crt"));
        if (chooser.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            java.io.File file = chooser.getSelectedFile();
            try {
                com.ironsuite.core.SSLContextManager sslMgr = com.ironsuite.core.SSLContextManager.getInstance();
                if (file.getName().endsWith(".pem") || file.getName().endsWith(".txt")) {
                    sslMgr.exportCACertificate(file);
                } else {
                    java.security.cert.X509Certificate cert = sslMgr.getCACertificate();
                    try (java.io.FileOutputStream fos = new java.io.FileOutputStream(file)) {
                        fos.write(cert.getEncoded());
                    }
                }
                JOptionPane.showMessageDialog(this,
                        "CA Certificate exported to:\n" + file.getAbsolutePath() +
                                "\n\nInstall this certificate in your browser's trusted\n" +
                                "root certificate store to intercept HTTPS traffic.",
                        "Certificate Exported", JOptionPane.INFORMATION_MESSAGE);
            } catch (Exception ex) {
                JOptionPane.showMessageDialog(this,
                        "Failed to export CA Certificate: " + ex.getMessage(),
                        "Error", JOptionPane.ERROR_MESSAGE);
            }
        }
    }

    private void showProxySettings() { switchToTab(mainTabs.getTabCount()-1); }
    private void showScopeEditor() {
        for (int i=0;i<mainTabs.getTabCount();i++)
            if (mainTabs.getComponentAt(i) instanceof ScopePanel) switchToTab(i);
    }

    private void showAboutDialog() {
        JPanel aboutPanel = new JPanel(new BorderLayout(15, 15));
        aboutPanel.setBorder(BorderFactory.createEmptyBorder(20, 20, 20, 20));

        JLabel title = new JLabel("<html><div style='text-align:center'>" +
                "<b style='font-size:18px;color:#00d2ff'>IronSuite</b><br>" +
                "<span style='font-size:11px;color:#94a3b8'>Web Security Testing Platform</span><br><br>" +
                "<span style='font-size:10px;color:#64748b'>Version " + IronSuiteApp.APP_VERSION + "</span><br>" +
                "<span style='font-size:10px;color:#64748b'>Java " + System.getProperty("java.version") + "</span><br><br>" +
                "<span style='font-size:10px;color:#94a3b8'>" +
                "A professional-grade web application security<br>" +
                "testing platform built with Java Swing and Netty.</span><br><br>" +
                "<span style='font-size:9px;color:#475569'>\u00a9 2024-2026 IronSuite Project</span>" +
                "</div></html>");
        title.setHorizontalAlignment(SwingConstants.CENTER);

        aboutPanel.add(title, BorderLayout.CENTER);
        JOptionPane.showMessageDialog(this, aboutPanel, "About IronSuite",
                JOptionPane.PLAIN_MESSAGE);
    }

    /**
     * Provides access to the status bar for child components.
     */
    public StatusBar getStatusBar() {
        return statusBar;
    }

    public SiteMapPanel getSiteMapPanel() {
        return siteMapPanel;
    }

    public ProxyPanel getProxyPanel() {
        return proxyPanel;
    }

    public RepeaterPanel getRepeaterPanel() {
        return repeaterPanel;
    }

    /**
     * The scanner panel. Exposed so the app can attach project persistence to its engine after the
     * panel has registered its listener — that ordering is what makes stored issues replay into the
     * issues table on startup.
     */
    public ScannerPanel getScannerPanel() {
        return scannerPanel;
    }

    /**
     * Switches to a specific tab by index.
     */
    public void switchToTab(int index) {
        if (index >= 0 && index < mainTabs.getTabCount()) {
            mainTabs.setSelectedIndex(index);
        }
    }
}

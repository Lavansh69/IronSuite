package com.ironsuite.ui.panels;

import com.ironsuite.extensions.ExtensionLoader;
import com.ironsuite.extensions.ExtensionOutputLog;
import com.ironsuite.extensions.ExtensionService;
import com.ironsuite.extensions.OperatorApprovalTrustPolicy;
import com.ironsuite.ui.Theme;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import javax.swing.tree.DefaultMutableTreeNode;
import java.awt.*;
import java.io.File;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Extension management panel.
 * <p>
 * Everything here is driven by the live {@link ExtensionService} the panel is constructed with:
 * the table lists really-loaded extensions, the Details tab describes the selected one, and the
 * Output tab shows real lifecycle and extension log lines. Loading a JAR goes through the
 * operator-approval workflow; nothing is ever presented as loaded that was not actually loaded.
 */
public class ExtenderPanel extends JPanel {

    private static final String[] COLUMNS = {"Name", "Status", "Version", "Fingerprint"};
    private static final int NAME = 0, STATUS = 1, VERSION = 2, FINGERPRINT = 3;

    private final ExtensionService service;
    private DefaultTableModel tableModel;
    private JTable extTable;

    // Details tab
    private final JLabel detailName = new JLabel("No extension selected");
    private final JLabel detailVersion = new JLabel("—");
    private final JLabel detailAuthor = new JLabel("—");
    private final JLabel detailStatus = new JLabel("—");
    private final JLabel detailSource = new JLabel("—");
    private final JLabel detailSha = new JLabel("—");
    private final JTextArea detailDescription = Theme.createTextArea();
    private final JTextArea detailError = Theme.createTextArea();

    // Output tab
    private final JTextArea outputArea = Theme.createTextArea();
    private final ExtensionOutputLog outputLog;

    public ExtenderPanel(ExtensionService service) {
        this.service = service;
        this.outputLog = service != null ? service.getOutputLog() : new ExtensionOutputLog();

        setLayout(new BorderLayout());
        setBackground(Theme.BG_DARK);

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        split.setDividerLocation(380);
        split.setBackground(Theme.BG_DARK);
        split.setBorder(null);

        split.setLeftComponent(buildExtensionsPanel());
        split.setRightComponent(buildDetailTabs());

        add(split, BorderLayout.CENTER);

        // Reflect lifecycle changes that happen outside this panel (e.g. startup directory load)
        // as well as the ones it triggers itself.
        if (service != null) {
            service.getLoader().addListener(new ExtensionLoader.ExtensionLoadListener() {
                @Override public void onExtensionLoaded(ExtensionLoader.LoadedExtension ext) { refreshOnEdt(); }
                @Override public void onExtensionUnloaded(ExtensionLoader.LoadedExtension ext) { refreshOnEdt(); }
                @Override public void onExtensionError(String filename, String error) { refreshOnEdt(); }
            });
            outputLog.addListener(this::appendOutput);
            appendInitialOutput();
            refreshOnEdt();
        }
    }

    private JPanel buildExtensionsPanel() {
        JPanel leftPanel = new JPanel(new BorderLayout(0, 8));
        leftPanel.setBackground(Theme.BG_DARK);
        leftPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 4));

        leftPanel.add(Theme.createHeaderLabel("⚙  Extensions"), BorderLayout.NORTH);

        tableModel = new DefaultTableModel(new Object[0][], COLUMNS) {
            @Override public boolean isCellEditable(int row, int col) { return false; }
        };
        extTable = Theme.createStyledTable(COLUMNS, new Object[0][]);
        extTable.setModel(tableModel);
        extTable.getColumnModel().getColumn(NAME).setPreferredWidth(170);
        extTable.getColumnModel().getColumn(STATUS).setPreferredWidth(80);
        extTable.getColumnModel().getColumn(VERSION).setPreferredWidth(60);
        extTable.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);

        // Status colour renderer: green when the extension actually initialised.
        extTable.getColumnModel().getColumn(STATUS).setCellRenderer(
                (table, value, isSelected, hasFocus, row, column) -> {
                    JLabel lbl = new JLabel(value != null ? value.toString() : "");
                    lbl.setOpaque(true);
                    lbl.setFont(Theme.getBoldFont(12));
                    lbl.setHorizontalAlignment(SwingConstants.CENTER);
                    lbl.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
                    if (isSelected) {
                        lbl.setBackground(Theme.HIGHLIGHT);
                        lbl.setForeground(Theme.BG_DARK);
                    } else {
                        lbl.setBackground(row % 2 == 0 ? Theme.BG_DARK : Theme.TABLE_ALT);
                        lbl.setForeground("Active".equals(value) ? Theme.SUCCESS
                                : "Failed".equals(value) ? Theme.ERROR : Theme.TEXT_SECONDARY);
                    }
                    return lbl;
                }
        );

        extTable.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) showDetails(selectedExtension());
        });

        leftPanel.add(Theme.createStyledScrollPane(extTable), BorderLayout.CENTER);

        JPanel btnPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        btnPanel.setOpaque(false);

        JButton loadBtn = Theme.createStyledButton("Load JAR…");
        loadBtn.setToolTipText("Choose an extension JAR; you will be asked to approve it");
        loadBtn.addActionListener(e -> chooseAndLoad());
        btnPanel.add(loadBtn);

        JButton unloadBtn = Theme.createStyledButton("Unload");
        unloadBtn.addActionListener(e -> actOnSelected("Unload", service::unloadExtension));
        btnPanel.add(unloadBtn);

        JButton reloadBtn = Theme.createStyledButton("Reload");
        reloadBtn.setToolTipText("Unload and load again from the same JAR (re-approval required if the bytes changed)");
        reloadBtn.addActionListener(e -> actOnSelected("Reload", service::reloadExtension));
        btnPanel.add(reloadBtn);

        JButton openDirBtn = Theme.createStyledButton("Open Folder");
        openDirBtn.setToolTipText("Extensions placed here are offered for approval at startup");
        openDirBtn.addActionListener(e -> openExtensionsFolder());
        btnPanel.add(openDirBtn);

        leftPanel.add(btnPanel, BorderLayout.SOUTH);
        return leftPanel;
    }

    // ── Table state ──────────────────────────────────────────────────────

    private ExtensionLoader.LoadedExtension selectedExtension() {
        int row = extTable.getSelectedRow();
        if (row < 0 || service == null) return null;
        // The table row order matches getExtensions() as it stood at the last refresh, but the
        // loader may have changed since; re-resolve by fingerprint rather than trusting the index.
        String fingerprint = (String) tableModel.getValueAt(row, FINGERPRINT);
        for (ExtensionLoader.LoadedExtension ext : service.getLoader().getExtensions()) {
            if (shortSha(ext).equals(fingerprint)) return ext;
        }
        return null;
    }

    private void refreshOnEdt() {
        SwingUtilities.invokeLater(this::refreshTable);
    }

    /** Rebuilds the table from the loader's real state. Runs on the EDT. */
    private void refreshTable() {
        tableModel.setRowCount(0);
        if (service == null) return;
        for (ExtensionLoader.LoadedExtension ext : service.getLoader().getExtensions()) {
            tableModel.addRow(new Object[]{
                    ext.getName(),
                    ext.isActive() ? "Active" : (ext.getErrorMessage() != null ? "Failed" : "Loaded"),
                    ext.getVersion(),
                    shortSha(ext)
            });
        }
        showDetails(selectedExtension());
    }

    private static String shortSha(ExtensionLoader.LoadedExtension ext) {
        String sha = ext.getSha256();
        return sha != null && sha.length() > 12 ? sha.substring(0, 12) : (sha != null ? sha : "?");
    }

    // ── Actions ──────────────────────────────────────────────────────────

    private void chooseAndLoad() {
        if (service == null) return;
        JFileChooser chooser = new JFileChooser(service.getExtensionsDir().toFile());
        chooser.setDialogTitle("Load Extension");
        chooser.setFileFilter(new javax.swing.filechooser.FileNameExtensionFilter("Extension JAR", "jar"));
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) return;
        File jar = chooser.getSelectedFile();
        runOffEdt("Load extension", () -> service.loadExtension(jar));
    }

    private void actOnSelected(String name,
                               java.util.function.Function<ExtensionLoader.LoadedExtension, Object> action) {
        ExtensionLoader.LoadedExtension ext = selectedExtension();
        if (ext == null) {
            JOptionPane.showMessageDialog(this, "Select an extension first.", name,
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        runOffEdt(name, () -> action.apply(ext));
    }

    /**
     * Runs extension work off the EDT: hashing and classloading take unbounded time, but the
     * approval dialog is marshalled back onto the EDT by the Swing prompt.
     */
    private void runOffEdt(String name, Runnable work) {
        Thread worker = new Thread(() -> {
            try {
                work.run();
            } catch (Exception e) {
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(this,
                        name + " failed: " + e.getMessage(), name, JOptionPane.ERROR_MESSAGE));
            }
        }, "IronSuite-ExtensionWorker");
        worker.setDaemon(true);
        worker.start();
    }

    private void openExtensionsFolder() {
        if (service == null) return;
        try {
            File dir = service.getExtensionsDir().toFile();
            if (!dir.isDirectory() && !dir.mkdirs()) {
                throw new IllegalStateException("could not create " + dir);
            }
            Desktop.getDesktop().open(dir);
        } catch (Exception e) {
            JOptionPane.showMessageDialog(this,
                    "Could not open the extensions folder: " + e.getMessage(),
                    "Extensions Folder", JOptionPane.ERROR_MESSAGE);
        }
    }

    // ── Details tab ──────────────────────────────────────────────────────

    private void showDetails(ExtensionLoader.LoadedExtension ext) {
        if (ext == null) {
            detailName.setText("No extension selected");
            detailName.setForeground(Theme.TEXT_SECONDARY);
            setLabel(detailVersion, "—");
            setLabel(detailAuthor, "—");
            setLabel(detailStatus, "—");
            setLabel(detailSource, "—");
            setLabel(detailSha, "—");
            detailDescription.setText("Select an extension in the list, or use \"Load JAR…\" "
                    + "to load one. Extensions are only loaded after you approve their "
                    + "SHA-256 fingerprint.");
            detailError.setText("");
            return;
        }
        detailName.setText(ext.getName());
        detailName.setForeground(Theme.HIGHLIGHT);
        setLabel(detailVersion, ext.getVersion());
        setLabel(detailAuthor, ext.getAuthor());
        setLabel(detailStatus, ext.isActive() ? "Active ✓"
                : (ext.getErrorMessage() != null ? "Failed" : "Inactive"));
        setLabel(detailSource, ext.getSourceFile().getName());
        setLabel(detailSha, ext.getSha256());
        detailDescription.setText(ext.getDescription().isBlank()
                ? "(This extension provided no description.)" : ext.getDescription());
        detailError.setText(ext.getErrorMessage() != null
                ? "Initialisation error: " + ext.getErrorMessage() : "");
        detailDescription.setCaretPosition(0);
    }

    private void setLabel(JLabel label, String value) {
        label.setText(value != null ? value : "—");
    }

    // ── Output tab ───────────────────────────────────────────────────────

    private void appendInitialOutput() {
        for (ExtensionOutputLog.Line line : outputLog.getLines()) {
            appendOutput(line);
        }
    }

    /** Invoked on whatever thread logged; only the text area append is marshalled to the EDT. */
    private void appendOutput(ExtensionOutputLog.Line line) {
        SwingUtilities.invokeLater(() -> {
            outputArea.append(line.toString() + "\n");
            // Keep the newest lines in view without pinning the caret during bulk replay.
            outputArea.setCaretPosition(outputArea.getDocument().getLength());
        });
    }

    private JTabbedPane buildDetailTabs() {
        JTabbedPane detailTabs = Theme.createStyledTabbedPane();

        // ── Details ──
        JPanel detailsPanel = new JPanel(new net.miginfocom.swing.MigLayout("insets 16, wrap 1, gapy 6", "[grow]"));
        detailsPanel.setBackground(Theme.BG_DARK);

        detailName.setFont(Theme.getBoldFont(22));
        detailName.setForeground(Theme.HIGHLIGHT);
        detailsPanel.add(detailName);

        detailsPanel.add(detailRow("Version:", detailVersion));
        detailsPanel.add(detailRow("Author:", detailAuthor));
        detailsPanel.add(detailRow("Status:", detailStatus));
        detailsPanel.add(detailRow("Source:", detailSource));
        detailsPanel.add(detailRow("SHA-256:", detailSha));

        detailsPanel.add(new JSeparator() {{ setForeground(Theme.BORDER); }}, "growx, gaptop 8, gapbottom 8");

        JLabel descLabel = new JLabel("Description");
        descLabel.setFont(Theme.getBoldFont(14));
        descLabel.setForeground(Theme.TEXT_PRIMARY);
        detailsPanel.add(descLabel);

        detailDescription.setEditable(false);
        detailDescription.setFont(Theme.getMonoFont(12));
        detailDescription.setText("Select an extension in the list, or use \"Load JAR…\" to load one. "
                + "Extensions are only loaded after you approve their SHA-256 fingerprint.");
        detailsPanel.add(Theme.createStyledScrollPane(detailDescription), "growx, h 180!");

        JLabel errorLabel = new JLabel("Problems");
        errorLabel.setFont(Theme.getBoldFont(14));
        errorLabel.setForeground(Theme.ERROR);
        detailsPanel.add(errorLabel);

        detailError.setEditable(false);
        detailError.setFont(Theme.getMonoFont(12));
        detailError.setForeground(Theme.ERROR);
        detailError.setText("");
        detailsPanel.add(Theme.createStyledScrollPane(detailError), "growx, h 80!");

        detailTabs.addTab("Details", detailsPanel);

        // ── Output ──
        JPanel outputPanel = new JPanel(new BorderLayout(4, 4));
        outputPanel.setBackground(Theme.BG_DARK);
        outputPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        outputArea.setEditable(false);
        outputArea.setFont(Theme.getMonoFont(12));
        outputArea.setBackground(Theme.BG_PANEL);
        outputArea.setForeground(Theme.TEXT_SECONDARY);
        outputArea.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        outputArea.setText("");
        outputPanel.add(Theme.createStyledScrollPane(outputArea), BorderLayout.CENTER);

        JButton clearBtn = Theme.createStyledButton("Clear Output");
        clearBtn.addActionListener(e -> {
            outputArea.setText("");
            outputLog.clear();
        });
        JPanel outputBtns = new JPanel(new FlowLayout(FlowLayout.RIGHT, 4, 0));
        outputBtns.setOpaque(false);
        outputBtns.add(clearBtn);
        outputPanel.add(outputBtns, BorderLayout.SOUTH);

        detailTabs.addTab("Output", outputPanel);

        // ── API reference ──
        detailTabs.addTab("API", buildApiTab());

        return detailTabs;
    }

    private JPanel buildApiTab() {
        JPanel apiPanel = new JPanel(new BorderLayout(8, 0));
        apiPanel.setBackground(Theme.BG_DARK);
        apiPanel.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        DefaultMutableTreeNode apiRoot = new DefaultMutableTreeNode("Extension API");
        for (String iface : new String[]{
                "IExtensionApi", "IProxyListener", "IScannerCheck", "IHttpListener",
                "ISessionHandling", "IExtensionStateListener"
        }) {
            apiRoot.add(new DefaultMutableTreeNode(iface));
        }
        JTree apiTree = new JTree(apiRoot);
        apiTree.setBackground(Theme.BG_DARK);
        apiTree.setForeground(Theme.TEXT_PRIMARY);
        apiTree.setFont(Theme.getDefaultFont(13));
        apiTree.expandRow(0);
        JScrollPane treeSp = Theme.createStyledScrollPane(apiTree);
        treeSp.setPreferredSize(new Dimension(220, 0));

        JTextArea apiDetail = new JTextArea();
        apiDetail.setEditable(false);
        apiDetail.setFont(Theme.getMonoFont(12));
        apiDetail.setBackground(Theme.BG_PANEL);
        apiDetail.setForeground(Theme.TEXT_PRIMARY);
        apiDetail.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        apiDetail.setText(IExtensionApi_TEXT);

        apiTree.addTreeSelectionListener(e -> {
            Object node = e.getPath().getLastPathComponent();
            String name = node.toString();
            if (name.equals("IProxyListener")) {
                apiDetail.setText(IPROXYLISTENER_TEXT);
            } else if (name.equals("IScannerCheck")) {
                apiDetail.setText(ISCANNERCHECK_TEXT);
            }
            apiDetail.setCaretPosition(0);
        });

        JSplitPane apiSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                treeSp, Theme.createStyledScrollPane(apiDetail));
        apiSplit.setDividerLocation(220);
        apiSplit.setBackground(Theme.BG_DARK);
        apiSplit.setBorder(null);
        apiPanel.add(apiSplit, BorderLayout.CENTER);
        return apiPanel;
    }

    private static JPanel detailRow(String label, JComponent value) {
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        row.setOpaque(false);
        JLabel lbl = new JLabel(label);
        lbl.setFont(Theme.getDefaultFont(13));
        lbl.setForeground(Theme.TEXT_SECONDARY);
        row.add(lbl);
        if (value instanceof JLabel jl) {
            jl.setFont(Theme.getBoldFont(13));
            jl.setForeground(Theme.TEXT_PRIMARY);
        }
        row.add(value);
        return row;
    }

    // Reference snippets for the API tab — documentation shown verbatim, never presented as
    // live extension output.
    private static final String IExtensionApi_TEXT = """
            public interface ExtensionAPI {
                /** Metadata every extension must supply. */
                interface ExtensionInfo {
                    String getName();
                    String getAuthor();
                    String getVersion();
                    String getDescription();
                }

                /** Called once after the operator approves the JAR. */
                void initialize(ExtensionContext context);

                /** Called at unload; release threads, listeners and files. */
                void shutdown();

                ExtensionInfo getInfo();
            }
            """;

    private static final String IPROXYLISTENER_TEXT = """
            interface ProxyListener {
                /**
                 * Called before a request is forwarded.
                 * @return the request to forward, or null to drop it
                 */
                HttpRequestResponse onInterceptRequest(HttpRequestResponse request);

                /**
                 * Called before a response is returned to the client.
                 * @return the response to return, or null to drop it
                 */
                HttpRequestResponse onInterceptResponse(HttpRequestResponse response);
            }
            """;

    private static final String ISCANNERCHECK_TEXT = """
            interface ScannerCheck {
                /**
                 * Passive analysis of a captured request/response pair.
                 * No additional requests may be sent.
                 */
                List<ScannerEngine.ScanIssue> doPassiveScan(
                    HttpRequestResponse reqResp
                );

                /** Unique name shown beside the findings. */
                String getCheckName();
            }
            """;
}

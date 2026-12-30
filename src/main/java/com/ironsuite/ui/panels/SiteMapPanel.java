package com.ironsuite.ui.panels;

import com.ironsuite.ui.Theme;
import com.ironsuite.ui.components.RequestEditor;
import com.ironsuite.ui.components.ResponseViewer;

import javax.swing.*;
import javax.swing.tree.*;
import java.awt.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;

/**
 * Site Map panel with domain hierarchy tree and request/response detail.
 */
public class SiteMapPanel extends JPanel {

    private final DefaultTreeModel treeModel;
    private final DefaultMutableTreeNode rootNode;
    private final JTree tree;
    private final javax.swing.table.DefaultTableModel issues = new javax.swing.table.DefaultTableModel(
            new String[]{"Issue Type","Severity","URL"}, 0) {
        public boolean isCellEditable(int r, int c) { return false; }
    };
    
    // Store request objects by tree node for detail pane display
    private final java.util.Map<DefaultMutableTreeNode, com.ironsuite.core.HttpRequestResponse> nodeRequestMap = new java.util.concurrent.ConcurrentHashMap<>();
    
    private final RequestEditor requestEditor;
    private final ResponseViewer responseViewer;

    public SiteMapPanel() {
        setLayout(new BorderLayout());
        setBackground(Theme.BG_DARK);

        // Initialize editors first to avoid compiler issues with final fields in lambda
        requestEditor = new RequestEditor();
        responseViewer = new ResponseViewer();

        JSplitPane mainSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        mainSplit.setDividerLocation(300);
        mainSplit.setBackground(Theme.BG_DARK);
        mainSplit.setBorder(null);

        // ── LEFT: Dynamic Tree ──
        rootNode = new DefaultMutableTreeNode("Site Map");
        treeModel = new DefaultTreeModel(rootNode);
        tree = new JTree(treeModel);
        
        tree.setBackground(Theme.BG_DARK);
        tree.setForeground(Theme.TEXT_PRIMARY);
        tree.setFont(Theme.getDefaultFont(13));
        tree.setCellRenderer(new SiteMapRenderer());
        
        // Listen for selection changes on the tree
        tree.addTreeSelectionListener(e -> {
            DefaultMutableTreeNode selectedNode = (DefaultMutableTreeNode) tree.getLastSelectedPathComponent();
            issues.setRowCount(0);
            if (selectedNode != null) {
                com.ironsuite.core.HttpRequestResponse hrr = nodeRequestMap.get(selectedNode);
                if (hrr != null) {
                    var db = com.ironsuite.core.ProjectDatabase.getInstance();
                    if (db.isOpen() && hrr.getUrl() != null) {
                        for (var item : db.getScanIssuesByUrl(hrr.getUrl()))
                            issues.addRow(new Object[]{item.get("name"), item.get("severity"), item.get("url")});
                    }
                    requestEditor.setText(hrr.getRequestAsString());
                    
                    String statusLine = hrr.getProtocol() + " " + hrr.getStatusCode() + " " + (hrr.getStatusReason() != null ? hrr.getStatusReason() : "");
                    StringBuilder sb = new StringBuilder();
                    if (hrr.getResponseHeaders() != null) {
                        for (var entry : hrr.getResponseHeaders().entrySet()) {
                            for (String val : entry.getValue()) {
                                sb.append(entry.getKey()).append(": ").append(val).append("\r\n");
                            }
                        }
                    }
                    String body = ProxyPanel.preview(hrr);
                    responseViewer.setResponse(statusLine, sb.toString(), body);
                } else {
                    requestEditor.setText("");
                    responseViewer.setResponse("", "", "");
                }
            }
        });

        mainSplit.setLeftComponent(Theme.createStyledScrollPane(tree));

        // ── RIGHT: Detail ──
        JSplitPane rightSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
        rightSplit.setDividerLocation(350);
        rightSplit.setBackground(Theme.BG_DARK);
        rightSplit.setBorder(null);

        // Request / Response tabs
        JTabbedPane reqResp = Theme.createStyledTabbedPane();
        reqResp.addTab("Request", requestEditor);
        reqResp.addTab("Response", responseViewer);
        rightSplit.setTopComponent(reqResp);

        // Issues table
        JPanel issuesPanel = new JPanel(new BorderLayout());
        issuesPanel.setBackground(Theme.BG_DARK);
        issuesPanel.add(Theme.createHeaderLabel("Issues"), BorderLayout.NORTH);

        String[] cols = {"Issue Type", "Severity", "Path"};
        JTable issuesTable = Theme.createStyledTable(cols, new Object[0][3]);
        issuesTable.setModel(issues);
        // Severity colour renderer
        issuesTable.getColumnModel().getColumn(1).setCellRenderer(
                (table, value, isSelected, hasFocus, row, column) -> {
                    JLabel lbl = new JLabel(value != null ? value.toString() : "");
                    lbl.setOpaque(true);
                    lbl.setFont(Theme.getBoldFont(12));
                    lbl.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));
                    if (isSelected) {
                        lbl.setBackground(Theme.HIGHLIGHT);
                        lbl.setForeground(Theme.BG_DARK);
                    } else {
                        lbl.setBackground(row % 2 == 0 ? Theme.BG_DARK : Theme.TABLE_ALT);
                        String sev = value != null ? value.toString() : "";
                        switch (sev) {
                            case "High":   lbl.setForeground(Theme.ERROR); break;
                            case "Medium": lbl.setForeground(Theme.WARNING); break;
                            case "Low":    lbl.setForeground(new Color(0xffea00)); break;
                            default:       lbl.setForeground(Theme.HIGHLIGHT); break;
                        }
                    }
                    return lbl;
                }
        );

        issuesPanel.add(Theme.createStyledScrollPane(issuesTable), BorderLayout.CENTER);
        rightSplit.setBottomComponent(issuesPanel);

        mainSplit.setRightComponent(rightSplit);
        add(mainSplit, BorderLayout.CENTER);
    }

    /**
     * Add a captured request/response dynamically to the Site Map tree.
     */
    public void addRequest(com.ironsuite.core.HttpRequestResponse hrr) {
        if (hrr == null || hrr.getUrl() == null || hrr.getUrl().isEmpty()) return;
        SwingUtilities.invokeLater(() -> {
            try {
                String urlStr = hrr.getUrl();
                String protocolHostPort = "";
                String path = "/";

                int schemeIndex = urlStr.indexOf("://");
                if (schemeIndex != -1) {
                    int pathIndex = urlStr.indexOf("/", schemeIndex + 3);
                    if (pathIndex != -1) {
                        protocolHostPort = urlStr.substring(0, pathIndex);
                        path = urlStr.substring(pathIndex);
                    } else {
                        protocolHostPort = urlStr;
                        path = "/";
                    }
                } else {
                    protocolHostPort = "http://unknown";
                    path = urlStr.startsWith("/") ? urlStr : "/" + urlStr;
                }

                // Strip query string for hierarchy mapping
                int queryIndex = path.indexOf("?");
                if (queryIndex != -1) {
                    path = path.substring(0, queryIndex);
                }

                // 1. Find or create domain node
                DefaultMutableTreeNode domainNode = findOrCreateChild(rootNode, protocolHostPort);

                // 2. Parse path segments
                DefaultMutableTreeNode currentNode = domainNode;
                if (path.isEmpty() || path.equals("/")) {
                    DefaultMutableTreeNode rootPathNode = findOrCreateChild(domainNode, "/");
                    nodeRequestMap.put(rootPathNode, hrr);
                    currentNode = rootPathNode;
                } else {
                    String[] segments = path.split("/");
                    for (int i = 0; i < segments.length; i++) {
                        String seg = segments[i];
                        if (seg.isEmpty()) continue;
                        String name = (i == 1) ? "/" + seg : seg;
                        currentNode = findOrCreateChild(currentNode, name);
                    }
                    nodeRequestMap.put(currentNode, hrr);
                }

                // Dynamically ensure the node is visible in the tree without collapsing/resetting selection
                tree.makeVisible(new TreePath(currentNode.getPath()));
            } catch (Exception e) {
                System.err.println("[SiteMap] Failed to parse URL: " + e.getMessage());
            }
        });
    }

    private DefaultMutableTreeNode findOrCreateChild(DefaultMutableTreeNode parent, String name) {
        for (int i = 0; i < parent.getChildCount(); i++) {
            DefaultMutableTreeNode child = (DefaultMutableTreeNode) parent.getChildAt(i);
            if (child.getUserObject().equals(name)) {
                return child;
            }
        }
        DefaultMutableTreeNode newChild = new DefaultMutableTreeNode(name);
        treeModel.insertNodeInto(newChild, parent, parent.getChildCount());
        return newChild;
    }

    /**
     * Clear all nodes from the site map tree and reset the detail view.
     */
    public void clear() {
        SwingUtilities.invokeLater(() -> {
            rootNode.removeAllChildren();
            nodeRequestMap.clear();
            treeModel.reload();
            requestEditor.setText("");
            responseViewer.setResponse("", "", "");
        });
    }

    private void expandAll(JTree tree, TreePath parent) {
        TreeNode node = (TreeNode) parent.getLastPathComponent();
        if (node.getChildCount() >= 0) {
            for (java.util.Enumeration<?> e = node.children(); e.hasMoreElements(); ) {
                TreeNode n = (TreeNode) e.nextElement();
                TreePath path = parent.pathByAddingChild(n);
                expandAll(tree, path);
            }
        }
        tree.expandPath(parent);
    }

    /** Custom tree cell renderer with coloured icons. */
    private static class SiteMapRenderer extends DefaultTreeCellRenderer {
        SiteMapRenderer() {
            setBackgroundNonSelectionColor(Theme.BG_DARK);
            setBackgroundSelectionColor(Theme.HIGHLIGHT);
            setTextNonSelectionColor(Theme.TEXT_PRIMARY);
            setTextSelectionColor(Theme.BG_DARK);
            setBorderSelectionColor(Theme.HIGHLIGHT);
        }

        @Override
        public Component getTreeCellRendererComponent(JTree tree, Object value, boolean sel,
                                                      boolean expanded, boolean leaf, int row, boolean hasFocus) {
            super.getTreeCellRendererComponent(tree, value, sel, expanded, leaf, row, hasFocus);
            setFont(Theme.getDefaultFont(13));
            String text = value.toString();
            if (text.startsWith("http")) {
                // Domain node
                setText("🌐 " + text);
                setFont(Theme.getBoldFont(13));
                if (!sel) setForeground(Theme.HIGHLIGHT);
            } else if (!leaf || text.startsWith("/") && !text.contains(".")) {
                setText("📁 " + text);
            } else {
                setText("📄 " + text);
                if (!sel) setForeground(Theme.TEXT_SECONDARY);
            }
            setIcon(null); // use text-based icons
            return this;
        }
    }
}

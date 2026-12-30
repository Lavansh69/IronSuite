package com.ironsuite.ui.panels;

import com.ironsuite.core.graphql.GraphQLAnalyzer;
import com.ironsuite.core.graphql.GraphQLAnalyzer.GraphQLField;
import com.ironsuite.core.graphql.GraphQLAnalyzer.GraphQLSchema;
import com.ironsuite.core.graphql.GraphQLAnalyzer.GraphQLType;
import com.ironsuite.ui.Theme;
import org.fife.ui.rsyntaxtextarea.RSyntaxTextArea;
import org.fife.ui.rsyntaxtextarea.SyntaxConstants;

import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeModel;
import java.awt.*;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutionException;

/**
 * GraphQL Security Suite panel.
 *
 * <p>All network actions run on a background {@link SwingWorker} (never the EDT), routed through
 * the analyzer's shared HTTP client. "Introspect" parses the schema and renders it as a tree;
 * "Execute" posts the editor query; "Depth Analysis" is a local brace-depth count (EDT-safe);
 * "Fuzz All Fields" introspects, then sends a typed fuzz query per root field and classifies each
 * response into the Findings table.
 */
public class GraphQLPanel extends JPanel {

    /** Politeness cap: fuzzing every field of a large schema would hammer the target. */
    static final int MAX_FUZZ = 25;

    final JTextField urlField;
    final JButton introspectBtn, fuzzBtn, executeBtn, depthBtn;
    final RSyntaxTextArea queryArea, respArea;
    final JTree tree;
    final JTable findingsTable;
    private final DefaultTableModel findingsModel;
    private final JTabbedPane resultTabs;
    private final JLabel statusLabel;

    public GraphQLPanel() {
        setLayout(new BorderLayout(0, 4));
        setBackground(Theme.BG_DARK);

        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        top.setBackground(Theme.BG_PANEL);
        top.add(Theme.createHeaderLabel("◆ GraphQL Security"));
        top.add(label("Endpoint:"));
        urlField = new JTextField("https://example.com/graphql", 30);
        urlField.setFont(Theme.getDefaultFont(12));
        top.add(urlField);
        introspectBtn = Theme.createStyledButton("Introspect");
        introspectBtn.addActionListener(e -> introspect());
        top.add(introspectBtn);
        fuzzBtn = Theme.createStyledButton("Fuzz All Fields");
        fuzzBtn.addActionListener(e -> fuzzAll());
        top.add(fuzzBtn);
        add(top, BorderLayout.NORTH);

        JSplitPane mainSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        mainSplit.setBackground(Theme.BG_DARK);

        tree = new JTree(new DefaultMutableTreeNode("Schema (not introspected)"));
        tree.setBackground(Theme.BG_DARK);
        tree.setForeground(Theme.TEXT_PRIMARY);
        mainSplit.setLeftComponent(Theme.createStyledScrollPane(tree));

        JSplitPane rightSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT);
        rightSplit.setBackground(Theme.BG_DARK);

        queryArea = Theme.createSyntaxTextArea();
        queryArea.setText("{\n  __schema {\n    types {\n      name\n      fields { name }\n    }\n  }\n}");
        JPanel queryPanel = new JPanel(new BorderLayout());
        queryPanel.setBackground(Theme.BG_DARK);
        JPanel queryBtns = new JPanel(new FlowLayout(FlowLayout.LEFT));
        queryBtns.setBackground(Theme.BG_DARK);
        executeBtn = Theme.createStyledButton("Execute");
        executeBtn.addActionListener(e -> execute());
        depthBtn = Theme.createStyledButton("Depth Analysis");
        depthBtn.addActionListener(e -> depthAnalysis());
        queryBtns.add(executeBtn);
        queryBtns.add(depthBtn);
        queryPanel.add(queryBtns, BorderLayout.NORTH);
        queryPanel.add(Theme.createRTextScrollPane(queryArea), BorderLayout.CENTER);
        rightSplit.setTopComponent(queryPanel);

        resultTabs = Theme.createStyledTabbedPane();
        respArea = Theme.createSyntaxTextArea();
        respArea.setSyntaxEditingStyle(SyntaxConstants.SYNTAX_STYLE_JSON);
        respArea.setEditable(false);
        resultTabs.addTab("Response", Theme.createRTextScrollPane(respArea));
        String[] cols = {"Finding", "Severity", "Detail"};
        findingsModel = new DefaultTableModel(cols, 0) {
            public boolean isCellEditable(int r, int c) { return false; }
        };
        findingsTable = new JTable(findingsModel);
        findingsTable.setBackground(Theme.BG_DARK);
        findingsTable.setForeground(Theme.TEXT_PRIMARY);
        findingsTable.setSelectionBackground(Theme.HIGHLIGHT);
        resultTabs.addTab("Findings", Theme.createStyledScrollPane(findingsTable));
        rightSplit.setBottomComponent(resultTabs);
        rightSplit.setDividerLocation(300);
        mainSplit.setRightComponent(rightSplit);
        mainSplit.setDividerLocation(220);
        add(mainSplit, BorderLayout.CENTER);

        statusLabel = new JLabel("Idle. Enter a GraphQL endpoint, then Introspect or Fuzz.");
        statusLabel.setForeground(Theme.TEXT_SECONDARY);
        statusLabel.setFont(Theme.getDefaultFont(12));
        statusLabel.setBorder(BorderFactory.createEmptyBorder(2, 8, 4, 8));
        add(statusLabel, BorderLayout.SOUTH);
    }

    // ── Actions ─────────────────────────────────────────────────────────

    private void introspect() {
        GraphQLAnalyzer a = analyzerFor();
        if (a == null) return;
        setBusy(true, "Introspecting…");
        new SwingWorker<GraphQLSchema, Void>() {
            protected GraphQLSchema doInBackground() throws Exception {
                return a.introspect();
            }
            protected void done() {
                setBusy(false, null);
                try {
                    GraphQLSchema schema = get();
                    tree.setModel(new DefaultTreeModel(buildSchemaTree(schema)));
                    for (int i = 0; i < tree.getRowCount(); i++) tree.expandRow(i);
                    respArea.setText(summarize(schema));
                    respArea.setCaretPosition(0);
                    resultTabs.setSelectedIndex(0);
                    statusLabel.setText("Schema: " + schema.types().size() + " types, "
                            + schema.queryFields().size() + " query field(s), "
                            + schema.mutationFields().size() + " mutation field(s).");
                } catch (ExecutionException ex) {
                    showError("Introspection failed", ex);
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                }
            }
        }.execute();
    }

    private void execute() {
        GraphQLAnalyzer a = analyzerFor();
        if (a == null) return;
        final String query = queryArea.getText();
        setBusy(true, "Executing query…");
        new SwingWorker<String, Void>() {
            protected String doInBackground() throws Exception {
                return a.sendQuery(query);
            }
            protected void done() {
                setBusy(false, null);
                try {
                    respArea.setText(get());
                    respArea.setCaretPosition(0);
                    resultTabs.setSelectedIndex(0);
                    statusLabel.setText("Query executed.");
                } catch (ExecutionException ex) {
                    showError("Execute failed", ex);
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                }
            }
        }.execute();
    }

    private void depthAnalysis() {
        GraphQLAnalyzer a = analyzerFor();
        if (a == null) return;
        int depth = a.analyzeDepth(queryArea.getText()); // local, no network
        String verdict = depth >= 10 ? "HIGH — unbounded nesting enables depth-based DoS"
                : depth >= 5 ? "moderate" : "shallow";
        statusLabel.setText("Query nesting depth: " + depth + " (" + verdict + ").");
        JOptionPane.showMessageDialog(this,
                "Maximum query nesting depth: " + depth + "\nAssessment: " + verdict,
                "Depth Analysis", JOptionPane.INFORMATION_MESSAGE);
    }

    private void fuzzAll() {
        GraphQLAnalyzer a = analyzerFor();
        if (a == null) return;
        setBusy(true, "Fuzzing fields…");
        findingsModel.setRowCount(0);
        new SwingWorker<int[], Object[]>() {
            protected int[] doInBackground() throws Exception {
                GraphQLSchema schema = a.introspect();
                List<String[]> targets = rootFieldTargets(schema);
                int n = Math.min(targets.size(), MAX_FUZZ);
                for (int i = 0; i < n; i++) {
                    String[] t = targets.get(i);
                    String resp;
                    try {
                        resp = a.sendQuery(a.generateFuzzQuery(schema, t[0], t[1]));
                    } catch (IOException ex) {
                        resp = "error: " + ex.getMessage();
                    }
                    publish(classify(t[1], resp));
                }
                return new int[]{n, targets.size()};
            }
            protected void process(List<Object[]> rows) {
                for (Object[] r : rows) findingsModel.addRow(r);
            }
            protected void done() {
                setBusy(false, null);
                try {
                    int[] r = get();
                    resultTabs.setSelectedIndex(1);
                    statusLabel.setText("Fuzzed " + r[0] + " of " + r[1] + " root field(s)"
                            + (r[1] > MAX_FUZZ ? " (capped at " + MAX_FUZZ + ")" : "") + ".");
                } catch (ExecutionException ex) {
                    showError("Fuzz failed", ex);
                } catch (InterruptedException ex) {
                    Thread.currentThread().interrupt();
                }
            }
        }.execute();
    }

    // ── Pure seams (no network, unit-tested directly) ───────────────────

    /** Builds the schema tree: Query/Mutation root fields plus every type and its fields. */
    static DefaultMutableTreeNode buildSchemaTree(GraphQLSchema schema) {
        DefaultMutableTreeNode root = new DefaultMutableTreeNode("Schema");

        DefaultMutableTreeNode query = new DefaultMutableTreeNode(
                "Query (" + schema.queryFields().size() + ")");
        for (String f : schema.queryFields()) query.add(new DefaultMutableTreeNode(f));
        root.add(query);

        DefaultMutableTreeNode mutation = new DefaultMutableTreeNode(
                "Mutation (" + schema.mutationFields().size() + ")");
        for (String f : schema.mutationFields()) mutation.add(new DefaultMutableTreeNode(f));
        root.add(mutation);

        DefaultMutableTreeNode types = new DefaultMutableTreeNode(
                "Types (" + schema.types().size() + ")");
        for (GraphQLType t : schema.types()) {
            DefaultMutableTreeNode tn = new DefaultMutableTreeNode(t.name() + " : " + t.kind());
            if (t.fields() != null) {
                for (GraphQLField f : t.fields()) {
                    tn.add(new DefaultMutableTreeNode(
                            f.name() + " : " + f.typeName() + (f.isNonNull() ? "!" : "")));
                }
            }
            types.add(tn);
        }
        root.add(types);
        return root;
    }

    /**
     * The directly-invocable root fields as {@code {rootTypeName, fieldName}} pairs. Only Query and
     * Mutation root fields can be sent at the top level, so fuzzing is limited to those; the root
     * type names are recovered from the schema so {@link GraphQLAnalyzer#generateFuzzQuery} can fill
     * each field's real arguments with fuzz values.
     */
    static List<String[]> rootFieldTargets(GraphQLSchema schema) {
        List<String[]> out = new ArrayList<>();
        String qType = rootTypeName(schema, schema.queryFields());
        String mType = rootTypeName(schema, schema.mutationFields());
        if (qType != null) for (String f : schema.queryFields()) out.add(new String[]{qType, f});
        if (mType != null) for (String f : schema.mutationFields()) out.add(new String[]{mType, f});
        return out;
    }

    /** The type whose field-name list matches {@code fieldNames} — i.e. the Query/Mutation root. */
    static String rootTypeName(GraphQLSchema schema, List<String> fieldNames) {
        if (fieldNames == null || fieldNames.isEmpty()) return null;
        for (GraphQLType t : schema.types()) {
            if (t.fields() == null) continue;
            List<String> names = new ArrayList<>();
            for (GraphQLField f : t.fields()) names.add(f.name());
            if (names.equals(fieldNames)) return t.name();
        }
        return null;
    }

    /** Classifies a fuzz response into a Findings row {@code {field, severity, detail}}. */
    static Object[] classify(String fieldName, String resp) {
        String lower = resp == null ? "" : resp.toLowerCase(Locale.ROOT);
        if (resp != null && resp.startsWith("error:")) {
            return new Object[]{fieldName, "Info", "Request failed: " + snippet(resp)};
        }
        if (lower.contains("alert(1)") || lower.contains("or 1=1") || lower.contains("' or")) {
            return new Object[]{fieldName, "Medium",
                    "Fuzz payload reflected in response — inspect for injection/XSS."};
        }
        if (!lower.contains("\"errors\"")) {
            return new Object[]{fieldName, "Low",
                    "Executed without validation errors — field accepts fuzzed arguments."};
        }
        return new Object[]{fieldName, "Info", "Rejected with errors (expected for a hardened field)."};
    }

    private static String snippet(String s) {
        String one = s.replaceAll("\\s+", " ").trim();
        return one.length() > 120 ? one.substring(0, 120) + "…" : one;
    }

    private static String summarize(GraphQLSchema schema) {
        StringBuilder sb = new StringBuilder();
        sb.append("Introspection succeeded.\n\n");
        sb.append("Query fields (").append(schema.queryFields().size()).append("): ")
                .append(String.join(", ", schema.queryFields())).append('\n');
        sb.append("Mutation fields (").append(schema.mutationFields().size()).append("): ")
                .append(String.join(", ", schema.mutationFields())).append('\n');
        sb.append("Types (").append(schema.types().size()).append("): ");
        List<String> names = new ArrayList<>();
        for (GraphQLType t : schema.types()) names.add(t.name());
        sb.append(String.join(", ", names)).append('\n');
        return sb.toString();
    }

    // ── Helpers ─────────────────────────────────────────────────────────

    /** Builds an analyzer from the endpoint field (empty headers), or warns and returns null. */
    private GraphQLAnalyzer analyzerFor() {
        String url = urlField.getText().trim();
        try {
            return new GraphQLAnalyzer(url, Map.of());
        } catch (IllegalArgumentException ex) {
            JOptionPane.showMessageDialog(this, "Endpoint URL is required.",
                    "GraphQL", JOptionPane.WARNING_MESSAGE);
            return null;
        }
    }

    private void setBusy(boolean busy, String msg) {
        introspectBtn.setEnabled(!busy);
        fuzzBtn.setEnabled(!busy);
        executeBtn.setEnabled(!busy);
        depthBtn.setEnabled(!busy);
        if (msg != null) statusLabel.setText(msg);
    }

    private void showError(String title, ExecutionException ex) {
        Throwable c = ex.getCause();
        String m = c != null ? c.getMessage() : ex.getMessage();
        statusLabel.setText(title + ".");
        JOptionPane.showMessageDialog(this, title + ":\n" + m, "GraphQL", JOptionPane.ERROR_MESSAGE);
    }

    private JLabel label(String t) {
        JLabel l = new JLabel(t);
        l.setForeground(Theme.TEXT_SECONDARY);
        l.setFont(Theme.getDefaultFont(12));
        return l;
    }
}

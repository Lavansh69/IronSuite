package com.ironsuite.ui.panels;

import com.ironsuite.core.OrganizerStore;
import com.ironsuite.core.OrganizerStore.*;
import com.ironsuite.ui.Theme;
import javax.swing.*;
import javax.swing.table.DefaultTableModel;
import javax.swing.tree.*;
import java.awt.*;
import java.util.List;

/**
 * Organizer panel for notes, findings, and evidence management.
 * <p>
 * The tree and the findings table are views over {@link OrganizerStore}, which is the single
 * source of truth and writes every change through to the project database. Selecting a note
 * loads its content into the editor; Save pushes the edit back into the store. Nothing the panel
 * shows is generated locally, so a note created in one place is visible everywhere.
 */
public class OrganizerPanel extends JPanel {

    private static final String NOTES_NODE = "📝 Notes";
    private static final String FINDINGS_NODE = "🔍 Findings";

    private final DefaultMutableTreeNode rootNode;
    final JTree tree;
    final DefaultTreeModel treeModel;
    final JTextArea contentArea;
    final DefaultTableModel findingsModel;
    final JLabel statusLabel;
    final JButton saveButton;
    final JButton deleteButton;

    /** The note whose content is currently in the editor, or null if the editor holds nothing. */
    private Note selectedNote;

    public OrganizerPanel() {
        setLayout(new BorderLayout(0, 4));
        setBackground(Theme.BG_DARK);

        JPanel header = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        header.setBackground(Theme.BG_PANEL);
        header.add(Theme.createHeaderLabel("📋 Organizer"));
        JButton addNote = Theme.createStyledButton("+ Note");
        addNote.addActionListener(e -> addNewNote());
        header.add(addNote);
        JButton addFinding = Theme.createStyledButton("+ Finding");
        addFinding.addActionListener(e -> addNewFinding());
        header.add(addFinding);
        JButton save = Theme.createStyledButton("Save");
        save.setToolTipText("Save the note shown in the Content tab");
        save.addActionListener(e -> saveSelectedNote());
        saveButton = save;
        header.add(save);
        JButton delete = Theme.createStyledButton("Delete");
        delete.setToolTipText("Delete the selected note or finding");
        delete.addActionListener(e -> deleteSelected());
        deleteButton = delete;
        header.add(delete);
        JButton export = Theme.createStyledButton("Export JSON");
        export.addActionListener(e -> exportData());
        header.add(export);
        statusLabel = new JLabel(" ");
        statusLabel.setForeground(Theme.TEXT_SECONDARY);
        statusLabel.setFont(Theme.getDefaultFont(12));
        header.add(statusLabel);
        add(header, BorderLayout.NORTH);

        JSplitPane mainSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT);
        mainSplit.setBackground(Theme.BG_DARK);

        // Left: Tree
        rootNode = new DefaultMutableTreeNode("Workspace");
        rootNode.add(new DefaultMutableTreeNode(NOTES_NODE));
        rootNode.add(new DefaultMutableTreeNode(FINDINGS_NODE));
        treeModel = new DefaultTreeModel(rootNode);
        tree = new JTree(treeModel);
        tree.setBackground(Theme.BG_DARK);
        tree.setForeground(Theme.TEXT_PRIMARY);
        tree.setFont(Theme.getDefaultFont(13));
        tree.addTreeSelectionListener(e -> showSelected());
        mainSplit.setLeftComponent(Theme.createStyledScrollPane(tree));

        // Right: Content
        JTabbedPane tabs = Theme.createStyledTabbedPane();

        contentArea = new JTextArea();
        contentArea.setBackground(Theme.BG_DARK);
        contentArea.setForeground(Theme.TEXT_PRIMARY);
        contentArea.setFont(Theme.getDefaultFont(14));
        contentArea.setLineWrap(true);
        contentArea.setWrapStyleWord(true);
        tabs.addTab("Content", Theme.createStyledScrollPane(contentArea));

        // Findings tab
        String[] cols = {"#", "Title", "Severity", "Status", "CWE", "URL"};
        findingsModel = new DefaultTableModel(cols, 0) {
            public boolean isCellEditable(int r, int c) { return false; }
        };
        JTable findingsTable = new JTable(findingsModel);
        findingsTable.setBackground(Theme.BG_DARK);
        findingsTable.setForeground(Theme.TEXT_PRIMARY);
        findingsTable.setSelectionBackground(Theme.HIGHLIGHT);
        findingsTable.setRowHeight(24);
        tabs.addTab("Findings", Theme.createStyledScrollPane(findingsTable));

        mainSplit.setRightComponent(tabs);
        mainSplit.setDividerLocation(220);
        add(mainSplit, BorderLayout.CENTER);

        // Populate from whatever the store already holds — including rows loaded from disk.
        refreshAll();
    }

    // ──────────────────────────────── Tree views ────────────────────────────────

    private DefaultMutableTreeNode notesNode() {
        return (DefaultMutableTreeNode) rootNode.getChildAt(0);
    }

    private DefaultMutableTreeNode findingsNode() {
        return (DefaultMutableTreeNode) rootNode.getChildAt(1);
    }

    /** Rebuilds the tree and the findings table from the store. */
    private void refreshAll() {
        notesNode().removeAllChildren();
        for (Note n : OrganizerStore.getInstance().getAllNotes()) {
            notesNode().add(new NoteNode(n));
        }
        findingsNode().removeAllChildren();
        for (Finding f : OrganizerStore.getInstance().getAllFindings()) {
            findingsNode().add(new FindingNode(f));
        }
        treeModel.reload();
        refreshFindings();
    }

    private void refreshFindings() {
        findingsModel.setRowCount(0);
        for (Finding f : OrganizerStore.getInstance().getAllFindings()) {
            findingsModel.addRow(new Object[]{f.id(), f.title(), f.severity(), f.status(), f.cweId(), f.url()});
        }
    }

    /** A tree node that renders a note's title and carries the note itself. */
    private static class NoteNode extends DefaultMutableTreeNode {
        private Note note;

        NoteNode(Note note) {
            this.note = note;
        }

        @Override
        public String toString() {
            return "📝 " + note.title();
        }

        Note note() {
            return note;
        }

        void note(Note updated) {
            this.note = updated;
        }
    }

    private static class FindingNode extends DefaultMutableTreeNode {
        private Finding finding;

        FindingNode(Finding finding) {
            this.finding = finding;
        }

        @Override
        public String toString() {
            return "🔍 [" + finding.severity() + "] " + finding.title();
        }

        Finding finding() {
            return finding;
        }
    }

    // ──────────────────────────────── Actions ────────────────────────────────

    private void addNewNote() {
        String title = JOptionPane.showInputDialog(this, "Note title:", "New Note", JOptionPane.PLAIN_MESSAGE);
        if (title == null || title.trim().isEmpty()) {
            return;
        }
        Note n = OrganizerStore.getInstance().addNote(title.trim(), "", "General", List.of());
        refreshAll();
        selectNote(n);
        statusLabel.setText("Created note #" + n.id());
    }

    private void addNewFinding() {
        JTextField title = new JTextField();
        JComboBox<String> sev = new JComboBox<>(new String[]{"Critical", "High", "Medium", "Low", "Info"});
        JTextField url = new JTextField();
        Object[] msg = {"Title:", title, "Severity:", sev, "URL:", url};
        if (JOptionPane.showConfirmDialog(this, msg, "New Finding", JOptionPane.OK_CANCEL_OPTION) != JOptionPane.OK_OPTION) {
            return;
        }
        if (title.getText().trim().isEmpty()) {
            statusLabel.setText("A finding needs a title");
            return;
        }
        Finding f = OrganizerStore.getInstance().addFinding(
                title.getText().trim(), "", (String) sev.getSelectedItem(), "", 0, url.getText().trim(), "");
        refreshAll();
        selectFinding(f);
        statusLabel.setText("Created finding #" + f.id());
    }

    /** Writes the editor's content back to the store, which writes it to the project database. */
    private void saveSelectedNote() {
        if (selectedNote == null) {
            statusLabel.setText("Select a note first");
            return;
        }
        Note updated = OrganizerStore.getInstance().updateNote(
                selectedNote.id(), selectedNote.title(), contentArea.getText(),
                selectedNote.category(), selectedNote.tags());
        if (updated == null) {
            // The note was deleted from underneath the editor.
            statusLabel.setText("Note #" + selectedNote.id() + " no longer exists");
            selectedNote = null;
            return;
        }
        selectedNote = updated;
        // The node carries its own copy of the record, so it needs the update too.
        TreePath path = tree.getSelectionPath();
        if (path != null && path.getLastPathComponent() instanceof NoteNode node) {
            node.note(updated);
            treeModel.nodeChanged(node);
        }
        statusLabel.setText("Saved note #" + updated.id());
    }

    private void deleteSelected() {
        TreePath path = tree.getSelectionPath();
        if (path == null) {
            statusLabel.setText("Nothing selected");
            return;
        }
        Object node = path.getLastPathComponent();
        if (node instanceof NoteNode noteNode) {
            OrganizerStore.getInstance().deleteNote(noteNode.note().id());
            selectedNote = null;
            contentArea.setText("");
            statusLabel.setText("Deleted note");
        } else if (node instanceof FindingNode findingNode) {
            OrganizerStore.getInstance().deleteFinding(findingNode.finding().id());
            statusLabel.setText("Deleted finding");
        } else {
            statusLabel.setText("Select a note or finding to delete");
            return;
        }
        refreshAll();
    }

    private void showSelected() {
        TreePath path = tree.getSelectionPath();
        if (path == null) {
            return;
        }
        Object node = path.getLastPathComponent();
        if (node instanceof NoteNode noteNode) {
            selectedNote = noteNode.note();
            contentArea.setText(selectedNote.content());
            contentArea.setEditable(true);
            contentArea.setCaretPosition(0);
        } else if (node instanceof FindingNode findingNode) {
            selectedNote = null;
            Finding f = findingNode.finding();
            contentArea.setText(findingText(f));
            contentArea.setEditable(false);
            contentArea.setCaretPosition(0);
        }
        // Selecting a container node leaves the editor as it was; there is nothing to show.
    }

    private static String findingText(Finding f) {
        return """
                %s

                Severity: %s    Status: %s    CWE: %s    CVSS: %.1f
                URL: %s

                Description:
                %s

                Remediation:
                %s
                """.formatted(f.title(), f.severity(), f.status(), f.cweId(), f.cvssScore(),
                f.url(), f.description(), f.remediation());
    }

    private void selectNote(Note n) {
        for (int i = 0; i < notesNode().getChildCount(); i++) {
            Object child = notesNode().getChildAt(i);
            if (child instanceof NoteNode node && node.note().id() == n.id()) {
                tree.setSelectionPath(new TreePath(node.getPath()));
                return;
            }
        }
    }

    private void selectFinding(Finding f) {
        for (int i = 0; i < findingsNode().getChildCount(); i++) {
            Object child = findingsNode().getChildAt(i);
            if (child instanceof FindingNode node && node.finding().id() == f.id()) {
                tree.setSelectionPath(new TreePath(node.getPath()));
                return;
            }
        }
    }

    private void exportData() {
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new java.io.File("organizer-export.json"));
        if (fc.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            try (java.io.FileWriter w = new java.io.FileWriter(fc.getSelectedFile())) {
                w.write(OrganizerStore.getInstance().exportAsJson());
                statusLabel.setText("Exported to " + fc.getSelectedFile().getName());
            } catch (Exception ex) {
                statusLabel.setText("Export failed: " + ex.getMessage());
            }
        }
    }
}

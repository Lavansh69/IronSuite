package com.ironsuite.ui.panels;

import com.ironsuite.core.OrganizerStore;
import com.ironsuite.core.OrganizerStore.Finding;
import com.ironsuite.core.OrganizerStore.Note;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.swing.*;
import javax.swing.tree.DefaultTreeModel;
import javax.swing.tree.TreePath;
import java.lang.reflect.InvocationTargetException;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies that the Organizer panel is a real view over {@link OrganizerStore} rather than a
 * self-contained mock: the tree and findings table must reflect what the store holds, selecting a
 * note must load its stored content into the editor, Save must push the edit back into the store,
 * and Delete must remove it from the store. Nothing here touches a database — the store is used
 * without persistence, which is exactly the unit-test mode it supports.
 * <p>
 * Panel construction and every swing action run on the EDT through {@code invokeAndWait}; results
 * are captured into a holder and asserted outside the lambda so a failure is reported as an
 * assertion rather than surfacing as an {@link InvocationTargetException}.
 */
class OrganizerPanelTest {

    private Note storedNote;
    private Finding storedFinding;

    @BeforeEach
    void seedStore() {
        OrganizerStore.resetForTesting();
        OrganizerStore store = OrganizerStore.getInstance();
        storedNote = store.addNote("SQLi notes", "union select from users", "findings", List.of("sqli"));
        storedFinding = store.addFinding("Open redirect", "unvalidated Location", "High",
                "CWE-601", 7.4, "https://t.example/r", "allowlist");
    }

    @AfterEach
    void resetStore() {
        OrganizerStore.resetForTesting();
    }

    /** Runs a panel action on the EDT and hands the result back to the calling thread. */
    private static <T> T onEdt(java.util.concurrent.Callable<T> action) throws Exception {
        AtomicReference<T> result = new AtomicReference<>();
        AtomicReference<Throwable> error = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            try {
                result.set(action.call());
            } catch (Throwable t) {
                error.set(t);
            }
        });
        if (error.get() != null) {
            throw new AssertionError("panel action failed on the EDT: " + error.get(), error.get());
        }
        return result.get();
    }

    private static TreePath childPath(JTree tree, int group, int child) {
        DefaultTreeModel model = (DefaultTreeModel) tree.getModel();
        Object node = model.getChild(model.getRoot(), group);
        Object leaf = model.getChild(node, child);
        return new TreePath(model.getPathToRoot((javax.swing.tree.TreeNode) leaf));
    }

    @Test
    void actionButtonsAreWired() throws Exception {
        assertAll("every header action must have a listener behind it",
                () -> assertTrue(onEdt(() -> buttonByName(OrganizerPanel.class, "+ Note")),
                        "+ Note must be wired"),
                () -> assertTrue(onEdt(() -> buttonByName(OrganizerPanel.class, "+ Finding")),
                        "+ Finding must be wired"),
                () -> assertTrue(onEdt(() -> new OrganizerPanel().saveButton.getActionListeners().length > 0),
                        "Save must be wired"),
                () -> assertTrue(onEdt(() -> new OrganizerPanel().deleteButton.getActionListeners().length > 0),
                        "Delete must be wired"),
                () -> assertTrue(onEdt(() -> buttonByName(OrganizerPanel.class, "Export JSON")),
                        "Export JSON must be wired"));
    }

    /**
     * Finds a header button by its label. Save and Delete are exposed as fields, but the add and
     * export buttons are constructor locals, so the test walks the component tree for them.
     */
    private static boolean buttonByName(Class<OrganizerPanel> panelClass, String label) throws Exception {
        OrganizerPanel panel = new OrganizerPanel();
        return findButton(panel, label);
    }

    private static boolean findButton(java.awt.Container container, String label) {
        for (java.awt.Component c : container.getComponents()) {
            if (c instanceof JButton b && label.equals(b.getText())) {
                return b.getActionListeners().length > 0;
            }
            if (c instanceof java.awt.Container child && findButton(child, label)) {
                return true;
            }
        }
        return false;
    }

    @Test
    void theTreeAndTableReflectWhatTheStoreHolds() throws Exception {
        OrganizerPanel panel = onEdt(OrganizerPanel::new);

        // The seeded note and finding must appear without the panel having created them itself.
        Object notesGroup = onEdt(() -> panel.treeModel.getChild(panel.treeModel.getRoot(), 0));
        assertEquals(1, onEdt(() -> panel.treeModel.getChildCount(notesGroup)),
                "the Notes group mirrors the store's notes");
        assertEquals(1, onEdt(() -> panel.findingsModel.getRowCount()),
                "the findings table mirrors the store");
        assertEquals(1, onEdt(() -> panel.findingsModel.getRowCount()),
                "the findings table mirrors the store");
        assertEquals(storedFinding.severity(), onEdt(() -> panel.findingsModel.getValueAt(0, 2)));
        assertEquals(storedFinding.cweId(), onEdt(() -> panel.findingsModel.getValueAt(0, 4)));
    }

    @Test
    void selectingANoteLoadsItsStoredContentIntoTheEditor() throws Exception {
        OrganizerPanel panel = onEdt(OrganizerPanel::new);

        onEdt(() -> {
            panel.tree.setSelectionPath(childPath(panel.tree, 0, 0));
            return null;
        });

        assertEquals(storedNote.content(), onEdt(() -> panel.contentArea.getText()),
                "the editor must show the note that is stored, not a placeholder");
        assertTrue(onEdt(() -> panel.contentArea.isEditable()),
                "a selected note is editable");
    }

    @Test
    void savePushesTheEditedContentBackIntoTheStore() throws Exception {
        OrganizerPanel panel = onEdt(OrganizerPanel::new);
        onEdt(() -> {
            panel.tree.setSelectionPath(childPath(panel.tree, 0, 0));
            return null;
        });

        onEdt(() -> {
            panel.contentArea.setText("updated payload");
            panel.saveButton.doClick();
            return null;
        });

        assertEquals("updated payload",
                OrganizerStore.getInstance().getNote(storedNote.id()).content(),
                "Save must write through to the store");
        assertTrue(onEdt(() -> panel.statusLabel.getText()).contains("Saved"),
                "the status line must report the save");
    }

    @Test
    void saveWithoutAnythingSelectedReportsInsteadOfSilentlySucceeding() throws Exception {
        OrganizerPanel panel = onEdt(OrganizerPanel::new);

        onEdt(() -> {
            panel.contentArea.setText("orphaned edit");
            panel.saveButton.doClick();
            return null;
        });

        // Nothing was selected, so the store must be untouched and the user must be told.
        assertEquals(storedNote.content(),
                OrganizerStore.getInstance().getNote(storedNote.id()).content());
        assertTrue(onEdt(() -> panel.statusLabel.getText()).contains("Select"),
                "a save with no selection must not claim success");
    }

    @Test
    void deleteRemovesTheSelectedNoteFromTheStore() throws Exception {
        OrganizerPanel panel = onEdt(OrganizerPanel::new);
        onEdt(() -> {
            panel.tree.setSelectionPath(childPath(panel.tree, 0, 0));
            return null;
        });

        onEdt(() -> {
            panel.deleteButton.doClick();
            return null;
        });

        assertNull(OrganizerStore.getInstance().getNote(storedNote.id()),
                "Delete must reach the store");
        assertEquals(0, onEdt(() -> panel.treeModel.getChildCount(
                panel.treeModel.getChild(panel.treeModel.getRoot(), 0))),
                "the Notes group must be empty once its only note is deleted");
    }

    @Test
    void deleteRemovesTheSelectedFindingFromTheStore() throws Exception {
        OrganizerPanel panel = onEdt(OrganizerPanel::new);

        onEdt(() -> {
            panel.tree.setSelectionPath(childPath(panel.tree, 1, 0));
            return null;
        });

        assertEquals(storedFinding.title(), onEdt(() -> panel.contentArea.getText()).lines().findFirst().orElse(""),
                "a selected finding renders as read-only text");
        assertFalse(onEdt(() -> panel.contentArea.isEditable()));

        onEdt(() -> {
            panel.deleteButton.doClick();
            return null;
        });

        assertNull(OrganizerStore.getInstance().getFinding(storedFinding.id()));
        assertEquals(0, onEdt(() -> panel.findingsModel.getRowCount()),
                "the findings table must drop the deleted row");
    }

    @Test
    void exportProducesTheStoresContents() throws Exception {
        OrganizerPanel panel = onEdt(OrganizerPanel::new);
        String exported = OrganizerStore.getInstance().exportAsJson();

        assertNotNull(exported);
        assertTrue(exported.contains(storedNote.title()), "the export must carry the stored note");
        assertTrue(exported.contains(storedFinding.title()), "the export must carry the stored finding");
    }
}

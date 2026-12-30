package com.ironsuite.core;

import com.ironsuite.core.OrganizerStore.Finding;
import com.ironsuite.core.OrganizerStore.FindingStatus;
import com.ironsuite.core.OrganizerStore.Note;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Verifies the Organizer store's write-through persistence: every mutation reaches the database,
 * and reopening the database repopulates the store with IDs that cannot collide with rows already
 * stored. The store is a process-wide singleton, so each test resets it and opens its own database.
 */
class OrganizerStorePersistenceTest {

    @TempDir
    Path tempDir;
    private Path dbFile;
    private ProjectDatabase db;

    @BeforeEach
    void resetStore() {
        OrganizerStore.resetForTesting();
    }

    @AfterEach
    void closeDb() {
        if (db != null) {
            db.close();
            db = null;
        }
        OrganizerStore.resetForTesting();
    }

    private ProjectDatabase openProject() throws Exception {
        // Remember the file so a second open in the same test reopens the same database.
        if (dbFile == null) {
            dbFile = tempDir.resolve("org-" + System.nanoTime() + ".irondb");
            dbFile.toFile().deleteOnExit();
        }
        db = ProjectDatabase.getInstance();
        db.open(dbFile.toAbsolutePath().toString());
        return db;
    }

    @Test
    void aNoteAddedWhilePersistedSurvivesARestart() throws Exception {
        OrganizerStore store = OrganizerStore.getInstance();
        store.setPersistence(openProject());
        Note created = store.addNote("SQLi", "union select", "findings", List.of("sqli"));
        long id = created.id();
        db.close();

        // A fresh store over the same database must see the note again.
        OrganizerStore.resetForTesting();
        OrganizerStore reopened = OrganizerStore.getInstance();
        reopened.setPersistence(openProject());

        List<Note> notes = reopened.getAllNotes();
        assertEquals(1, notes.size());
        assertEquals(id, notes.get(0).id());
        assertEquals("SQLi", notes.get(0).title());
        assertEquals("union select", notes.get(0).content());
        assertEquals(List.of("sqli"), notes.get(0).tags());
    }

    @Test
    void everyMutationReachesTheDatabase() throws Exception {
        OrganizerStore store = OrganizerStore.getInstance();
        store.setPersistence(openProject());

        Note note = store.addNote("title", "v1", "general", List.of());
        store.updateNote(note.id(), "title", "v2", "general", List.of());
        Finding finding = store.addFinding("Open redirect", "desc", "High", "CWE-601", 7.4,
                "https://t.example/r", "allowlist");
        store.updateFindingStatus(finding.id(), FindingStatus.CONFIRMED);
        store.deleteNote(note.id());
        store.deleteFinding(finding.id());
        db.close();

        // Nothing the store said it saved may be absent from the file on disk.
        OrganizerStore.resetForTesting();
        OrganizerStore reopened = OrganizerStore.getInstance();
        reopened.setPersistence(openProject());
        assertTrue(reopened.getAllNotes().isEmpty(), "the deleted note must stay deleted");
        assertTrue(reopened.getAllFindings().isEmpty(), "the deleted finding must stay deleted");
    }

    @Test
    void anEditedNoteKeepsItsLatestContent() throws Exception {
        OrganizerStore store = OrganizerStore.getInstance();
        store.setPersistence(openProject());
        Note note = store.addNote("n", "first", "g", List.of());
        store.updateNote(note.id(), "n", "second", "g", List.of("tagged"));
        db.close();

        OrganizerStore.resetForTesting();
        OrganizerStore reopened = OrganizerStore.getInstance();
        reopened.setPersistence(openProject());
        Note loaded = reopened.getAllNotes().get(0);

        // The reload must reflect the update, not the original insert.
        assertEquals("second", loaded.content());
        assertEquals(List.of("tagged"), loaded.tags());
        assertEquals(note.id(), loaded.id(), "the ID is stable across edits");
    }

    @Test
    void loadedIdsAreNotReusedByNewItems() throws Exception {
        OrganizerStore store = OrganizerStore.getInstance();
        store.setPersistence(openProject());
        Note first = store.addNote("a", "", "g", List.of());
        Finding firstFinding = store.addFinding("f", "", "Low", "", 0, "", "");
        db.close();

        OrganizerStore.resetForTesting();
        OrganizerStore reopened = OrganizerStore.getInstance();
        reopened.setPersistence(openProject());
        Note second = reopened.addNote("b", "", "g", List.of());
        Finding secondFinding = reopened.addFinding("g", "", "Low", "", 0, "", "");

        // The generator starts at 1 in every process, so without advancing it past the loaded rows
        // the new note would take id 1 and overwrite the persisted one.
        assertNotEquals(first.id(), second.id(), "a new note must not reuse a loaded note's id");
        assertNotEquals(firstFinding.id(), secondFinding.id());
        assertEquals(2, reopened.getAllNotes().size(), "both notes must still be present");
        assertEquals(2, reopened.getAllFindings().size());
    }

    @Test
    void aStoreWithoutPersistenceStillWorksInMemory() {
        // Unit tests and any path without a database keep working exactly as before.
        OrganizerStore store = OrganizerStore.getInstance();
        Note note = store.addNote("ephemeral", "content", "g", List.of());
        assertEquals("content", store.getNote(note.id()).content());
        store.deleteNote(note.id());
        assertNull(store.getNote(note.id()));
        assertNotNull(store.exportAsJson());
    }

    @Test
    void anUnknownFindingStatusFromDiskReadsAsNew() throws Exception {
        OrganizerStore store = OrganizerStore.getInstance();
        store.setPersistence(openProject());
        store.addFinding("f", "", "Low", "", 0, "", "");
        db.executeForTesting("UPDATE organizer_findings SET status = 'TRIAGED' WHERE id = 1");
        db.close();

        OrganizerStore.resetForTesting();
        OrganizerStore reopened = OrganizerStore.getInstance();
        reopened.setPersistence(openProject());
        List<Finding> loaded = reopened.getAllFindings();
        assertEquals(1, loaded.size());
        assertEquals(FindingStatus.NEW, loaded.get(0).status());
    }
}

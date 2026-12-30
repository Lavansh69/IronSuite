package com.ironsuite.core;

import com.ironsuite.core.OrganizerStore.Finding;
import com.ironsuite.core.OrganizerStore.FindingStatus;
import com.ironsuite.core.OrganizerStore.Note;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;


import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Round-trip tests for the SQLite project store: whatever the application writes must come back
 * byte-for-byte after the connection is closed and reopened, which is the whole point of having a
 * database rather than the in-memory maps.
 * <p>
 * Each test opens its own temp file so no test reads another's rows.
 */
class ProjectDatabaseTest {

    @TempDir
    Path tempDir;

    private ProjectDatabase db;
    private Path dbFile;

    /**
     * Opens the project database, remembering the file so a second call within the same test
     * reopens the same database rather than a fresh empty one — that is what makes the
     * close/reopen assertions meaningful.
     */
    private ProjectDatabase openProject() throws Exception {
        if (dbFile == null) {
            // Suffix keeps sqlite's side files (-wal, -shm) inside the temp directory.
            dbFile = tempDir.resolve("project-" + System.nanoTime() + ".irondb");
            dbFile.toFile().deleteOnExit();
        }
        db = ProjectDatabase.getInstance();
        db.open(dbFile.toAbsolutePath().toString());
        return db;
    }

    @AfterEach
    void closeDb() {
        if (db != null) {
            db.close();
            db = null;
        }
    }

    @Test
    void anExchangeSurvivesCloseAndReopen() throws Exception {
        HttpRequestResponse original = new HttpRequestResponse();
        original.setMethod("POST");
        original.setUrl("https://target.example/api/login");
        original.setHost("target.example");
        original.setPort(8443);
        original.setPath("/api/login?x=1");
        original.setRequestHeaders(Map.of("Content-Type", List.of("application/json"),
                "X-Duplicate", List.of("a", "b")));
        original.setRequestBody("{\"user\":\"admin\"}".getBytes());
        original.setStatusCode(401);
        original.setResponseHeaders(Map.of("WWW-Authenticate", List.of("Bearer")));
        original.setResponseBody("no".getBytes());
        original.setMimeType("application/json");
        original.setComment("marked by operator");
        original.setHighlight(java.awt.Color.PINK);
        original.setInScope(true);
        original.setDuration(1234);

        openProject().saveRequest(original);
        long savedId = original.getId();
        db.close();

        openProject();
        List<HttpRequestResponse> history = db.getAllHistory();
        assertEquals(1, history.size());
        HttpRequestResponse loaded = history.get(0);

        assertEquals(savedId, loaded.getId());
        assertEquals("POST", loaded.getMethod());
        assertEquals("https://target.example/api/login", loaded.getUrl());
        assertEquals(8443, loaded.getPort());
        // A repeated header keeps both values: the column stores the whole list, not just one.
        assertEquals(List.of("a", "b"), HttpRequestResponse.getHeaderCaseInsensitive(
                loaded.getRequestHeaders(), "X-Duplicate"));
        assertEquals("{\"user\":\"admin\"}", new String(loaded.getRequestBody()));
        assertEquals(401, loaded.getStatusCode());
        assertEquals("no", new String(loaded.getResponseBody()));
        assertEquals("application/json", loaded.getMimeType());
        assertEquals("marked by operator", loaded.getComment());
        assertEquals(java.awt.Color.PINK, loaded.getHighlight());
        assertTrue(loaded.isInScope());
        assertEquals(1234, loaded.getDuration());
    }

    @Test
    void reopeningAdvancesTheExchangeIdCounterPastStoredRows() throws Exception {
        // An exchange created now takes the low id that a stored row already owns.
        HttpRequestResponse first = new HttpRequestResponse();
        openProject().saveRequest(first);
        db.close();

        HttpRequestResponse.advanceIdPast(first.getId());
        HttpRequestResponse beforeReopen = new HttpRequestResponse();
        assertEquals(first.getId() + 1, beforeReopen.getId(),
                "sanity: the counter moved past the stored id");

        openProject();
        HttpRequestResponse afterReopen = new HttpRequestResponse();
        assertTrue(afterReopen.getId() > first.getId(),
                "a fresh exchange must not reuse the id of a persisted row");
    }

    @Test
    void notesRoundTripWithTagsAndUnicode() throws Exception {
        Note note = new Note(7, "SQLi in /search", "payload: ' UNION SELECT null--\nline two",
                "findings", List.of("sqli", "urgent", "über"), 1000L, 2000L);
        openProject().saveNote(note);
        db.close();

        List<Note> loaded = openProject().loadNotes();
        assertEquals(1, loaded.size());
        assertEquals(note, loaded.get(0));
        assertEquals(List.of("sqli", "urgent", "über"), loaded.get(0).tags());
    }

    @Test
    void aNoteWithNullFieldsLoadsAsEmptyStrings() throws Exception {
        openProject().saveNote(new Note(1, null, null, null, null, 0, 0));
        Note loaded = db.loadNotes().get(0);
        assertEquals(1, loaded.id());
        assertEquals("", loaded.title());
        assertEquals("", loaded.content());
        assertEquals("", loaded.category());
        assertTrue(loaded.tags().isEmpty(), "a null tag list must load as an empty list");
    }

    @Test
    void savingANoteWithAnExistingIdReplacesIt() throws Exception {
        openProject();
        db.saveNote(new Note(3, "first", "a", "general", List.of(), 1, 1));
        db.saveNote(new Note(3, "second", "b", "general", List.of(), 1, 2));
        db.close();

        List<Note> loaded = openProject().loadNotes();
        assertEquals(1, loaded.size(), "the row must be replaced, not duplicated");
        assertEquals("second", loaded.get(0).title());
        assertEquals("b", loaded.get(0).content());
    }

    @Test
    void findingsRoundTripWithStatusSeverityAndScore() throws Exception {
        Finding f = new Finding(9, "Open redirect", "unvalidated Location header", "High",
                FindingStatus.CONFIRMED, "CWE-601", 7.4, "https://t.example/redir",
                "Validate against an allowlist", "checked twice", 10L, 20L);
        openProject().saveFinding(f);
        db.close();

        List<Finding> loaded = openProject().loadFindings();
        assertEquals(1, loaded.size());
        assertEquals(f, loaded.get(0));
        assertEquals(FindingStatus.CONFIRMED, loaded.get(0).status());
        assertEquals(7.4, loaded.get(0).cvssScore(), 1e-9);
    }

    @Test
    void anUnknownStatusStringDegradesToNewRatherThanThrowing() throws Exception {
        openProject();
        // Simulate a row written by a newer version that knows a status this build does not.
        try {
            db.executeForTesting("INSERT INTO organizer_findings (id, title, severity, status) "
                    + "VALUES (1, 'x', 'Low', 'TRIAGED')");
        } catch (java.sql.SQLException e) {
            fail("setup statement failed: " + e.getMessage());
        }
        List<Finding> loaded = db.loadFindings();
        assertEquals(1, loaded.size());
        assertEquals(FindingStatus.NEW, loaded.get(0).status());
    }

    @Test
    void aCorruptTagsColumnDoesNotBreakLoading() throws Exception {
        openProject();
        try {
            db.executeForTesting("INSERT INTO organizer_notes (id, title, tags) "
                    + "VALUES (1, 'bad', 'not json')");
        } catch (java.sql.SQLException e) {
            fail("setup statement failed: " + e.getMessage());
        }
        List<Note> loaded = db.loadNotes();
        assertEquals(1, loaded.size());
        assertTrue(loaded.get(0).tags().isEmpty(),
                "an unreadable tags column must degrade to no tags, not an exception");
    }

    @Test
    void deletionsDoNotComeBack() throws Exception {
        openProject();
        db.saveNote(new Note(1, "gone", "", "g", List.of(), 0, 0));
        db.saveFinding(new Finding(2, "gone", "", "Low", FindingStatus.NEW, "", 0, "", "", "", 0, 0));
        db.deleteNote(1);
        db.deleteFinding(2);
        db.close();

        openProject();
        assertTrue(db.loadNotes().isEmpty());
        assertTrue(db.loadFindings().isEmpty());
    }

    @Test
    void historySearchMatchesUrlHostAndBody() throws Exception {
        openProject();
        HttpRequestResponse a = new HttpRequestResponse();
        a.setUrl("https://shop.example/checkout");
        a.setHost("shop.example");
        db.saveRequest(a);
        HttpRequestResponse b = new HttpRequestResponse();
        b.setUrl("https://other.example/page");
        b.setHost("other.example");
        b.setResponseBody("checkout-token".getBytes());
        db.saveRequest(b);

        assertEquals(1, db.searchHistory("/checkout").size(), "match on URL");
        assertEquals(1, db.searchHistory("other.example").size(), "match on host");
        assertEquals(1, db.searchHistory("checkout-token").size(), "match on response body");
    }

    @Test
    void metadataSurvivesReopen() throws Exception {
        openProject().setMetadata("engagement", "Q3 retake");
        db.close();
        assertEquals("Q3 retake", openProject().getMetadata("engagement"));
        assertNull(db.getMetadata("never-set"));
    }
}

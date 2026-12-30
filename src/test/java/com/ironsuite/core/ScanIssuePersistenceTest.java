package com.ironsuite.core;

import com.ironsuite.core.ScannerEngine.Confidence;
import com.ironsuite.core.ScannerEngine.ScanIssue;
import com.ironsuite.core.ScannerEngine.Severity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Round-trip tests for scan-issue persistence: an issue found in one session must reappear, with
 * its severity, confidence, CWE and the request that produced it, after the database is closed and
 * reopened. The engine's in-memory list is rebuilt from these rows, so a loss or a corruption here
 * would mean scan results silently vanishing on restart.
 */
class ScanIssuePersistenceTest {

    @TempDir
    Path tempDir;
    private ProjectDatabase db;
    private Path dbFile;

    /**
     * Opens the project database, remembering the file so a second call within the same test
     * reopens the same database — that is what makes the close/reopen assertions meaningful.
     */
    private ProjectDatabase openProject() throws Exception {
        if (dbFile == null) {
            dbFile = tempDir.resolve("scan-" + System.nanoTime() + ".irondb");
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

    private static ScanIssue issue(String name, Severity severity, Confidence confidence) {
        ScanIssue issue = new ScanIssue(name, "description of " + name, "https://t.example/page",
                severity, confidence, "fix it", new HttpRequestResponse());
        issue.setCweId("CWE-79");
        issue.setDetail("matched on line 3");
        return issue;
    }

    @Test
    void anIssueSurvivesCloseAndReopen() throws Exception {
        ScanIssue original = issue("Reflected XSS", Severity.HIGH, Confidence.CERTAIN);
        openProject().saveRequest(original.getRequest());
        openProject().saveScanIssue(original);
        String key = original.getId();
        db.close();

        List<ScanIssue> loaded = openProject().loadScanIssues();
        assertEquals(1, loaded.size());
        ScanIssue back = loaded.get(0);
        // The key must round-trip: it is what makes re-saving idempotent.
        assertEquals(key, back.getId());
        assertEquals("Reflected XSS", back.getName());
        assertEquals(Severity.HIGH, back.getSeverity());
        assertEquals(Confidence.CERTAIN, back.getConfidence());
        assertEquals("CWE-79", back.getCweId());
        assertEquals("matched on line 3", back.getDetail());
        assertEquals("fix it", back.getRemediation());
        assertEquals("https://t.example/page", back.getUrl());
    }

    @Test
    void theRequestThatProducedTheIssueIsReattached() throws Exception {
        HttpRequestResponse exchange = new HttpRequestResponse();
        exchange.setUrl("https://t.example/vuln");
        exchange.setHost("t.example");
        exchange.setMethod("GET");
        ScanIssue issue = new ScanIssue("SQLi", "desc", "https://t.example/vuln",
                Severity.MEDIUM, Confidence.FIRM, "parameterise", exchange);
        openProject().saveRequest(exchange);
        db.saveScanIssue(issue);
        db.close();

        ScanIssue loaded = openProject().loadScanIssues().get(0);
        assertNotNull(loaded.getRequest(), "the request must be reloaded alongside the issue");
        assertEquals(exchange.getId(), loaded.getRequest().getId());
        assertEquals("https://t.example/vuln", loaded.getRequest().getUrl());
    }

    @Test
    void reSavingTheSameIssueDoesNotDuplicateIt() throws Exception {
        ScanIssue issue = issue("Open redirect", Severity.MEDIUM, Confidence.FIRM);
        openProject().saveScanIssue(issue);
        db.saveScanIssue(issue);
        db.saveScanIssue(issue);
        db.close();

        assertEquals(1, openProject().loadScanIssues().size(),
                "the issue key must make re-saves idempotent");
    }

    @Test
    void unknownSeverityAndConfidenceFromDiskDegradeRatherThanThrow() throws Exception {
        openProject();
        try {
            db.executeForTesting("INSERT INTO scan_issues (issue_key, name, severity, confidence) "
                    + "VALUES ('abc123', 'old row', 'CRITICAL', 'GUESSED')");
        } catch (java.sql.SQLException e) {
            fail("setup statement failed: " + e.getMessage());
        }
        // A row written by a newer version must not break loading for the rows around it.
        ScanIssue loaded = db.loadScanIssues().get(0);
        assertEquals(Severity.INFO, loaded.getSeverity());
        assertEquals(Confidence.TENTATIVE, loaded.getConfidence());
    }

    @Test
    void aRowWithoutAnIssueKeyIsSkipped() throws Exception {
        openProject();
        try {
            db.executeForTesting("INSERT INTO scan_issues (name, severity) VALUES ('legacy', 'HIGH')");
        } catch (java.sql.SQLException e) {
            fail("setup statement failed: " + e.getMessage());
        }
        // A pre-key row cannot be re-saved idempotently, so it is ignored rather than duplicated.
        assertTrue(db.loadScanIssues().isEmpty());
    }

    @Test
    void anUpgradedDatabaseGainsTheNewColumnsWithoutLosingRows() throws Exception {
        // Simulate a database written by the first release, before issue_key/cwe_id existed.
        dbFile = tempDir.resolve("legacy-" + System.nanoTime() + ".irondb");
        dbFile.toFile().deleteOnExit();
        db = ProjectDatabase.getInstance();
        db.open(dbFile.toAbsolutePath().toString());
        db.executeForTesting("DROP TABLE scan_issues");
        db.executeForTesting("""
                CREATE TABLE scan_issues (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    severity TEXT NOT NULL DEFAULT 'INFO',
                    detail TEXT DEFAULT '',
                    url TEXT DEFAULT '',
                    request_id INTEGER,
                    created_at TEXT NOT NULL DEFAULT ''
                )""");
        db.executeForTesting("INSERT INTO scan_issues (name, severity, url) "
                + "VALUES ('legacy issue', 'HIGH', 'https://t.example/x')");
        db.close();

        // Reopening runs the migration, which must add the columns and leave the row intact.
        openProject();
        List<Map<String, Object>> rows = db.getScanIssues();
        assertEquals(1, rows.size(), "the legacy row must survive the upgrade");
        assertEquals("legacy issue", rows.get(0).get("name"));
        // The migrated column reads back as its default, not as a missing entry.
        assertEquals("", rows.get(0).get("cweId"));
    }

    @Test
    void clearRemovesEveryIssue() throws Exception {
        openProject().saveScanIssue(issue("one", Severity.LOW, Confidence.TENTATIVE));
        db.saveScanIssue(issue("two", Severity.HIGH, Confidence.CERTAIN));
        assertEquals(2, db.loadScanIssues().size());
        db.clearScanIssues();
        db.close();

        assertTrue(openProject().loadScanIssues().isEmpty(), "a clear must survive a restart");
    }

    @Test
    void theEngineReplaysStoredIssuesAndPersistsNewOnes() throws Exception {
        ScanIssue stored = issue("Stored XSS", Severity.HIGH, Confidence.CERTAIN);
        openProject().saveScanIssue(stored);
        db.close();

        openProject();
        ScannerEngine engine = new ScannerEngine();
        engine.setPersistence(db);

        // The engine's issue list is what the UI and the report panel read.
        assertEquals(1, engine.getIssues().size());
        assertEquals("Stored XSS", engine.getIssues().get(0).getName());

        // A passive scan over an exchange must write its findings through to the database. A 200
        // response with no security headers raises the built-in missing-header issues.
        HttpRequestResponse exchange = new HttpRequestResponse();
        exchange.setUrl("https://t.example/search?q=<script>");
        exchange.setHost("t.example");
        exchange.setStatusCode(200);
        exchange.setResponseBody("result <script>alert(1)</script>".getBytes());
        List<ScanIssue> found = engine.scanPassive(exchange);
        assertFalse(found.isEmpty(), "the exchange must raise at least one issue");
        assertEquals(engine.getIssues().size(), db.loadScanIssues().size(),
                "every issue the engine reports must be persisted");

        engine.clearIssues();
        assertTrue(db.loadScanIssues().isEmpty(), "clearIssues must reach the database");
    }
}

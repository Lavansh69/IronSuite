package com.ironsuite.core;

import com.google.gson.Gson;
import com.google.gson.reflect.TypeToken;

import java.awt.Color;
import java.lang.reflect.Type;
import java.sql.*;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * SQLite-based persistent storage for IronSuite project data.
 * Stores HTTP request/response history, scan issues, and project metadata.
 * <p>
 * Thread-safe: read operations use a shared read lock; write operations use an exclusive write
 * lock ({@link java.util.concurrent.locks.ReentrantReadWriteLock}).
 */
public class ProjectDatabase implements AutoCloseable {

    private static volatile ProjectDatabase instance;

    public static ProjectDatabase getInstance() {
        if (instance == null) {
            synchronized (ProjectDatabase.class) {
                if (instance == null) {
                    instance = new ProjectDatabase();
                }
            }
        }
        return instance;
    }

    private static final Logger LOG = Logger.getLogger(ProjectDatabase.class.getName());
    private static final Gson GSON = new Gson();
    private static final Type HEADERS_TYPE = new TypeToken<Map<String, List<String>>>() {}.getType();
    private static final Type TAGS_TYPE = new TypeToken<List<String>>() {}.getType();

    private Connection connection;
    private String dbPath;

    // Read/write lock: reads (history queries) don't block each other;
    // writes (saveRequest, clearHistory) are exclusive.
    private final ReentrantReadWriteLock rwLock = new ReentrantReadWriteLock(true);
    private final Lock readLock = rwLock.readLock();
    private final Lock writeLock = rwLock.writeLock();

    // Cached write-path prepared statements (used only under writeLock)
    private PreparedStatement insertHistoryStmt;
    private PreparedStatement updateHistoryStmt;
    private PreparedStatement checkExistsStmt;

    /**
     * Open or create a SQLite database at the specified path.
     *
     * @param dbPath path to the SQLite database file
     */
    public void open(String dbPath) throws SQLException {
        writeLock.lock();
        try {
            if (connection != null && !connection.isClosed()) {
                close();
            }
            this.dbPath = dbPath;
            this.connection = DriverManager.getConnection("jdbc:sqlite:" + dbPath);
            connection.setAutoCommit(true);

            // Enable WAL mode for better concurrent read performance
            try (Statement stmt = connection.createStatement()) {
                stmt.execute("PRAGMA journal_mode=WAL");
                stmt.execute("PRAGMA synchronous=NORMAL");
                stmt.execute("PRAGMA foreign_keys=ON");
            }

            createTables();
            prepareStatements();
            // A reopened project may already contain rows with low IDs; future exchanges must not
            // reuse them or saveRequest() would overwrite real history instead of appending.
            advanceExchangeIdCounter();
            LOG.info("Database opened: " + dbPath);
        } finally {
            writeLock.unlock();
        }
    }

    private void advanceExchangeIdCounter() throws SQLException {
        try (Statement stmt = connection.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT MAX(id) FROM http_history")) {
            if (rs.next()) {
                HttpRequestResponse.advanceIdPast(rs.getLong(1));
            }
        }
    }

    private void createTables() throws SQLException {
        try (Statement stmt = connection.createStatement()) {
            stmt.execute("""
                CREATE TABLE IF NOT EXISTS http_history (
                    id              INTEGER PRIMARY KEY,
                    method          TEXT NOT NULL DEFAULT 'GET',
                    url             TEXT NOT NULL DEFAULT '',
                    host            TEXT NOT NULL DEFAULT '',
                    port            INTEGER NOT NULL DEFAULT 80,
                    path            TEXT NOT NULL DEFAULT '/',
                    protocol        TEXT NOT NULL DEFAULT 'HTTP/1.1',
                    request_headers TEXT DEFAULT '{}',
                    request_body    BLOB,
                    status_code     INTEGER DEFAULT 0,
                    response_headers TEXT DEFAULT '{}',
                    response_body   BLOB,
                    mime_type       TEXT DEFAULT '',
                    content_length  INTEGER DEFAULT 0,
                    timestamp       TEXT NOT NULL DEFAULT '',
                    duration        INTEGER DEFAULT 0,
                    comment         TEXT DEFAULT '',
                    highlight_rgb   INTEGER DEFAULT -1,
                    in_scope        INTEGER DEFAULT 0
                )
                """);

            stmt.execute("""
                CREATE TABLE IF NOT EXISTS scan_issues (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    issue_key   TEXT UNIQUE,
                    name        TEXT NOT NULL,
                    severity    TEXT NOT NULL DEFAULT 'INFO',
                    confidence  TEXT NOT NULL DEFAULT 'TENTATIVE',
                    detail      TEXT DEFAULT '',
                    description TEXT DEFAULT '',
                    remediation TEXT DEFAULT '',
                    cwe_id      TEXT DEFAULT '',
                    url         TEXT DEFAULT '',
                    request_id  INTEGER,
                    created_at  INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (request_id) REFERENCES http_history(id) ON DELETE SET NULL
                )
                """);

            stmt.execute("""
                CREATE TABLE IF NOT EXISTS project_metadata (
                    key   TEXT PRIMARY KEY,
                    value TEXT
                )
                """);

            // Organizer notes and findings. These rows are owned by OrganizerStore; the store keeps
            // the authoritative in-memory copy and writes changes through here as they happen.
            stmt.execute("""
                CREATE TABLE IF NOT EXISTS organizer_notes (
                    id       INTEGER PRIMARY KEY,
                    title    TEXT NOT NULL DEFAULT '',
                    content  TEXT NOT NULL DEFAULT '',
                    category TEXT NOT NULL DEFAULT '',
                    tags     TEXT NOT NULL DEFAULT '[]',
                    created  INTEGER NOT NULL DEFAULT 0,
                    modified INTEGER NOT NULL DEFAULT 0
                )
                """);

            stmt.execute("""
                CREATE TABLE IF NOT EXISTS organizer_findings (
                    id          INTEGER PRIMARY KEY,
                    title       TEXT NOT NULL DEFAULT '',
                    description TEXT NOT NULL DEFAULT '',
                    severity    TEXT NOT NULL DEFAULT '',
                    status      TEXT NOT NULL DEFAULT 'NEW',
                    cwe_id      TEXT NOT NULL DEFAULT '',
                    cvss_score  REAL   NOT NULL DEFAULT 0,
                    url         TEXT NOT NULL DEFAULT '',
                    remediation TEXT NOT NULL DEFAULT '',
                    notes       TEXT NOT NULL DEFAULT '',
                    created     INTEGER NOT NULL DEFAULT 0,
                    modified    INTEGER NOT NULL DEFAULT 0
                )
                """);

            // Indexes for common queries
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_history_host ON http_history(host)");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_history_url ON http_history(url)");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_issues_url ON scan_issues(url)");
            stmt.execute("CREATE INDEX IF NOT EXISTS idx_issues_severity ON scan_issues(severity)");
        }
        migrateScanIssuesSchema();
    }

    /**
     * Adds the scan-issue columns introduced after the first release to databases that already
     * exist. SQLite has no ADD COLUMN IF NOT EXISTS, so each column is checked against
     * {@code PRAGMA table_info} first. A column that is present is left alone, so no user data is
     * ever rewritten by an upgrade.
     */
    private void migrateScanIssuesSchema() throws SQLException {
        java.util.Set<String> existing = new java.util.HashSet<>();
        try (Statement stmt = connection.createStatement();
             ResultSet rs = stmt.executeQuery("PRAGMA table_info(scan_issues)")) {
            while (rs.next()) {
                existing.add(rs.getString("name"));
            }
        }
        // name -> column definition, matching the CREATE TABLE above.
        Map<String, String> additions = Map.of(
                "issue_key", "TEXT",
                "confidence", "TEXT NOT NULL DEFAULT 'TENTATIVE'",
                "description", "TEXT DEFAULT ''",
                "remediation", "TEXT DEFAULT ''",
                "cwe_id", "TEXT DEFAULT ''");
        try (Statement stmt = connection.createStatement()) {
            for (Map.Entry<String, String> add : additions.entrySet()) {
                if (!existing.contains(add.getKey())) {
                    stmt.execute("ALTER TABLE scan_issues ADD COLUMN " + add.getKey()
                            + " " + add.getValue());
                }
            }
        }
    }

    private void prepareStatements() throws SQLException {
        insertHistoryStmt = connection.prepareStatement("""
            INSERT INTO http_history (id, method, url, host, port, path, protocol,
                request_headers, request_body, status_code, response_headers, response_body,
                mime_type, content_length, timestamp, duration, comment, highlight_rgb, in_scope)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """);

        updateHistoryStmt = connection.prepareStatement("""
            UPDATE http_history SET method=?, url=?, host=?, port=?, path=?, protocol=?,
                request_headers=?, request_body=?, status_code=?, response_headers=?, response_body=?,
                mime_type=?, content_length=?, timestamp=?, duration=?, comment=?, highlight_rgb=?, in_scope=?
            WHERE id=?
            """);

        checkExistsStmt = connection.prepareStatement(
                "SELECT 1 FROM http_history WHERE id = ?");
    }

    // ========== HTTP History Operations ==========

    /**
     * Save or update an HttpRequestResponse item.
     * If the item's id already exists, it updates; otherwise, it inserts.
     */
    public void saveRequest(HttpRequestResponse item) {
        if (item == null) return;
        writeLock.lock();
        try {
            ensureOpen();
            // Check if exists using cached statement (P3)
            boolean exists = false;
            checkExistsStmt.setLong(1, item.getId());
            try (ResultSet rs = checkExistsStmt.executeQuery()) {
                exists = rs.next();
            }

            if (exists) {
                bindHistoryUpdate(updateHistoryStmt, item);
                updateHistoryStmt.executeUpdate();
            } else {
                bindHistoryInsert(insertHistoryStmt, item);
                insertHistoryStmt.executeUpdate();
            }
        } catch (SQLException e) {
            LOG.log(Level.SEVERE, "Failed to save request: " + item.getUrl(), e);
        } finally {
            writeLock.unlock();
        }
    }

    /**
     * Get all HTTP history items, ordered by ID descending.
     */
    public List<HttpRequestResponse> getAllHistory() {
        readLock.lock();
        try {
            ensureOpen();
            List<HttpRequestResponse> result = new ArrayList<>();
            try (PreparedStatement ps = connection.prepareStatement(
                    "SELECT * FROM http_history ORDER BY id DESC");
                 ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.add(mapResultSetToHRR(rs));
                }
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to get all history", e);
            }
            return result;
        } finally {
            readLock.unlock();
        }
    }

    /**
     * Get a page of HTTP history items, ordered by ID descending.
     *
     * @param limit  maximum number of rows to return (capped at 10 000)
     * @param offset zero-based row offset
     * @return at most {@code limit} items starting from {@code offset}
     */
    public List<HttpRequestResponse> getHistoryPage(int limit, int offset) {
        readLock.lock();
        try {
            ensureOpen();
            int safeLimit = Math.max(1, Math.min(limit, 10_000));
            int safeOffset = Math.max(0, offset);
            List<HttpRequestResponse> result = new ArrayList<>(safeLimit);
            try (PreparedStatement ps = connection.prepareStatement(
                    "SELECT * FROM http_history ORDER BY id DESC LIMIT ? OFFSET ?")) {
                ps.setInt(1, safeLimit);
                ps.setInt(2, safeOffset);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        result.add(mapResultSetToHRR(rs));
                    }
                }
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to get history page", e);
            }
            return result;
        } finally {
            readLock.unlock();
        }
    }

    /**
     * Get HTTP history items filtered by host.
     */
    public List<HttpRequestResponse> getHistoryByHost(String host) {
        readLock.lock();
        try {
            ensureOpen();
            List<HttpRequestResponse> result = new ArrayList<>();
            try (PreparedStatement ps = connection.prepareStatement(
                    "SELECT * FROM http_history WHERE host = ? ORDER BY id DESC")) {
                ps.setString(1, host);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        result.add(mapResultSetToHRR(rs));
                    }
                }
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to get history by host: " + host, e);
            }
            return result;
        } finally {
            readLock.unlock();
        }
    }

    /**
     * Get distinct host+path combinations for the site map tree view.
     */
    public List<String> getSiteMapNodes() {
        readLock.lock();
        try {
            ensureOpen();
            List<String> nodes = new ArrayList<>();
            try (Statement stmt = connection.createStatement();
                 ResultSet rs = stmt.executeQuery(
                         "SELECT DISTINCT host || path AS node FROM http_history ORDER BY node")) {
                while (rs.next()) {
                    nodes.add(rs.getString("node"));
                }
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to get site map nodes", e);
            }
            return nodes;
        } finally {
            readLock.unlock();
        }
    }

    /**
     * Search history by URL, host, or response body content.
     */
    public List<HttpRequestResponse> searchHistory(String query) {
        readLock.lock();
        try {
            ensureOpen();
            List<HttpRequestResponse> result = new ArrayList<>();
            if (query == null || query.isEmpty()) return result;
            String like = "%" + query + "%";
            try (PreparedStatement ps = connection.prepareStatement("""
                    SELECT * FROM http_history
                    WHERE url LIKE ? OR host LIKE ? OR CAST(response_body AS TEXT) LIKE ?
                    ORDER BY id DESC
                    LIMIT 1000
                    """)) {
                ps.setString(1, like);
                ps.setString(2, like);
                ps.setString(3, like);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        result.add(mapResultSetToHRR(rs));
                    }
                }
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to search history: " + query, e);
            }
            return result;
        } finally {
            readLock.unlock();
        }
    }

    /**
     * Get total number of saved requests.
     */
    public long getHistoryCount() {
        readLock.lock();
        try {
            ensureOpen();
            try (PreparedStatement ps = connection.prepareStatement(
                    "SELECT COUNT(*) FROM http_history");
                 ResultSet rs = ps.executeQuery()) {
                if (rs.next()) return rs.getLong(1);
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to count history", e);
            }
            return 0;
        } finally {
            readLock.unlock();
        }
    }

    /**
     * Delete all HTTP history.
     */
    public void clearHistory() {
        writeLock.lock();
        try {
            ensureOpen();
            try (Statement stmt = connection.createStatement()) {
                stmt.execute("DELETE FROM http_history");
                LOG.info("Cleared HTTP history");
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to clear history", e);
            }
        } finally {
            writeLock.unlock();
        }
    }

    // ========== Scan Issues Operations ==========

    /**
     * Persists a scan issue, replacing any earlier row with the same key. The issue's random key is
     * the natural identifier: it makes a re-save idempotent, so reloading stored issues and then
     * scanning again cannot grow duplicate rows.
     */
    public void saveScanIssue(ScannerEngine.ScanIssue issue) {
        if (issue == null) return;
        writeLock.lock();
        try {
            ensureOpen();
            try (PreparedStatement ps = connection.prepareStatement("""
                    INSERT OR REPLACE INTO scan_issues
                        (issue_key, name, severity, confidence, detail, description, remediation,
                         cwe_id, url, request_id, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """)) {
                ps.setString(1, issue.getId());
                ps.setString(2, nullToEmpty(issue.getName()));
                ps.setString(3, issue.getSeverity().name());
                ps.setString(4, issue.getConfidence().name());
                ps.setString(5, nullToEmpty(issue.getDetail()));
                ps.setString(6, nullToEmpty(issue.getDescription()));
                ps.setString(7, nullToEmpty(issue.getRemediation()));
                ps.setString(8, nullToEmpty(issue.getCweId()));
                ps.setString(9, nullToEmpty(issue.getUrl()));
                // The request_id column references http_history. Foreign keys are on, so pointing it at
                // a row that was never saved would reject the whole insert and lose the issue; the
                // exchange is only linked when it is actually there to link.
                ps.setObject(10, linkedRequestId(issue.getRequest()), java.sql.Types.BIGINT);
                ps.setLong(11, issue.getTimestamp());
                ps.executeUpdate();
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to save scan issue: " + issue.getName(), e);
            }
        } finally {
            writeLock.unlock();
        }
    }

    /**
     * The exchange id to store, or null if the exchange has no stored row. Null (rather than 0)
     * keeps the column nullable and lets the issue survive without its request.
     */
    private Long linkedRequestId(HttpRequestResponse request) {
        if (request == null || request.getId() <= 0) return null;
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT 1 FROM http_history WHERE id = ?")) {
            ps.setLong(1, request.getId());
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next() ? request.getId() : null;
            }
        } catch (SQLException e) {
            // Failing the lookup must not fail the issue save; the link is best effort.
            LOG.log(Level.WARNING, "Could not check history for issue link " + request.getId(), e);
            return null;
        }
    }

    /**
     * Rebuilds every stored issue. A severity or confidence this build does not recognise degrades
     * to INFO / TENTATIVE rather than failing the load; rows missing a key (written by an older
     * version) are skipped because they cannot be re-saved idempotently.
     */
    public List<ScannerEngine.ScanIssue> loadScanIssues() {
        readLock.lock();
        try {
            ensureOpen();
            List<ScannerEngine.ScanIssue> result = new ArrayList<>();
            try (Statement stmt = connection.createStatement();
                 ResultSet rs = stmt.executeQuery("SELECT * FROM scan_issues ORDER BY created_at")) {
                while (rs.next()) {
                    String key = rs.getString("issue_key");
                    if (key == null || key.isEmpty()) continue;
                    long requestId = rs.getLong("request_id");
                    HttpRequestResponse request = requestId > 0 ? getRequestByIdUnlocked(requestId) : null;
                    result.add(new ScannerEngine.ScanIssue(
                            key,
                            nullToEmpty(rs.getString("name")),
                            nullToEmpty(rs.getString("description")),
                            nullToEmpty(rs.getString("url")),
                            readSeverity(rs.getString("severity")),
                            readConfidence(rs.getString("confidence")),
                            nullToEmpty(rs.getString("remediation")),
                            nullToEmpty(rs.getString("cwe_id")),
                            nullToEmpty(rs.getString("detail")),
                            request,
                            rs.getLong("created_at")));
                }
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to load scan issues", e);
            }
            return result;
        } finally {
            readLock.unlock();
        }
    }

    private static ScannerEngine.Severity readSeverity(String stored) {
        if (stored == null) return ScannerEngine.Severity.INFO;
        try {
            return ScannerEngine.Severity.valueOf(stored);
        } catch (IllegalArgumentException unknown) {
            return ScannerEngine.Severity.INFO;
        }
    }

    private static ScannerEngine.Confidence readConfidence(String stored) {
        if (stored == null) return ScannerEngine.Confidence.TENTATIVE;
        try {
            return ScannerEngine.Confidence.valueOf(stored);
        } catch (IllegalArgumentException unknown) {
            return ScannerEngine.Confidence.TENTATIVE;
        }
    }

    /**
     * Loads one exchange by id, or null. Used to reattach the request that produced a stored scan
     * issue; without it the issue's Request/Response tabs would be empty after a restart.
     */
    public HttpRequestResponse getRequestById(long id) {
        readLock.lock();
        try {
            return getRequestByIdUnlocked(id);
        } finally {
            readLock.unlock();
        }
    }

    /** Internal: caller must already hold readLock or writeLock. */
    private HttpRequestResponse getRequestByIdUnlocked(long id) {
        ensureOpen();
        if (id <= 0) return null;
        try (PreparedStatement ps = connection.prepareStatement(
                "SELECT * FROM http_history WHERE id = ?")) {
            ps.setLong(1, id);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) return mapResultSetToHRR(rs);
            }
        } catch (SQLException e) {
            LOG.log(Level.SEVERE, "Failed to get request by id: " + id, e);
        }
        return null;
    }

    /**
     * Get all scan issues as column maps, for ad-hoc reporting.
     */
    public List<Map<String, Object>> getScanIssues() {
        readLock.lock();
        try {
            ensureOpen();
            List<Map<String, Object>> result = new ArrayList<>();
            try (PreparedStatement ps = connection.prepareStatement(
                    "SELECT * FROM scan_issues ORDER BY id DESC");
                 ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    result.add(mapIssueResultSet(rs));
                }
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to get scan issues", e);
            }
            return result;
        } finally {
            readLock.unlock();
        }
    }

    /**
     * Get scan issues for a specific URL.
     */
    public List<Map<String, Object>> getScanIssuesByUrl(String url) {
        readLock.lock();
        try {
            ensureOpen();
            List<Map<String, Object>> result = new ArrayList<>();
            try (PreparedStatement ps = connection.prepareStatement(
                    "SELECT * FROM scan_issues WHERE url = ? ORDER BY id DESC")) {
                ps.setString(1, url);
                try (ResultSet rs = ps.executeQuery()) {
                    while (rs.next()) {
                        result.add(mapIssueResultSet(rs));
                    }
                }
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to get scan issues by url: " + url, e);
            }
            return result;
        } finally {
            readLock.unlock();
        }
    }

    /**
     * Delete all scan issues.
     */
    public void clearScanIssues() {
        writeLock.lock();
        try {
            ensureOpen();
            try (Statement stmt = connection.createStatement()) {
                stmt.execute("DELETE FROM scan_issues");
                LOG.info("Cleared scan issues");
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to clear scan issues", e);
            }
        } finally {
            writeLock.unlock();
        }
    }

    // ========== Metadata Operations ==========

    /**
     * Set a project metadata key-value pair.
     */
    public void setMetadata(String key, String value) {
        writeLock.lock();
        try {
            ensureOpen();
            try (PreparedStatement stmt = connection.prepareStatement(
                    "INSERT OR REPLACE INTO project_metadata (key, value) VALUES (?, ?)")) {
                stmt.setString(1, key);
                stmt.setString(2, value);
                stmt.executeUpdate();
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to set metadata: " + key, e);
            }
        } finally {
            writeLock.unlock();
        }
    }

    /**
     * Get a project metadata value by key.
     */
    public String getMetadata(String key) {
        readLock.lock();
        try {
            ensureOpen();
            try (PreparedStatement stmt = connection.prepareStatement(
                    "SELECT value FROM project_metadata WHERE key = ?")) {
                stmt.setString(1, key);
                try (ResultSet rs = stmt.executeQuery()) {
                    if (rs.next()) return rs.getString("value");
                }
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to get metadata: " + key, e);
            }
            return null;
        } finally {
            readLock.unlock();
        }
    }

    // ========== Organizer Notes & Findings ==========

    /**
     * Persists an Organizer note, replacing any earlier row with the same ID.
     */
    public void saveNote(OrganizerStore.Note note) {
        if (note == null) return;
        writeLock.lock();
        try {
            ensureOpen();
            try (PreparedStatement ps = connection.prepareStatement("""
                    INSERT OR REPLACE INTO organizer_notes
                        (id, title, content, category, tags, created, modified)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """)) {
                ps.setLong(1, note.id());
                ps.setString(2, nullToEmpty(note.title()));
                ps.setString(3, nullToEmpty(note.content()));
                ps.setString(4, nullToEmpty(note.category()));
                ps.setString(5, GSON.toJson(note.tags() != null ? note.tags() : List.of()));
                ps.setLong(6, note.created());
                ps.setLong(7, note.modified());
                ps.executeUpdate();
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to save note " + note.id(), e);
            }
        } finally {
            writeLock.unlock();
        }
    }

    public void deleteNote(long id) {
        writeLock.lock();
        try {
            ensureOpen();
            try (PreparedStatement ps = connection.prepareStatement(
                    "DELETE FROM organizer_notes WHERE id = ?")) {
                ps.setLong(1, id);
                ps.executeUpdate();
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to delete note " + id, e);
            }
        } finally {
            writeLock.unlock();
        }
    }

    public List<OrganizerStore.Note> loadNotes() {
        readLock.lock();
        try {
            ensureOpen();
            List<OrganizerStore.Note> result = new ArrayList<>();
            try (Statement stmt = connection.createStatement();
                 ResultSet rs = stmt.executeQuery("SELECT * FROM organizer_notes ORDER BY id")) {
                while (rs.next()) {
                    List<String> tags = new ArrayList<>();
                    String tagsJson = rs.getString("tags");
                    if (tagsJson != null && !tagsJson.isEmpty()) {
                        try {
                            List<String> parsed = GSON.fromJson(tagsJson, TAGS_TYPE);
                            if (parsed != null) tags = parsed;
                        } catch (Exception ignored) {
                            // A hand-edited or corrupt tags column degrades to no tags, not an exception.
                        }
                    }
                    result.add(new OrganizerStore.Note(
                            rs.getLong("id"),
                            rs.getString("title"),
                            rs.getString("content"),
                            rs.getString("category"),
                            tags,
                            rs.getLong("created"),
                            rs.getLong("modified")));
                }
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to load notes", e);
            }
            return result;
        } finally {
            readLock.unlock();
        }
    }

    /**
     * Persists an Organizer finding, replacing any earlier row with the same ID.
     */
    public void saveFinding(OrganizerStore.Finding finding) {
        if (finding == null) return;
        writeLock.lock();
        try {
            ensureOpen();
            try (PreparedStatement ps = connection.prepareStatement("""
                    INSERT OR REPLACE INTO organizer_findings
                        (id, title, description, severity, status, cwe_id, cvss_score, url,
                         remediation, notes, created, modified)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """)) {
                ps.setLong(1, finding.id());
                ps.setString(2, nullToEmpty(finding.title()));
                ps.setString(3, nullToEmpty(finding.description()));
                ps.setString(4, nullToEmpty(finding.severity()));
                ps.setString(5, finding.status() != null ? finding.status().name() : "NEW");
                ps.setString(6, nullToEmpty(finding.cweId()));
                ps.setDouble(7, finding.cvssScore());
                ps.setString(8, nullToEmpty(finding.url()));
                ps.setString(9, nullToEmpty(finding.remediation()));
                ps.setString(10, nullToEmpty(finding.notes()));
                ps.setLong(11, finding.created());
                ps.setLong(12, finding.modified());
                ps.executeUpdate();
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to save finding " + finding.id(), e);
            }
        } finally {
            writeLock.unlock();
        }
    }

    public void deleteFinding(long id) {
        writeLock.lock();
        try {
            ensureOpen();
            try (PreparedStatement ps = connection.prepareStatement(
                    "DELETE FROM organizer_findings WHERE id = ?")) {
                ps.setLong(1, id);
                ps.executeUpdate();
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to delete finding " + id, e);
            }
        } finally {
            writeLock.unlock();
        }
    }

    public List<OrganizerStore.Finding> loadFindings() {
        readLock.lock();
        try {
            ensureOpen();
            List<OrganizerStore.Finding> result = new ArrayList<>();
            try (Statement stmt = connection.createStatement();
                 ResultSet rs = stmt.executeQuery("SELECT * FROM organizer_findings ORDER BY id")) {
                while (rs.next()) {
                    OrganizerStore.FindingStatus status;
                    try {
                        status = OrganizerStore.FindingStatus.valueOf(rs.getString("status"));
                    } catch (Exception e) {
                        // An unknown status string (from a future version) reads as NEW.
                        status = OrganizerStore.FindingStatus.NEW;
                    }
                    result.add(new OrganizerStore.Finding(
                            rs.getLong("id"),
                            rs.getString("title"),
                            rs.getString("description"),
                            rs.getString("severity"),
                            status,
                            rs.getString("cwe_id"),
                            rs.getDouble("cvss_score"),
                            rs.getString("url"),
                            rs.getString("remediation"),
                            rs.getString("notes"),
                            rs.getLong("created"),
                            rs.getLong("modified")));
                }
            } catch (SQLException e) {
                LOG.log(Level.SEVERE, "Failed to load findings", e);
            }
            return result;
        } finally {
            readLock.unlock();
        }
    }

    // ========== Lifecycle ==========

    /**
     * Close the database connection and release resources.
     */
    @Override
    public void close() {
        writeLock.lock();
        try {
            closeQuietly(insertHistoryStmt);
            closeQuietly(updateHistoryStmt);
            closeQuietly(checkExistsStmt);

            if (connection != null) {
                try {
                    connection.close();
                    LOG.info("Database closed: " + dbPath);
                } catch (SQLException e) {
                    LOG.log(Level.WARNING, "Error closing database", e);
                }
                connection = null;
            }
        } finally {
            writeLock.unlock();
        }
    }

    public boolean isOpen() {
        readLock.lock();
        try {
            return connection != null && !connection.isClosed();
        } catch (SQLException e) {
            return false;
        } finally {
            readLock.unlock();
        }
    }

    /**
     * Runs an arbitrary SQL statement. Tests use this to write rows this build would never produce
     * itself — a corrupt tags column, or a status enum from a newer version — so that loading
     * degrades instead of throwing.
     */
    void executeForTesting(String sql) throws SQLException {
        writeLock.lock();
        try {
            ensureOpen();
            try (Statement stmt = connection.createStatement()) {
                stmt.execute(sql);
            }
        } finally {
            writeLock.unlock();
        }
    }

    // ========== Private Helpers ==========

    public String currentFile() { return dbPath; }

    public void checkpoint() throws SQLException {
        writeLock.lock();
        try {
            ensureOpen();
            try (Statement stmt = connection.createStatement()) {
                stmt.execute("PRAGMA wal_checkpoint(PASSIVE)");
            }
        } finally { writeLock.unlock(); }
    }

    // VACUUM INTO includes committed WAL pages in a consistent standalone file.
    public void snapshot(java.nio.file.Path destination) throws SQLException, java.io.IOException {
        writeLock.lock();
        try {
            ensureOpen();
            java.nio.file.Path file = destination.toAbsolutePath();
            if (java.nio.file.Files.exists(file)) throw new java.nio.file.FileAlreadyExistsException(file.toString());
            var tmp = java.nio.file.Files.createTempFile(file.getParent(),".iron-", ".tmp");
            try {
                try (PreparedStatement stmt = connection.prepareStatement("VACUUM INTO ?")) {
                    stmt.setString(1, tmp.toString());
                    stmt.execute();
                }
                java.nio.file.Files.move(tmp,file);
            } finally { java.nio.file.Files.deleteIfExists(tmp); }
        } finally { writeLock.unlock(); }
    }

    public static void validateProject(java.nio.file.Path file) throws SQLException {
        if (!java.nio.file.Files.isRegularFile(file)) throw new SQLException("Select an existing project.");
        try (Connection db = DriverManager.getConnection("jdbc:sqlite:"+file.toUri().toASCIIString()+"?mode=ro");
                Statement st = db.createStatement()) {
            try (ResultSet rs = st.executeQuery("SELECT count(*) FROM sqlite_master WHERE type='table' AND name IN ('http_history','project_metadata','scan_issues')")) {
                if (!rs.next() || rs.getInt(1) != 3) throw new SQLException("This file is not an IronSuite project.");
            }
        }
    }

    private void ensureOpen() {
        if (!isOpen()) {
            throw new IllegalStateException("Database is not open. Call open() first.");
        }
    }

    private void bindHistoryInsert(PreparedStatement ps, HttpRequestResponse item) throws SQLException {
        ps.setLong(1, item.getId());
        ps.setString(2, item.getMethod());
        ps.setString(3, item.getUrl());
        ps.setString(4, item.getHost());
        ps.setInt(5, item.getPort());
        ps.setString(6, item.getPath());
        ps.setString(7, item.getProtocol());
        ps.setString(8, GSON.toJson(item.getRequestHeaders()));
        ps.setBytes(9, item.getRequestBody());
        ps.setInt(10, item.getStatusCode());
        ps.setString(11, GSON.toJson(item.getResponseHeaders()));
        ps.setBytes(12, item.getResponseBody());
        ps.setString(13, item.getMimeType());
        ps.setLong(14, item.getContentLength());
        ps.setString(15, item.getTimestamp() != null ? item.getTimestamp().toString() : Instant.now().toString());
        ps.setLong(16, item.getDuration());
        ps.setString(17, item.getComment());
        ps.setInt(18, item.getHighlight() != null ? item.getHighlight().getRGB() : -1);
        ps.setInt(19, item.isInScope() ? 1 : 0);
    }

    private void bindHistoryUpdate(PreparedStatement ps, HttpRequestResponse item) throws SQLException {
        ps.setString(1, item.getMethod());
        ps.setString(2, item.getUrl());
        ps.setString(3, item.getHost());
        ps.setInt(4, item.getPort());
        ps.setString(5, item.getPath());
        ps.setString(6, item.getProtocol());
        ps.setString(7, GSON.toJson(item.getRequestHeaders()));
        ps.setBytes(8, item.getRequestBody());
        ps.setInt(9, item.getStatusCode());
        ps.setString(10, GSON.toJson(item.getResponseHeaders()));
        ps.setBytes(11, item.getResponseBody());
        ps.setString(12, item.getMimeType());
        ps.setLong(13, item.getContentLength());
        ps.setString(14, item.getTimestamp() != null ? item.getTimestamp().toString() : Instant.now().toString());
        ps.setLong(15, item.getDuration());
        ps.setString(16, item.getComment());
        ps.setInt(17, item.getHighlight() != null ? item.getHighlight().getRGB() : -1);
        ps.setInt(18, item.isInScope() ? 1 : 0);
        ps.setLong(19, item.getId()); // WHERE id = ?
    }

    private HttpRequestResponse mapResultSetToHRR(ResultSet rs) throws SQLException {
        HttpRequestResponse item = new HttpRequestResponse();
        item.setId(rs.getLong("id"));
        item.setMethod(rs.getString("method"));
        item.setUrl(rs.getString("url"));
        item.setHost(rs.getString("host"));
        item.setPort(rs.getInt("port"));
        item.setPath(rs.getString("path"));
        item.setProtocol(rs.getString("protocol"));

        // Deserialize JSON headers
        String reqHeadersJson = rs.getString("request_headers");
        if (reqHeadersJson != null && !reqHeadersJson.isEmpty()) {
            try {
                Map<String, List<String>> headers = GSON.fromJson(reqHeadersJson, HEADERS_TYPE);
                item.setRequestHeaders(headers != null ? headers : new LinkedHashMap<>());
            } catch (Exception e) {
                item.setRequestHeaders(new LinkedHashMap<>());
            }
        }

        item.setRequestBody(rs.getBytes("request_body"));
        item.setStatusCode(rs.getInt("status_code"));

        String respHeadersJson = rs.getString("response_headers");
        if (respHeadersJson != null && !respHeadersJson.isEmpty()) {
            try {
                Map<String, List<String>> headers = GSON.fromJson(respHeadersJson, HEADERS_TYPE);
                item.setResponseHeaders(headers != null ? headers : new LinkedHashMap<>());
            } catch (Exception e) {
                item.setResponseHeaders(new LinkedHashMap<>());
            }
        }

        item.setResponseBody(rs.getBytes("response_body"));
        item.setMimeType(rs.getString("mime_type"));
        item.setContentLength(rs.getLong("content_length"));

        String tsStr = rs.getString("timestamp");
        if (tsStr != null && !tsStr.isEmpty()) {
            try {
                item.setTimestamp(Instant.parse(tsStr));
            } catch (Exception e) {
                item.setTimestamp(Instant.now());
            }
        }

        item.setDuration(rs.getLong("duration"));
        item.setComment(rs.getString("comment"));

        int rgb = rs.getInt("highlight_rgb");
        if (!rs.wasNull() && rgb != -1) {
            item.setHighlight(new Color(rgb));
        }

        item.setInScope(rs.getInt("in_scope") == 1);
        return item;
    }

    private Map<String, Object> mapIssueResultSet(ResultSet rs) throws SQLException {
        Map<String, Object> issue = new LinkedHashMap<>();
        issue.put("id", rs.getLong("id"));
        issue.put("issueKey", rs.getString("issue_key"));
        issue.put("name", rs.getString("name"));
        issue.put("severity", rs.getString("severity"));
        issue.put("confidence", rs.getString("confidence"));
        issue.put("detail", rs.getString("detail"));
        issue.put("url", rs.getString("url"));
        issue.put("cweId", rs.getString("cwe_id"));
        issue.put("requestId", rs.getLong("request_id"));
        issue.put("createdAt", rs.getLong("created_at"));
        return issue;
    }

    private void closeQuietly(Statement stmt) {
        if (stmt != null) {
            try {
                stmt.close();
            } catch (SQLException ignored) {}
        }
    }

    /** SQL nulls come back as Java nulls; the in-memory records use empty strings. */
    private static String nullToEmpty(String s) {
        return s != null ? s : "";
    }
}

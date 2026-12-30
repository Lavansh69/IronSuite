package com.ironsuite.core;

import com.ironsuite.core.net.IronHttpClient;
import com.ironsuite.core.scanner.HttpScanCallback;
import com.ironsuite.core.scanner.ScanCheck;
import com.ironsuite.core.scanner.ScanCheckRegistry;

import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Predicate;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Passive and Active vulnerability scanner engine.
 * Passive scanning analyzes existing traffic for security issues.
 * Active scanning sends modified requests to detect vulnerabilities.
 */
public class ScannerEngine {

    public enum Severity { HIGH, MEDIUM, LOW, INFO }
    public enum Confidence { CERTAIN, FIRM, TENTATIVE }

    /**
     * Represents a discovered security issue.
     */
    public static class ScanIssue {
        private final String id;
        private final String name;
        private final String description;
        private final String url;
        private final Severity severity;
        private final Confidence confidence;
        private final String remediation;
        private final HttpRequestResponse request;
        private final long timestamp;
        private String detail;
        private String cweId;

        public ScanIssue(String name, String description, String url,
                         Severity severity, Confidence confidence,
                         String remediation, HttpRequestResponse request) {
            this.id = UUID.randomUUID().toString().substring(0, 8);
            this.name = name;
            this.description = description;
            this.url = url;
            this.severity = severity;
            this.confidence = confidence;
            this.remediation = remediation;
            this.request = request;
            this.timestamp = System.currentTimeMillis();
        }

        /**
         * Rebuilds an issue exactly as it was stored, including its existing key and timestamps.
         * Used only by {@link ProjectDatabase#loadScanIssues()} when repopulating the engine; a
         * freshly found issue takes the constructor above so it gets a new key.
         */
        public ScanIssue(String id, String name, String description, String url,
                         Severity severity, Confidence confidence, String remediation,
                         String cweId, String detail, HttpRequestResponse request,
                         long timestamp) {
            this.id = id;
            this.name = name;
            this.description = description;
            this.url = url;
            this.severity = severity;
            this.confidence = confidence;
            this.remediation = remediation;
            this.cweId = cweId;
            this.detail = detail;
            this.request = request;
            this.timestamp = timestamp;
        }

        public String getId() { return id; }
        public String getName() { return name; }
        public String getDescription() { return description; }
        public String getUrl() { return url; }
        public Severity getSeverity() { return severity; }
        public Confidence getConfidence() { return confidence; }
        public String getRemediation() { return remediation; }
        public HttpRequestResponse getRequest() { return request; }
        public long getTimestamp() { return timestamp; }
        public String getDetail() { return detail; }
        public void setDetail(String detail) { this.detail = detail; }
        /** CWE identifier (e.g. "CWE-79"), or empty if the check did not assign one. */
        public String getCweId() { return cweId != null ? cweId : ""; }
        public void setCweId(String cweId) { this.cweId = cweId; }
    }

    /**
     * Listener interface for scan events.
     */
    public interface ScannerListener {
        void onIssueFound(ScanIssue issue);
        void onScanProgress(int checked, int total);
        void onScanComplete(List<ScanIssue> issues);
    }

    private final List<ScanIssue> issues = new CopyOnWriteArrayList<>();
    private final List<ScannerListener> listeners = new CopyOnWriteArrayList<>();
    private final AtomicBoolean activeScanning = new AtomicBoolean(false);
    private volatile boolean aborted = false;
    private ExecutorService activeScanPool;

    private static final Logger LOG = Logger.getLogger(ScannerEngine.class.getName());

    /** Shared sender used by the active-scan callback. */
    private final IronHttpClient httpClient;
    /** The set of checks the active scan drives. */
    private final ScanCheckRegistry registry;
    /**
     * Checks contributed at runtime by loaded extensions. Kept strictly separate from the
     * fixed, auditable {@link ScanCheckRegistry} above; CopyOnWriteArrayList suits
     * scan-threads-often / extension-loads-rarely.
     */
    private final List<ScanCheck> extensionChecks = new CopyOnWriteArrayList<>();
    /** Decides whether a given URL may be actively scanned / requested. */
    private final Predicate<String> scopePredicate;
    /** Optional per-request throttle applied during active scanning. */
    private volatile long rateLimitMs = 0L;
    /**
     * Optional write-through backing store. When set, every issue this engine finds is mirrored to
     * the project database and the issues list is repopulated from it at startup, so scan results
     * survive a restart. Null (the default) keeps issues in memory only.
     */
    private volatile ProjectDatabase persistence;

    // Passive check patterns
    private static final Map<String, Pattern> DISCLOSURE_PATTERNS = new LinkedHashMap<>();
    static {
        DISCLOSURE_PATTERNS.put("Internal IP Address",
                Pattern.compile("\\b(?:10\\.\\d{1,3}|172\\.(?:1[6-9]|2\\d|3[01])|192\\.168)\\.\\d{1,3}\\.\\d{1,3}\\b"));
        DISCLOSURE_PATTERNS.put("Email Address Disclosed",
                Pattern.compile("[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}"));
        DISCLOSURE_PATTERNS.put("SQL Error Message",
                Pattern.compile("(?i)(SQL syntax|mysql_fetch|ORA-\\d{5}|PostgreSQL.*ERROR|" +
                        "Microsoft.*ODBC.*SQL Server|SQLite3::)"));
        DISCLOSURE_PATTERNS.put("Stack Trace Disclosed",
                Pattern.compile("(?i)(at [a-zA-Z0-9$_.]+\\.(java|py|rb|php|cs):\\d+|" +
                        "Traceback \\(most recent call last\\)|" +
                        "System\\.NullReferenceException|" +
                        "java\\.lang\\.[A-Z][a-zA-Z]*Exception)"));
        DISCLOSURE_PATTERNS.put("Debug Information Leaked",
                Pattern.compile("(?i)(DEBUG|TRACE|stack.?trace|error.?log|" +
                        "phpinfo\\(\\)|var_dump\\(|print_r\\()"));
        DISCLOSURE_PATTERNS.put("Private Key Material",
                Pattern.compile("-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----"));
    }

    // Security headers that should be present
    private static final Map<String, String> REQUIRED_HEADERS = new LinkedHashMap<>();
    static {
        REQUIRED_HEADERS.put("X-Frame-Options",
                "Prevents clickjacking by controlling whether the page can be framed. " +
                "Set to DENY or SAMEORIGIN.");
        REQUIRED_HEADERS.put("X-Content-Type-Options",
                "Prevents MIME type sniffing attacks. Set to 'nosniff'.");
        REQUIRED_HEADERS.put("Strict-Transport-Security",
                "Enforces HTTPS connections. Set with max-age and includeSubDomains.");
        REQUIRED_HEADERS.put("Content-Security-Policy",
                "Mitigates XSS and injection attacks by controlling resource loading sources.");
        REQUIRED_HEADERS.put("Referrer-Policy",
                "Controls how much referrer information is sent. " +
                "Set to 'strict-origin-when-cross-origin' or 'no-referrer'.");
        REQUIRED_HEADERS.put("Permissions-Policy",
                "Controls which browser features the page can access (camera, geolocation, etc.).");
    }

    public ScannerEngine() {
        this(new IronHttpClient(), new ScanCheckRegistry(),
                url -> ScopeManager.getInstance().isInScope(url));
    }

    /**
     * Full-control constructor, chiefly for tests: supply a preconfigured HTTP client, a
     * specific set of checks, and a scope predicate. The default constructor wires these to a
     * standard client, the full built-in check registry, and the shared {@link ScopeManager}.
     */
    public ScannerEngine(IronHttpClient httpClient, ScanCheckRegistry registry,
                         Predicate<String> scopePredicate) {
        this.httpClient = httpClient != null ? httpClient : new IronHttpClient();
        this.registry = registry != null ? registry : new ScanCheckRegistry();
        this.scopePredicate = scopePredicate != null ? scopePredicate
                : (url -> ScopeManager.getInstance().isInScope(url));
    }

    /** Sets a per-request delay (ms) applied during active scanning; clamped to &gt;= 0. */
    public void setRateLimitMs(long ms) { this.rateLimitMs = Math.max(0, ms); }
    public long getRateLimitMs() { return rateLimitMs; }

    /** The registry of checks this engine drives during active scanning. */
    public ScanCheckRegistry getRegistry() { return registry; }

    /**
     * Registers a scan check contributed at runtime by a loaded extension. This is deliberately
     * separate from the built-in {@link ScanCheckRegistry}, which is fixed and auditable; it is
     * the only path by which code outside that registry is executed during a scan, and every
     * entry reached it through the extension trust policy.
     *
     * @return true if the check was registered; false if it was null, nameless, or duplicates an
     *         extension check already registered under the same name
     */
    public boolean addExtensionCheck(ScanCheck check) {
        if (check == null || check.getName() == null) return false;
        if (extensionChecks.stream().anyMatch(c -> check.getName().equals(c.getName()))) return false;
        return extensionChecks.add(check);
    }

    /** Removes an extension-contributed check by name. */
    public boolean removeExtensionCheck(String name) {
        if (name == null) return false;
        return extensionChecks.removeIf(c -> name.equals(c.getName()));
    }

    /** Snapshot of the extension-contributed checks currently registered. */
    public List<ScanCheck> getExtensionChecks() {
        return List.copyOf(extensionChecks);
    }

    /**
     * Performs passive scanning on a captured request/response.
     * This is called automatically for all proxied traffic.
     */
    public List<ScanIssue> scanPassive(HttpRequestResponse reqResp) {
        List<ScanIssue> found = new ArrayList<>();
        if (reqResp == null) return found;

        String url = reqResp.getUrl() != null ? reqResp.getUrl() : "";

        // Check response headers
        Map<String, List<String>> respHeaders = reqResp.getResponseHeaders();
        if (respHeaders != null) {
            // 1. Missing security headers
            for (Map.Entry<String, String> entry : REQUIRED_HEADERS.entrySet()) {
                String headerName = entry.getKey();
                boolean found_header = false;
                for (String key : respHeaders.keySet()) {
                    if (key != null && key.equalsIgnoreCase(headerName)) {
                        found_header = true;
                        break;
                    }
                }
                if (!found_header && reqResp.getStatusCode() >= 200 && reqResp.getStatusCode() < 400) {
                    ScanIssue issue = new ScanIssue(
                            "Missing Header: " + headerName,
                            "The response does not include the " + headerName + " header. " +
                                    entry.getValue(),
                            url,
                            headerName.equals("Strict-Transport-Security") ||
                                    headerName.equals("Content-Security-Policy") ?
                                    Severity.MEDIUM : Severity.LOW,
                            Confidence.CERTAIN,
                            "Add the " + headerName + " header to all HTTP responses.",
                            reqResp
                    );
                    found.add(issue);
                }
            }

            // 2. Server version disclosure
            for (Map.Entry<String, List<String>> header : respHeaders.entrySet()) {
                if (header.getKey() == null) continue;
                String lowerKey = header.getKey().toLowerCase();
                if (lowerKey.equals("server") || lowerKey.equals("x-powered-by")) {
                    for (String value : header.getValue()) {
                        if (value != null && value.matches(".*\\d+\\.\\d+.*")) {
                            ScanIssue issue = new ScanIssue(
                                    "Version Disclosure in " + header.getKey(),
                                    "The " + header.getKey() + " header reveals version information: " + value,
                                    url, Severity.INFO, Confidence.CERTAIN,
                                    "Remove or obfuscate version information from the " + header.getKey() + " header.",
                                    reqResp
                            );
                            found.add(issue);
                        }
                    }
                }
            }

            // 3. Cookie security flags
            for (Map.Entry<String, List<String>> header : respHeaders.entrySet()) {
                if (header.getKey() != null && header.getKey().equalsIgnoreCase("Set-Cookie")) {
                    for (String cookieStr : header.getValue()) {
                        if (cookieStr == null) continue;
                        String lower = cookieStr.toLowerCase();
                        String cookieName = cookieStr.split("=")[0].trim();

                        if (!lower.contains("secure") && url.startsWith("https")) {
                            found.add(new ScanIssue(
                                    "Cookie Without Secure Flag: " + cookieName,
                                    "The cookie '" + cookieName + "' is set without the Secure flag, " +
                                            "allowing it to be transmitted over unencrypted HTTP connections.",
                                    url, Severity.MEDIUM, Confidence.CERTAIN,
                                    "Add the 'Secure' flag to all cookies served over HTTPS.",
                                    reqResp
                            ));
                        }
                        if (!lower.contains("httponly") && !lower.contains("__host-")) {
                            found.add(new ScanIssue(
                                    "Cookie Without HttpOnly Flag: " + cookieName,
                                    "The cookie '" + cookieName + "' is set without the HttpOnly flag, " +
                                            "making it accessible to JavaScript and vulnerable to XSS-based theft.",
                                    url, Severity.LOW, Confidence.CERTAIN,
                                    "Add the 'HttpOnly' flag to cookies that don't need JavaScript access.",
                                    reqResp
                            ));
                        }
                        if (!lower.contains("samesite")) {
                            found.add(new ScanIssue(
                                    "Cookie Without SameSite Attribute: " + cookieName,
                                    "The cookie '" + cookieName + "' does not include a SameSite attribute, " +
                                            "potentially enabling CSRF attacks.",
                                    url, Severity.LOW, Confidence.FIRM,
                                    "Add 'SameSite=Strict' or 'SameSite=Lax' to cookies.",
                                    reqResp
                            ));
                        }
                    }
                }
            }
        }

        // 4. Response body information disclosure
        byte[] respBody = reqResp.getResponseBody();
        if (respBody != null && respBody.length > 0 && respBody.length < 5_000_000) {
            String body = new String(respBody);
            String mimeType = reqResp.getMimeType() != null ? reqResp.getMimeType().toLowerCase() : "";

            // Only check text-based responses
            if (mimeType.contains("html") || mimeType.contains("json") || mimeType.contains("xml") ||
                    mimeType.contains("text") || mimeType.contains("javascript")) {

                for (Map.Entry<String, Pattern> entry : DISCLOSURE_PATTERNS.entrySet()) {
                    Matcher matcher = entry.getValue().matcher(body);
                    if (matcher.find()) {
                        Severity sev = entry.getKey().contains("Private Key") ? Severity.HIGH :
                                entry.getKey().contains("SQL") || entry.getKey().contains("Stack Trace") ?
                                        Severity.MEDIUM : Severity.LOW;
                        ScanIssue issue = new ScanIssue(
                                entry.getKey(),
                                "The response body contains " + entry.getKey().toLowerCase() +
                                        ". Match: " + truncate(matcher.group(), 100),
                                url, sev, Confidence.FIRM,
                                "Remove sensitive information from production responses. " +
                                        "Use custom error pages and disable debug output.",
                                reqResp
                        );
                        found.add(issue);
                    }
                }

                // 5. Mixed content check (HTTP resources loaded on HTTPS pages)
                if (url.startsWith("https") && mimeType.contains("html")) {
                    Pattern mixedContent = Pattern.compile(
                            "(?i)(src|href|action)=['\"]http://[^'\"]+['\"]");
                    Matcher mc = mixedContent.matcher(body);
                    if (mc.find()) {
                        found.add(new ScanIssue(
                                "Mixed Content (HTTP on HTTPS)",
                                "The HTTPS page loads resources over insecure HTTP: " +
                                        truncate(mc.group(), 120),
                                url, Severity.MEDIUM, Confidence.CERTAIN,
                                "Ensure all resources are loaded over HTTPS.",
                                reqResp
                        ));
                    }
                }

                // 6. Insecure form action
                if (url.startsWith("https") && mimeType.contains("html")) {
                    Pattern insecureForm = Pattern.compile(
                            "(?i)<form[^>]+action=['\"]http://[^'\"]+['\"]");
                    Matcher fm = insecureForm.matcher(body);
                    if (fm.find()) {
                        found.add(new ScanIssue(
                                "Form Submission Over HTTP",
                                "A form on this HTTPS page submits data over insecure HTTP: " +
                                        truncate(fm.group(), 120),
                                url, Severity.HIGH, Confidence.CERTAIN,
                                "Ensure all form actions use HTTPS URLs.",
                                reqResp
                        ));
                    }
                }

                // 7. Auto-complete on sensitive fields
                if (mimeType.contains("html")) {
                    Pattern passwordField = Pattern.compile(
                            "(?i)<input[^>]+type=['\"]password['\"][^>]*>");
                    Matcher pf = passwordField.matcher(body);
                    while (pf.find()) {
                        if (!pf.group().toLowerCase().contains("autocomplete=\"off\"") &&
                                !pf.group().toLowerCase().contains("autocomplete='off'")) {
                            found.add(new ScanIssue(
                                    "Password Field Without Autocomplete Off",
                                    "A password input field does not disable browser autocomplete.",
                                    url, Severity.INFO, Confidence.CERTAIN,
                                    "Add autocomplete=\"off\" to password input fields.",
                                    reqResp
                            ));
                            break;
                        }
                    }
                }
            }
        }

        // 8. Open redirect detection
        if (reqResp.getStatusCode() >= 300 && reqResp.getStatusCode() < 400 && respHeaders != null) {
            for (Map.Entry<String, List<String>> header : respHeaders.entrySet()) {
                if (header.getKey() != null && header.getKey().equalsIgnoreCase("Location")) {
                    for (String loc : header.getValue()) {
                        // Check if redirect target seems to come from a user-controlled parameter
                        if (loc != null && (loc.startsWith("http://") || loc.startsWith("https://")) &&
                                (url.contains("redirect") || url.contains("url=") || url.contains("next=") ||
                                 url.contains("return") || url.contains("goto="))) {
                            found.add(new ScanIssue(
                                    "Possible Open Redirect",
                                    "The application redirects to an external URL that may be user-controlled. " +
                                            "Location: " + truncate(loc, 120),
                                    url, Severity.MEDIUM, Confidence.TENTATIVE,
                                    "Validate redirect destinations against a whitelist of allowed domains.",
                                    reqResp
                            ));
                        }
                    }
                }
            }
        }

        // 9. Checks contributed by loaded extensions. Each is third-party code, so a single
        // throwing check must neither stop the passive scan nor swallow the findings above.
        if (!extensionChecks.isEmpty()) {
            for (ScanCheck check : extensionChecks) {
                if (!check.isEnabled()) continue;
                try {
                    List<ScanCheck.ScanIssue> checkIssues = check.doPassiveScan(reqResp);
                    if (checkIssues != null) {
                        for (ScanCheck.ScanIssue ci : checkIssues) {
                            if (ci == null) continue;
                            found.add(toEngineIssue(check, ci));
                        }
                    }
                } catch (Exception e) {
                    LOG.log(Level.WARNING, "Extension passive check '" + check.getName() + "' failed", e);
                }
            }
        }

        // Add all found issues
        addIssues(found);
        return found;
    }

    /**
     * Performs active scanning on a base request by driving every enabled {@link ScanCheck}
     * against it. Each check sends its own modified requests through a real
     * {@link HttpScanCallback} (backed by the shared {@link IronHttpClient}); the resulting
     * check-level issues are mapped onto this engine's {@link ScanIssue} type and reported to
     * listeners. The scan runs on a background thread and is:
     * <ul>
     *   <li><b>scope-gated</b> — an out-of-scope base target is not scanned at all, and the
     *       callback independently refuses to send any out-of-scope request;</li>
     *   <li><b>cancellable</b> — {@link #stop()} raises an abort flag the checks observe;</li>
     *   <li><b>rate-limited</b> — see {@link #setRateLimitMs(long)}.</li>
     * </ul>
     */
    public void scanActive(HttpRequestResponse reqResp) {
        if (reqResp == null) return;
        if (!activeScanning.compareAndSet(false, true)) return;
        aborted = false;

        activeScanPool = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "ActiveScan");
            t.setDaemon(true);
            return t;
        });
        activeScanPool.submit(() -> runActiveScan(reqResp));
    }

    /** Body of an active scan; always notifies completion, even on early return or error. */
    private void runActiveScan(HttpRequestResponse reqResp) {
        try {
            String url = reqResp.getUrl();

            // Scope gate: never launch an active scan against an out-of-scope target.
            if (!scopePredicate.test(url)) {
                LOG.info("Active scan skipped -- target not in scope: " + url);
                return;
            }

            HttpScanCallback callback = new HttpScanCallback(
                    httpClient,
                    () -> aborted || !activeScanning.get(),
                    scopePredicate,
                    rateLimitMs);

            // Built-in checks are fixed and auditable; extension checks were approved by the
            // operator at load time and run after them.
            List<ScanCheck> checks = new ArrayList<>(registry.getEnabledChecks());
            checks.addAll(extensionChecks.stream().filter(ScanCheck::isEnabled).toList());
            int total = checks.size();
            int completed = 0;

            for (ScanCheck check : checks) {
                if (aborted) break;
                try {
                    List<ScanCheck.ScanIssue> checkIssues = check.doActiveScan(reqResp, callback);
                    if (checkIssues != null) {
                        for (ScanCheck.ScanIssue ci : checkIssues) {
                            if (ci == null) continue;
                            ScanIssue mapped = toEngineIssue(check, ci);
                            addIssues(List.of(mapped));
                        }
                    }
                } catch (Exception e) {
                    // A single misbehaving check must not abort the whole scan. Record it
                    // (not swallowed silently) and move on to the next check.
                    LOG.log(Level.WARNING, "Active scan check '" + check.getName() + "' failed", e);
                }
                completed++;
                notifyScanProgress(completed, total);
            }
        } catch (Exception e) {
            LOG.log(Level.WARNING, "Active scan error", e);
        } finally {
            // Clear the flag and release the worker BEFORE notifying: listeners treat
            // onScanComplete as the "the engine is idle again" signal, so reporting completion
            // while isActiveScanning() is still true would leave the UI permanently disabled.
            if (activeScanPool != null) { activeScanPool.shutdown(); activeScanPool = null; }
            activeScanning.set(false);
            notifyScanComplete(new ArrayList<>(issues));
        }
    }

    /**
     * Maps a check-level {@link ScanCheck.ScanIssue} onto this engine's {@link ScanIssue}.
     * The check's general description goes into {@code description} and its instance-specific
     * {@code detail} into {@code detail}; the CWE is recorded in its own field rather than being
     * folded into the detail string (which previously destroyed the issue explanation).
     */
    private ScanIssue toEngineIssue(ScanCheck check, ScanCheck.ScanIssue ci) {
        ScanIssue issue = new ScanIssue(
                ci.name(),
                check.getDescription(),
                ci.url(),
                mapSeverity(ci.severity()),
                mapConfidence(ci.confidence()),
                ci.remediation(),
                ci.evidence());
        issue.setDetail(ci.detail());
        if (ci.cweId() != null && !ci.cweId().isEmpty()) {
            issue.setCweId(ci.cweId());
        }
        return issue;
    }

    /** ScanCheck severities include CRITICAL, which this engine folds into HIGH. */
    private static Severity mapSeverity(ScanCheck.Severity s) {
        if (s == null) return Severity.INFO;
        switch (s) {
            case CRITICAL:
            case HIGH:   return Severity.HIGH;
            case MEDIUM: return Severity.MEDIUM;
            case LOW:    return Severity.LOW;
            case INFO:
            default:     return Severity.INFO;
        }
    }

    private static Confidence mapConfidence(ScanCheck.Confidence c) {
        if (c == null) return Confidence.TENTATIVE;
        switch (c) {
            case CERTAIN: return Confidence.CERTAIN;
            case FIRM:    return Confidence.FIRM;
            case TENTATIVE:
            default:      return Confidence.TENTATIVE;
        }
    }

    /**
     * Stops any active scanning in progress. Raises the abort flag the running checks and their
     * callback observe (so an in-flight check stops sending promptly) and interrupts the worker.
     */
    public void stop() {
        aborted = true;
        activeScanning.set(false);
        if (activeScanPool != null) {
            activeScanPool.shutdownNow();
        }
    }

    public boolean isActiveScanning() { return activeScanning.get(); }
    public List<ScanIssue> getIssues() { return Collections.unmodifiableList(issues); }

    /**
     * Attaches a project database and loads the issues already stored in it. Safe to call once, at
     * startup; afterwards every issue the engine finds is written through to the same database.
     */
    public synchronized void setPersistence(ProjectDatabase db) {
        this.persistence = db;
        if (db == null) return;
        for (ScanIssue stored : db.loadScanIssues()) {
            // A row from an older database may name a severity this build no longer uses; skip
            // those rather than letting an exception escape startup.
            if (stored == null) continue;
            issues.add(stored);
            // Fire per issue so a listening panel's table fills from the reloaded rows.
            notifyIssueFound(stored);
        }
        // Listeners treat this as "the engine is idle": it also carries the loaded count.
        notifyScanComplete(new ArrayList<>(issues));
    }

    /** Records issues locally, persists them, and fires one listener notification per issue. */
    private void addIssues(List<ScanIssue> found) {
        if (found.isEmpty()) return;
        issues.addAll(found);
        for (ScanIssue issue : found) {
            if (persistence != null) persistence.saveScanIssue(issue);
            notifyIssueFound(issue);
        }
    }

    public void clearIssues() {
        issues.clear();
        if (persistence != null) persistence.clearScanIssues();
    }

    public void addListener(ScannerListener listener) {
        if (listener != null) listeners.add(listener);
    }

    public void removeListener(ScannerListener listener) {
        listeners.remove(listener);
    }

    private void notifyIssueFound(ScanIssue issue) {
        for (ScannerListener l : listeners) {
            try { l.onIssueFound(issue); } catch (Exception e) {
                LOG.log(Level.WARNING, "Scanner onIssueFound listener failed", e);
            }
        }
    }

    private void notifyScanComplete(List<ScanIssue> issues) {
        for (ScannerListener l : listeners) {
            try { l.onScanComplete(issues); } catch (Exception e) {
                LOG.log(Level.WARNING, "Scanner onScanComplete listener failed", e);
            }
        }
    }

    private void notifyScanProgress(int checked, int total) {
        for (ScannerListener l : listeners) {
            try { l.onScanProgress(checked, total); } catch (Exception e) {
                LOG.log(Level.WARNING, "Scanner onScanProgress listener failed", e);
            }
        }
    }

    private String truncate(String s, int maxLen) {
        if (s == null) return "";
        return s.length() <= maxLen ? s : s.substring(0, maxLen) + "...";
    }
}

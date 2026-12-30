package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;
import java.util.regex.*;

/**
 * SQL Injection vulnerability scanner.
 * Detects error-based, UNION-based, blind boolean, and time-based SQLi.
 * CWE-89: SQL Injection
 */
public class SqliScanCheck implements ScanCheck {

    private boolean enabled = true;

    private static final String[] ERROR_PAYLOADS = { "'", "\"", "' OR '1'='1", "\" OR \"1\"=\"1", "1' OR 1=1--", "1\" OR 1=1--", "' UNION SELECT NULL--", "1; DROP TABLE test--", "') OR ('1'='1", "' AND 1=CONVERT(int,@@version)--" };

    private static final Pattern[] SQL_ERROR_PATTERNS = {
            Pattern.compile("SQL syntax.*MySQL", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Warning.*mysql_", Pattern.CASE_INSENSITIVE),
            Pattern.compile("MySQLSyntaxErrorException", Pattern.CASE_INSENSITIVE),
            Pattern.compile("valid MySQL result", Pattern.CASE_INSENSITIVE),
            Pattern.compile("PostgreSQL.*ERROR", Pattern.CASE_INSENSITIVE),
            Pattern.compile("ERROR:\\s+syntax error at or near", Pattern.CASE_INSENSITIVE),
            Pattern.compile("pg_query\\(\\).*failed", Pattern.CASE_INSENSITIVE),
            Pattern.compile("ORA-[0-9]{4,}", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Oracle.*Driver", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Microsoft.*ODBC.*SQL Server", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Unclosed quotation mark", Pattern.CASE_INSENSITIVE),
            Pattern.compile("mssql_query\\(\\)", Pattern.CASE_INSENSITIVE),
            Pattern.compile("\\[Microsoft\\]\\[SQL Server", Pattern.CASE_INSENSITIVE),
            Pattern.compile("SQLite3?::query", Pattern.CASE_INSENSITIVE),
            Pattern.compile("SQLite\\.Exception", Pattern.CASE_INSENSITIVE),
            Pattern.compile("SQLITE_ERROR", Pattern.CASE_INSENSITIVE),
            Pattern.compile("SQL error.*POS[0-9]+", Pattern.CASE_INSENSITIVE),
            Pattern.compile("quoted string not properly terminated", Pattern.CASE_INSENSITIVE),
            Pattern.compile("You have an error in your SQL syntax", Pattern.CASE_INSENSITIVE),
            Pattern.compile("supplied argument is not a valid MySQL", Pattern.CASE_INSENSITIVE),
            Pattern.compile("JDBCException", Pattern.CASE_INSENSITIVE),
            Pattern.compile("Hibernate.*QueryException", Pattern.CASE_INSENSITIVE),
    };

    private static final String[] TIME_PAYLOADS_MYSQL = { "' AND SLEEP(5)--", "\" AND SLEEP(5)--", "1' AND SLEEP(5)-- -", "'; WAITFOR DELAY '0:0:5'--" };
    private static final String[] TIME_PAYLOADS_MSSQL = { "'; WAITFOR DELAY '0:0:5'--", "\"; WAITFOR DELAY '0:0:5'--" };
    private static final String[] TIME_PAYLOADS_PGSQL = { "'; SELECT pg_sleep(5)--", "' AND pg_sleep(5)--" };

    private static final String[] BOOLEAN_TRUE = { "' OR '1'='1", "' OR 1=1--", "\" OR 1=1--", "1 OR 1=1" };
    private static final String[] BOOLEAN_FALSE = { "' AND '1'='2", "' AND 1=2--", "\" AND 1=2--", "1 AND 1=2" };

    @Override public String getName() { return "SQL Injection"; }
    @Override public String getDescription() { return "Detects error-based, UNION, blind boolean, and time-based SQL injection"; }
    @Override public String getCweId() { return "CWE-89"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
        List<ScanIssue> issues = new ArrayList<>();
        byte[] resp = reqResp.getResponseBody();
        if (resp == null) return issues;
        String body = new String(resp);

        for (Pattern pattern : SQL_ERROR_PATTERNS) {
            Matcher m = pattern.matcher(body);
            if (m.find()) {
                issues.add(new ScanIssue(
                        "SQL Error Message Detected",
                        "The response contains a SQL error message matching pattern: " + pattern.pattern() +
                                ". Found: '" + truncate(m.group(), 80) + "'. This may indicate SQL injection vulnerability or improper error handling.",
                        reqResp.getUrl(), Severity.MEDIUM, Confidence.FIRM,
                        "Use parameterized queries/prepared statements. Disable verbose SQL error messages in production.",
                        "CWE-89", reqResp
                ));
                break;
            }
        }
        return issues;
    }

    @Override
    public List<ScanIssue> doActiveScan(HttpRequestResponse baseReq, IScanCallback callback) {
        List<ScanIssue> issues = new ArrayList<>();
        Map<String, List<String>> params = extractParams(baseReq);
        if (params.isEmpty()) return issues;

        for (String paramName : params.keySet()) {
            if (callback.isAborted()) break;

            // 1. Error-based SQLi
            ScanIssue errorBased = testErrorBased(baseReq, paramName, callback);
            if (errorBased != null) { issues.add(errorBased); continue; }

            // 2. Blind Boolean SQLi
            ScanIssue booleanBased = testBooleanBased(baseReq, paramName, callback);
            if (booleanBased != null) { issues.add(booleanBased); continue; }

            // 3. Time-based blind SQLi
            ScanIssue timeBased = testTimeBased(baseReq, paramName, callback);
            if (timeBased != null) { issues.add(timeBased); }
        }
        return issues;
    }

    private ScanIssue testErrorBased(HttpRequestResponse baseReq, String param, IScanCallback cb) {
        for (String payload : ERROR_PAYLOADS) {
            if (cb.isAborted()) return null;
            HttpRequestResponse req = injectParam(baseReq, param, payload);
            HttpRequestResponse resp = cb.sendRequest(req);
            if (resp == null || resp.getResponseBody() == null) continue;
            String body = new String(resp.getResponseBody());
            for (Pattern p : SQL_ERROR_PATTERNS) {
                if (p.matcher(body).find()) {
                    return new ScanIssue("SQL Injection (Error-Based)",
                            "Parameter '" + param + "' triggered a SQL error with payload: " + payload,
                            baseReq.getUrl(), Severity.HIGH, Confidence.CERTAIN,
                            "Use parameterized queries. Never concatenate user input into SQL.",
                            "CWE-89", resp);
                }
            }
        }
        return null;
    }

    private ScanIssue testBooleanBased(HttpRequestResponse baseReq, String param, IScanCallback cb) {
        if (cb.isAborted()) return null;
        // Get baseline response
        HttpRequestResponse baseline = cb.sendRequest(baseReq);
        if (baseline == null || baseline.getResponseBody() == null) return null;
        int baselineLen = baseline.getResponseBody().length;

        for (int i = 0; i < BOOLEAN_TRUE.length; i++) {
            if (cb.isAborted()) return null;
            HttpRequestResponse trueReq = injectParam(baseReq, param, BOOLEAN_TRUE[i]);
            HttpRequestResponse trueResp = cb.sendRequest(trueReq);
            HttpRequestResponse falseReq = injectParam(baseReq, param, BOOLEAN_FALSE[i]);
            HttpRequestResponse falseResp = cb.sendRequest(falseReq);

            if (trueResp == null || falseResp == null) continue;
            if (trueResp.getResponseBody() == null || falseResp.getResponseBody() == null) continue;

            int trueLen = trueResp.getResponseBody().length;
            int falseLen = falseResp.getResponseBody().length;

            // True condition should match baseline, false should differ significantly
            if (Math.abs(trueLen - baselineLen) < 50 && Math.abs(falseLen - baselineLen) > 100) {
                return new ScanIssue("SQL Injection (Blind Boolean-Based)",
                        "Parameter '" + param + "' shows different responses for TRUE (" + BOOLEAN_TRUE[i] +
                                ") and FALSE (" + BOOLEAN_FALSE[i] + ") conditions. True response length: " +
                                trueLen + ", False response length: " + falseLen + ", Baseline: " + baselineLen,
                        baseReq.getUrl(), Severity.HIGH, Confidence.FIRM,
                        "Use parameterized queries. Implement input validation.",
                        "CWE-89", trueResp);
            }
        }
        return null;
    }

    private ScanIssue testTimeBased(HttpRequestResponse baseReq, String param, IScanCallback cb) {
        if (cb.isAborted()) return null;
        String[][] allPayloads = { TIME_PAYLOADS_MYSQL, TIME_PAYLOADS_MSSQL, TIME_PAYLOADS_PGSQL };
        String[] dbNames = { "MySQL", "MSSQL", "PostgreSQL" };

        for (int db = 0; db < allPayloads.length; db++) {
            for (String payload : allPayloads[db]) {
                if (cb.isAborted()) return null;
                HttpRequestResponse req = injectParam(baseReq, param, payload);
                long start = System.currentTimeMillis();
                HttpRequestResponse resp = cb.sendRequest(req);
                long elapsed = System.currentTimeMillis() - start;

                if (elapsed >= 4500) { // 5 sec sleep with 500ms tolerance
                    return new ScanIssue("SQL Injection (Time-Based Blind)",
                            "Parameter '" + param + "' caused a " + elapsed + "ms delay with payload: " +
                                    payload + " (expected ~5000ms). Database: " + dbNames[db],
                            baseReq.getUrl(), Severity.HIGH, Confidence.FIRM,
                            "Use parameterized queries. Never concatenate user input into SQL.",
                            "CWE-89", resp);
                }
            }
        }
        return null;
    }

    private Map<String, List<String>> extractParams(HttpRequestResponse req) {
        Map<String, List<String>> params = new LinkedHashMap<>();
        try {
            String url = req.getUrl();
            if (url != null && url.contains("?")) {
                for (String pair : url.substring(url.indexOf('?') + 1).split("&")) {
                    String[] kv = pair.split("=", 2);
                    if (kv.length == 2) params.computeIfAbsent(kv[0], k -> new ArrayList<>()).add(kv[1]);
                }
            }
            byte[] body = req.getRequestBody();
            if (body != null && body.length > 0) {
                String b = new String(body);
                if (!b.startsWith("{") && !b.startsWith("<")) {
                    for (String pair : b.split("&")) {
                        String[] kv = pair.split("=", 2);
                        if (kv.length == 2) params.computeIfAbsent(kv[0], k -> new ArrayList<>()).add(kv[1]);
                    }
                }
            }
        } catch (Exception ignored) {}
        return params;
    }

    private HttpRequestResponse injectParam(HttpRequestResponse base, String paramName, String newValue) {
        HttpRequestResponse clone = base.copy();
        String url = clone.getUrl();
        if (url != null && url.contains(paramName + "=")) {
            clone.setUrl(url.replaceAll(Pattern.quote(paramName) + "=[^&]*", paramName + "=" + newValue));
        }
        return clone;
    }

    private String truncate(String s, int max) { return s.length() <= max ? s : s.substring(0, max) + "..."; }
}

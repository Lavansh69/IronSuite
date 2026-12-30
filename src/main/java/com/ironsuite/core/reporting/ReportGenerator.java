package com.ironsuite.core.reporting;

import com.ironsuite.core.reporting.CvssCalculator.CvssResult;
import com.openhtmltopdf.pdfboxout.PdfRendererBuilder;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Professional security report generator supporting PDF and HTML output.
 * Generates Executive Summary and Full Technical reports with OWASP Top 10 mapping,
 * CWE classification, CVSS scoring, and evidence attachments.
 */
public class ReportGenerator {

    public enum ReportType { EXECUTIVE, TECHNICAL, FULL, OWASP_TOP_10, COMPLIANCE }

    public record Finding(
            String title,
            String description,
            String severity,      // Critical, High, Medium, Low, Info
            String confidence,
            String url,
            String cweId,
            String cvssVector,
            String remediation,
            String evidence,       // request/response text
            String category,
            List<String> affectedUrls
    ) {}

    public record ReportConfig(
            ReportType type,
            String projectName,
            String clientName,
            String testerName,
            String scope,
            String startDate,
            String endDate,
            List<Finding> findings,
            Map<String, String> metadata
    ) {}

    private final CweDatabase cweDb = CweDatabase.getInstance();

    /**
     * Generate an HTML report.
     */
    public String generateHtml(ReportConfig config) {
        config = guardConfig(config);
        List<Finding> findings = safeFindings(config);
        StringBuilder html = new StringBuilder();
        html.append("""
                <!DOCTYPE html>
                <html lang="en">
                <head>
                <meta charset="UTF-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1.0" />
                <title>IronSuite Security Report — %s</title>
                <style>
                """.formatted(escHtml(config.projectName())));
        html.append(getReportCss());
        html.append("</style></head><body>\n");

        // Cover page
        html.append("""
                <div class="cover">
                    <div class="cover-logo">🛡️ IronSuite</div>
                    <h1>%s</h1>
                    <h2>%s</h2>
                    <div class="cover-meta">
                        <p><strong>Client:</strong> %s</p>
                        <p><strong>Tester:</strong> %s</p>
                        <p><strong>Date:</strong> %s — %s</p>
                        <p><strong>Generated:</strong> %s</p>
                    </div>
                </div>
                """.formatted(
                reportTypeLabel(config.type()),
                escHtml(config.projectName()),
                escHtml(config.clientName()),
                escHtml(config.testerName()),
                escHtml(config.startDate()),
                escHtml(config.endDate()),
                LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm"))
        ));

        // Table of Contents
        html.append("<div class=\"toc\"><h2>Table of Contents</h2><ol>\n");
        html.append("<li><a href=\"#executive-summary\">Executive Summary</a></li>\n");
        html.append("<li><a href=\"#scope\">Scope</a></li>\n");
        html.append("<li><a href=\"#findings-overview\">Findings Overview</a></li>\n");
        if (config.type() != ReportType.EXECUTIVE) {
            html.append("<li><a href=\"#detailed-findings\">Detailed Findings</a></li>\n");
        }
        html.append("<li><a href=\"#owasp-mapping\">OWASP Top 10 Mapping</a></li>\n");
        html.append("</ol></div>\n");

        // Executive Summary
        Map<String, Long> severityCounts = findings.stream()
                .collect(Collectors.groupingBy(Finding::severity, Collectors.counting()));
        long critical = severityCounts.getOrDefault("Critical", 0L);
        long high = severityCounts.getOrDefault("High", 0L);
        long medium = severityCounts.getOrDefault("Medium", 0L);
        long low = severityCounts.getOrDefault("Low", 0L);
        long info = severityCounts.getOrDefault("Info", 0L);

        html.append("""
                <div class="section" id="executive-summary">
                <h2>1. Executive Summary</h2>
                <p>A security assessment was conducted on <strong>%s</strong> between %s and %s.
                The assessment identified <strong>%d</strong> security findings:</p>
                <div class="severity-summary">
                    <div class="severity-card critical"><div class="count">%d</div><div class="label">Critical</div></div>
                    <div class="severity-card high"><div class="count">%d</div><div class="label">High</div></div>
                    <div class="severity-card medium"><div class="count">%d</div><div class="label">Medium</div></div>
                    <div class="severity-card low"><div class="count">%d</div><div class="label">Low</div></div>
                    <div class="severity-card info"><div class="count">%d</div><div class="label">Info</div></div>
                </div>
                </div>
                """.formatted(
                escHtml(config.projectName()), escHtml(config.startDate()), escHtml(config.endDate()),
                findings.size(), critical, high, medium, low, info
        ));

        // Scope
        html.append("""
                <div class="section" id="scope">
                <h2>2. Scope</h2>
                <pre class="scope-block">%s</pre>
                </div>
                """.formatted(escHtml(config.scope())));

        // Findings Overview Table
        html.append("""
                <div class="section" id="findings-overview">
                <h2>3. Findings Overview</h2>
                <table class="findings-table">
                <thead><tr><th>#</th><th>Title</th><th>Severity</th><th>CVSS</th><th>CWE</th><th>URL</th></tr></thead>
                <tbody>
                """);

        List<Finding> sorted = new ArrayList<>(findings);
        sorted.sort(Comparator.comparingInt(f -> severityOrder(f.severity())));

        for (int i = 0; i < sorted.size(); i++) {
            Finding f = sorted.get(i);
            CvssResult cvss = f.cvssVector() != null && !f.cvssVector().isEmpty() ?
                    CvssCalculator.calculate(f.cvssVector()) : null;
            html.append(String.format(
                    "<tr><td>%d</td><td><a href=\"#finding-%d\">%s</a></td><td class=\"sev-%s\">%s</td><td>%s</td><td>%s</td><td class=\"url\">%s</td></tr>\n",
                    i + 1, i, escHtml(f.title()), f.severity().toLowerCase(), f.severity(),
                    cvss != null ? cvss.formatted() : "N/A",
                    f.cweId() != null ? f.cweId() : "N/A",
                    escHtml(truncate(f.url(), 60))
            ));
        }
        html.append("</tbody></table></div>\n");

        // Detailed Findings
        if (config.type() != ReportType.EXECUTIVE) {
            html.append("<div class=\"section\" id=\"detailed-findings\"><h2>4. Detailed Findings</h2>\n");
            for (int i = 0; i < sorted.size(); i++) {
                Finding f = sorted.get(i);
                CvssResult cvss = f.cvssVector() != null && !f.cvssVector().isEmpty() ?
                        CvssCalculator.calculate(f.cvssVector()) : null;
                CweDatabase.CweEntry cwe = f.cweId() != null ? cweDb.get(f.cweId()) : null;

                html.append(String.format("""
                        <div class="finding" id="finding-%d">
                        <h3>%d. %s</h3>
                        <div class="finding-meta">
                            <span class="badge sev-%s">%s</span>
                            %s
                            %s
                        </div>
                        <h4>Description</h4>
                        <p>%s</p>
                        <h4>Affected URL</h4>
                        <pre class="url-block">%s</pre>
                        """,
                        i, i + 1, escHtml(f.title()),
                        f.severity().toLowerCase(), f.severity(),
                        cvss != null ? "<span class=\"badge cvss\">CVSS: " + cvss.formatted() + "</span>" : "",
                        cwe != null ? "<span class=\"badge cwe\">" + cwe.cweId() + ": " + escHtml(cwe.name()) + "</span>" : "",
                        escHtml(f.description()),
                        escHtml(f.url())
                ));

                if (f.evidence() != null && !f.evidence().isEmpty()) {
                    html.append("<h4>Evidence</h4>\n<pre class=\"evidence\">").append(escHtml(f.evidence())).append("</pre>\n");
                }
                if (f.remediation() != null && !f.remediation().isEmpty()) {
                    html.append("<h4>Remediation</h4>\n<p>").append(escHtml(f.remediation())).append("</p>\n");
                }
                html.append("</div>\n");
            }
            html.append("</div>\n");
        }

        // OWASP Top 10 Mapping
        html.append(owaspMappingSection(findings));

        html.append("</body></html>");
        return html.toString();
    }

    /**
     * Generate a PDF report by rendering the HTML through OpenHTMLToPDF.
     */
    public void generatePdf(ReportConfig config, File outputFile) throws IOException {
        String html = generateHtml(config);
        try (OutputStream os = new FileOutputStream(outputFile)) {
            PdfRendererBuilder builder = new PdfRendererBuilder();
            builder.useFastMode();
            builder.withHtmlContent(html, null);
            builder.toStream(os);
            builder.run();
        } catch (Exception e) {
            throw new IOException("PDF generation failed: " + e.getMessage(), e);
        }
    }

    /**
     * Export the HTML report to a file.
     */
    public void generateHtmlFile(ReportConfig config, File outputFile) throws IOException {
        String html = generateHtml(config);
        Files.writeString(outputFile.toPath(), html, StandardCharsets.UTF_8);
    }

    /**
     * Generate a Markdown report — the same content as the HTML report in a plain-text format that
     * travels well: it diffs cleanly, pastes into a wiki, issue tracker or chat, and needs no
     * renderer to read.
     */
    public String generateMarkdown(ReportConfig config) {
        config = guardConfig(config);
        List<Finding> findings = safeFindings(config);
        StringBuilder md = new StringBuilder();

        md.append("# ").append(mdText(config.projectName(), "IronSuite Security Report")).append("\n\n");
        md.append("**").append(reportTypeLabel(config.type())).append("**\n\n");

        md.append("| Field | Value |\n|---|---|\n");
        md.append("| Client | ").append(mdText(config.clientName())).append(" |\n");
        md.append("| Tester | ").append(mdText(config.testerName())).append(" |\n");
        md.append("| Scope | ").append(mdText(config.scope())).append(" |\n");
        md.append("| Assessment window | ")
                .append(mdText(config.startDate())).append(" — ").append(mdText(config.endDate())).append(" |\n");
        md.append("| Generated | ").append(LocalDateTime.now()
                .format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm"))).append(" |\n\n");

        // ── Executive summary ──
        Map<String, Long> severityCounts = findings.stream()
                .collect(Collectors.groupingBy(Finding::severity, Collectors.counting()));

        md.append("## Executive Summary\n\n");
        md.append("A security assessment was conducted on **").append(mdText(config.projectName()))
                .append("**. The assessment identified **").append(findings.size())
                .append("** security findings:\n\n");

        md.append("| Severity | Count |\n|---|---|\n");
        for (String sev : List.of("Critical", "High", "Medium", "Low", "Info")) {
            md.append("| ").append(sev).append(" | ")
                    .append(severityCounts.getOrDefault(sev, 0L)).append(" |\n");
        }
        md.append("\n");

        // ── Findings overview ──
        List<Finding> sorted = new ArrayList<>(findings);
        sorted.sort(Comparator.comparingInt(f -> severityOrder(f.severity())));

        md.append("## Findings Overview\n\n");
        if (sorted.isEmpty()) {
            md.append("_No findings were recorded._\n\n");
        } else {
            md.append("| # | Title | Severity | CVSS | CWE | URL |\n|---|---|---|---|---|---|\n");
            for (int i = 0; i < sorted.size(); i++) {
                Finding f = sorted.get(i);
                CvssResult cvss = hasVector(f) ? CvssCalculator.calculate(f.cvssVector()) : null;
                CweDatabase.CweEntry cwe = f.cweId() != null ? cweDb.get(f.cweId()) : null;
                md.append("| ").append(i + 1)
                        .append(" | ").append(mdText(f.title()))
                        .append(" | ").append(mdText(f.severity()))
                        .append(" | ").append(cvss != null ? cvss.formatted() : "N/A")
                        .append(" | ").append(cwe != null ? mdText(cwe.cweId()) : mdText(f.cweId(), "N/A"))
                        .append(" | ").append(mdText(truncate(f.url(), 80)))
                        .append(" |\n");
            }
            md.append("\n");
        }

        // ── Detailed findings (an executive summary stops at the overview table) ──
        if (config.type() != ReportType.EXECUTIVE) {
            md.append("## Detailed Findings\n\n");
            for (int i = 0; i < sorted.size(); i++) {
                Finding f = sorted.get(i);
                CvssResult cvss = hasVector(f) ? CvssCalculator.calculate(f.cvssVector()) : null;
                CweDatabase.CweEntry cwe = f.cweId() != null ? cweDb.get(f.cweId()) : null;

                md.append("### ").append(i + 1).append(". ").append(mdText(f.title())).append("\n\n");
                md.append("| Attribute | Value |\n|---|---|\n");
                md.append("| Severity | ").append(mdText(f.severity())).append(" |\n");
                md.append("| Confidence | ").append(mdText(f.confidence())).append(" |\n");
                md.append("| CVSS | ").append(cvss != null ? cvss.formatted() : "N/A").append(" |\n");
                md.append("| CWE | ").append(cwe != null
                                ? mdText(cwe.cweId() + ": " + cwe.name())
                                : mdText(f.cweId(), "N/A")).append(" |\n");
                if (f.affectedUrls() != null && !f.affectedUrls().isEmpty()) {
                    md.append("| Affected URLs | ").append(mdText(String.join(", ", f.affectedUrls())))
                            .append(" |\n");
                }
                md.append("\n");

                md.append("**Description:** ").append(mdText(f.description())).append("\n\n");
                md.append("**Affected URL:** `").append(mdCode(f.url())).append("`\n\n");

                if (f.evidence() != null && !f.evidence().isEmpty()) {
                    md.append("**Evidence:**\n\n```\n").append(f.evidence()).append("\n```\n\n");
                }
                if (f.remediation() != null && !f.remediation().isEmpty()) {
                    md.append("**Remediation:** ").append(mdText(f.remediation())).append("\n\n");
                }
                md.append("---\n\n");
            }
        }

        md.append(owaspMappingMarkdown(findings));

        if (config.metadata() != null && !config.metadata().isEmpty()) {
            md.append("## Metadata\n\n");
            md.append("| Key | Value |\n|---|---|\n");
            config.metadata().forEach((k, v) -> md.append("| ").append(mdText(k))
                    .append(" | ").append(mdText(v)).append(" |\n"));
            md.append("\n");
        }

        return md.toString();
    }

    /** Write the Markdown report to a file. */
    public void generateMarkdownFile(ReportConfig config, File outputFile) throws IOException {
        Files.writeString(outputFile.toPath(), generateMarkdown(config), StandardCharsets.UTF_8);
    }

    /**
     * Never let a malformed config turn report generation into a NullPointerException.
     * <p>
     * Evidence, finding URLs and affected URLs are copied from captured traffic, so they routinely
     * carry Authorization headers, cookies and tokens. Reports are deliberately shared with third
     * parties, so those values are scrubbed here — once, at the single point every format
     * (HTML, PDF-via-HTML and Markdown) renders from — rather than at each render site.
     */
    private static List<Finding> safeFindings(ReportConfig config) {
        if (config == null || config.findings() == null) return List.of();
        List<Finding> scrubbed = new ArrayList<>(config.findings().size());
        for (Finding f : config.findings()) {
            if (f == null) continue;
            scrubbed.add(new Finding(
                    f.title(), f.description(), f.severity(), f.confidence(),
                    com.ironsuite.core.SecretRedactor.redact(f.url()),
                    f.cweId(), f.cvssVector(), f.remediation(),
                    com.ironsuite.core.SecretRedactor.redact(f.evidence()),
                    f.category(),
                    f.affectedUrls() == null ? null
                            : f.affectedUrls().stream()
                                    .map(com.ironsuite.core.SecretRedactor::redact)
                                    .toList()));
        }
        return scrubbed;
    }

    /**
     * A null config means the caller has nothing to report yet; emit an empty report rather than
     * an exception, since report generation is triggered from a button press.
     */
    private static ReportConfig guardConfig(ReportConfig config) {
        if (config != null) return config;
        return new ReportConfig(ReportType.FULL, "", "", "", "", "", "", List.of(), Map.of());
    }

    private static boolean hasVector(Finding f) {
        return f.cvssVector() != null && !f.cvssVector().isEmpty();
    }

    /**
     * Escape Markdown emphasis characters in prose text.
     */
    private String mdText(String s) {
        return mdText(s, "");
    }

    private String mdText(String s, String fallback) {
        if (s == null) return fallback;
        return s.replace("\\", "\\\\").replace("*", "\\*").replace("_", "\\_")
                .replace("[", "\\[").replace("]", "\\]").replace("<", "&lt;");
    }

    /** Cell content for an inline-code span: neutralise backticks and the pipe that ends a cell. */
    private String mdCode(String s) {
        if (s == null) return "";
        return s.replace("`", "'").replace("|", "\\|").replace("<", "&lt;");
    }

    private String owaspMappingMarkdown(List<Finding> findings) {
        Map<String, List<String>> owaspMap = owaspCweMap();
        StringBuilder sb = new StringBuilder();
        sb.append("## OWASP Top 10 (2021) Mapping\n\n");
        sb.append("| Category | Related CWEs | Findings |\n|---|---|---|\n");
        for (Map.Entry<String, List<String>> entry : owaspMap.entrySet()) {
            long count = findings.stream()
                    .filter(f -> f.cweId() != null && entry.getValue().contains(f.cweId()))
                    .count();
            sb.append("| ").append(mdText(entry.getKey()))
                    .append(" | ").append(entry.getValue().isEmpty()
                            ? "—" : mdText(String.join(", ", entry.getValue())))
                    .append(" | ").append(count).append(" |\n");
        }
        sb.append("\n");
        return sb.toString();
    }

    private Map<String, List<String>> owaspCweMap() {
        Map<String, List<String>> owaspMap = new LinkedHashMap<>();
        owaspMap.put("A01:2021 – Broken Access Control", List.of("CWE-639", "CWE-601", "CWE-22", "CWE-98"));
        owaspMap.put("A02:2021 – Cryptographic Failures", List.of("CWE-614"));
        owaspMap.put("A03:2021 – Injection", List.of("CWE-79", "CWE-89", "CWE-78", "CWE-943", "CWE-93", "CWE-1336", "CWE-611"));
        owaspMap.put("A04:2021 – Insecure Design", List.of());
        owaspMap.put("A05:2021 – Security Misconfiguration", List.of("CWE-693", "CWE-942", "CWE-1021", "CWE-644"));
        owaspMap.put("A06:2021 – Vulnerable and Outdated Components", List.of());
        owaspMap.put("A07:2021 – Identification and Authentication Failures", List.of("CWE-345"));
        owaspMap.put("A08:2021 – Software and Data Integrity Failures", List.of("CWE-1321", "CWE-349"));
        owaspMap.put("A09:2021 – Security Logging and Monitoring Failures", List.of());
        owaspMap.put("A10:2021 – Server-Side Request Forgery", List.of("CWE-918"));
        return owaspMap;
    }

    private String owaspMappingSection(List<Finding> findings) {
        Map<String, List<String>> owaspMap = owaspCweMap();

        StringBuilder sb = new StringBuilder();
        sb.append("<div class=\"section\" id=\"owasp-mapping\"><h2>OWASP Top 10 (2021) Mapping</h2>\n");
        sb.append("<table class=\"owasp-table\"><thead><tr><th>Category</th><th>Related Findings</th><th>Count</th></tr></thead><tbody>\n");

        for (Map.Entry<String, List<String>> entry : owaspMap.entrySet()) {
            long count = findings.stream()
                    .filter(f -> f.cweId() != null && entry.getValue().contains(f.cweId()))
                    .count();
            sb.append(String.format("<tr><td>%s</td><td>%s</td><td>%d</td></tr>\n",
                    escHtml(entry.getKey()),
                    String.join(", ", entry.getValue()),
                    count));
        }
        sb.append("</tbody></table></div>\n");
        return sb.toString();
    }

    private String reportTypeLabel(ReportType type) {
        return switch (type) {
            case EXECUTIVE -> "Executive Summary Report";
            case TECHNICAL -> "Technical Security Report";
            case FULL -> "Full Security Assessment Report";
            case OWASP_TOP_10 -> "OWASP Top 10 Assessment Report";
            case COMPLIANCE -> "Security Compliance Report";
        };
    }

    private int severityOrder(String severity) {
        return switch (severity) {
            case "Critical" -> 0; case "High" -> 1; case "Medium" -> 2;
            case "Low" -> 3; case "Info" -> 4; default -> 5;
        };
    }

    private String escHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    private String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max) + "...";
    }

    private String getReportCss() {
        return """
                * { margin: 0; padding: 0; box-sizing: border-box; }
                body { font-family: 'Segoe UI', -apple-system, sans-serif; color: #1a1a2e; line-height: 1.6; background: #f5f5f5; }
                .cover { background: linear-gradient(135deg, #1a1a2e, #0f3460); color: #fff; padding: 80px 60px; text-align: center; page-break-after: always; min-height: 100vh; display: flex; flex-direction: column; justify-content: center; align-items: center; }
                .cover-logo { font-size: 48px; margin-bottom: 20px; }
                .cover h1 { font-size: 32px; margin-bottom: 10px; }
                .cover h2 { font-size: 20px; font-weight: 300; color: #00d2ff; margin-bottom: 40px; }
                .cover-meta { text-align: left; background: rgba(255,255,255,0.1); padding: 20px 30px; border-radius: 8px; }
                .cover-meta p { margin: 6px 0; font-size: 14px; }
                .toc { padding: 40px 60px; page-break-after: always; }
                .toc h2 { font-size: 24px; margin-bottom: 20px; border-bottom: 2px solid #0f3460; padding-bottom: 8px; }
                .toc ol { padding-left: 20px; }
                .toc li { margin: 8px 0; }
                .toc a { color: #0f3460; text-decoration: none; }
                .section { padding: 30px 60px; margin-bottom: 20px; background: #fff; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.06); page-break-inside: avoid; }
                .section h2 { font-size: 22px; color: #0f3460; border-bottom: 2px solid #0f3460; padding-bottom: 6px; margin-bottom: 16px; }
                .severity-summary { display: flex; gap: 16px; margin: 20px 0; flex-wrap: wrap; }
                .severity-card { flex: 1; min-width: 100px; padding: 20px; border-radius: 8px; text-align: center; color: #fff; }
                .severity-card .count { font-size: 36px; font-weight: 700; }
                .severity-card .label { font-size: 13px; text-transform: uppercase; letter-spacing: 1px; }
                .severity-card.critical { background: #9b0000; }
                .severity-card.high { background: #d32f2f; }
                .severity-card.medium { background: #f57c00; }
                .severity-card.low { background: #fbc02d; color: #333; }
                .severity-card.info { background: #1976d2; }
                .findings-table, .owasp-table { width: 100%; border-collapse: collapse; margin: 16px 0; font-size: 13px; }
                .findings-table th, .owasp-table th { background: #1a1a2e; color: #fff; padding: 10px 12px; text-align: left; }
                .findings-table td, .owasp-table td { padding: 8px 12px; border-bottom: 1px solid #e0e0e0; }
                .findings-table tr:nth-child(even), .owasp-table tr:nth-child(even) { background: #f9f9f9; }
                .findings-table a { color: #0f3460; text-decoration: none; }
                .url { font-family: 'Consolas', monospace; font-size: 12px; word-break: break-all; }
                .sev-critical { color: #9b0000; font-weight: 700; }
                .sev-high { color: #d32f2f; font-weight: 700; }
                .sev-medium { color: #f57c00; font-weight: 700; }
                .sev-low { color: #fbc02d; font-weight: 600; }
                .sev-info { color: #1976d2; }
                .finding { margin: 20px 0; padding: 20px; background: #fff; border-left: 4px solid #0f3460; border-radius: 4px; page-break-inside: avoid; }
                .finding h3 { font-size: 18px; color: #1a1a2e; margin-bottom: 10px; }
                .finding h4 { font-size: 14px; color: #555; margin: 14px 0 6px; text-transform: uppercase; letter-spacing: 0.5px; }
                .finding-meta { display: flex; gap: 10px; margin-bottom: 12px; flex-wrap: wrap; }
                .badge { display: inline-block; padding: 3px 10px; border-radius: 4px; font-size: 12px; font-weight: 600; }
                .badge.cvss { background: #e3f2fd; color: #1565c0; }
                .badge.cwe { background: #fce4ec; color: #c62828; }
                .scope-block, .evidence { background: #263238; color: #a5d6a7; padding: 16px; border-radius: 6px; font-family: 'Consolas', monospace; font-size: 12px; overflow-x: auto; white-space: pre-wrap; word-break: break-all; }
                .url-block { background: #f5f5f5; padding: 8px 12px; border-radius: 4px; font-family: 'Consolas', monospace; font-size: 12px; }
                @media print { .section { box-shadow: none; } body { background: #fff; } }
                """;
    }
}

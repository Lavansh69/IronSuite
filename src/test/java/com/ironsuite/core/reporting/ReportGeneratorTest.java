package com.ironsuite.core.reporting;

import com.ironsuite.core.reporting.ReportGenerator.Finding;
import com.ironsuite.core.reporting.ReportGenerator.ReportConfig;
import com.ironsuite.core.reporting.ReportGenerator.ReportType;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for the report generator's three output formats.
 * <p>
 * The generator turns a list of findings into a document an operator hands to a client, so the
 * properties under test are that every finding actually appears in the output, that severity
 * ranking is stable, and that hostile cell content cannot break the document structure.
 */
class ReportGeneratorTest {

    private final ReportGenerator generator = new ReportGenerator();

    private Finding finding(String title, String severity, String cwe, String evidence) {
        return new Finding(title, "Description of " + title, severity, "FIRM",
                "https://target.example/" + title.toLowerCase().replace(' ', '-'),
                cwe, "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "Fix " + title, evidence, "", List.of());
    }

    private ReportConfig config(ReportType type, Finding... findings) {
        return new ReportConfig(type, "Acme Engagement", "Acme Corp", "IronSuite Tester",
                "https://acme.example/*", "2026-01-01", "2026-01-31",
                List.of(findings), Map.of("Engagement", "Annual"));
    }

    // ── HTML ──

    @Test
    void htmlContainsEveryFindingAndTheProjectMetadata() {
        String html = generator.generateHtml(config(ReportType.FULL,
                finding("Sql Injection", "Critical", "CWE-89", "evidence body"),
                finding("Open Redirect", "Low", "CWE-601", "")));

        assertTrue(html.contains("Acme Engagement"));
        assertTrue(html.contains("Acme Corp"));
        assertTrue(html.contains("Sql Injection"));
        assertTrue(html.contains("Open Redirect"));
        // Severity counts feed the executive summary cards.
        assertTrue(html.contains("Critical") && html.contains("Low"));
    }

    @Test
    void htmlEscapesFindingTextSoItCannotInjectMarkup() {
        String html = generator.generateHtml(config(ReportType.FULL,
                finding("<script>alert(1)</script>", "High", "CWE-79", "<b>bold</b>")));

        assertFalse(html.contains("<script>alert(1)</script>"),
                "finding text must be escaped");
        assertTrue(html.contains("&lt;script&gt;"));
        assertFalse(html.contains("<b>bold</b>"));
    }

    @Test
    void htmlIsWellFormedEnoughToCloseEveryOpenedTag() {
        String html = generator.generateHtml(config(ReportType.FULL, finding("Xss", "High", "CWE-79", "ev")));

        // A rendered report is unusable if a section is left open.
        assertEquals(count(html, "<div"), count(html, "</div>"),
                "unbalanced <div> tags: " + count(html, "<div") + " vs " + count(html, "</div>"));
        assertTrue(html.trim().endsWith("</html>"));
    }

    // ── Markdown ──

    @Test
    void markdownContainsEveryFindingAndTheProjectMetadata() {
        String md = generator.generateMarkdown(config(ReportType.FULL,
                finding("Sql Injection", "Critical", "CWE-89", "evidence body"),
                finding("Open Redirect", "Low", "CWE-601", "")));

        assertTrue(md.startsWith("# Acme Engagement"));
        assertTrue(md.contains("Acme Corp"));
        assertTrue(md.contains("**IronSuite Tester**") || md.contains("IronSuite Tester"));
        assertTrue(md.contains("Sql Injection"));
        assertTrue(md.contains("Open Redirect"));
        assertTrue(md.contains("https://target.example/sql-injection"));
    }

    @Test
    void markdownReportsSeverityCountsInTheExecutiveSummary() {
        String md = generator.generateMarkdown(config(ReportType.FULL,
                finding("A", "Critical", "CWE-89", ""),
                finding("B", "Critical", "CWE-89", ""),
                finding("C", "High", "CWE-79", ""),
                finding("D", "Info", "CWE-000", "")));

        // Every severity appears as a table row, not just the ones that have findings.
        for (String sev : List.of("Critical", "High", "Medium", "Low", "Info")) {
            assertTrue(md.contains("| " + sev + " |"), "missing severity row: " + sev);
        }
        assertTrue(md.contains("| Critical | 2 |"));
        assertTrue(md.contains("| High | 1 |"));
        assertTrue(md.contains("| Medium | 0 |"));
        assertTrue(md.contains("| Info | 1 |"));
    }

    @Test
    void markdownSortsFindingsBySeverity() {
        String md = generator.generateMarkdown(config(ReportType.FULL,
                finding("LowOne", "Low", "CWE-1", ""),
                finding("CriticalOne", "Critical", "CWE-89", ""),
                finding("HighOne", "High", "CWE-79", "")));

        int critical = md.indexOf("CriticalOne");
        int high = md.indexOf("HighOne");
        int low = md.indexOf("LowOne");
        assertTrue(critical < high && high < low, "findings must be ranked Critical < High < Low");
    }

    @Test
    void markdownIncludesEvidenceInAFencedBlockAndOmitsItWhenAbsent() {
        String with = generator.generateMarkdown(config(ReportType.FULL,
                finding("Leak", "High", "CWE-200", "GET /secret HTTP/1.1\nsecret=value")));
        String without = generator.generateMarkdown(config(ReportType.FULL,
                finding("NoEvidence", "High", "CWE-200", "")));

        assertTrue(with.contains("```"));
        assertTrue(with.contains("GET /secret HTTP/1.1"));
        assertFalse(without.contains("```"), "an empty evidence field must not emit a block");
    }

    @Test
    void markdownMapsFindingsToOwaspCategories() {
        String md = generator.generateMarkdown(config(ReportType.FULL,
                finding("Ssrf", "Critical", "CWE-918", ""),
                finding("Xss", "High", "CWE-79", "")));

        assertTrue(md.contains("OWASP Top 10 (2021) Mapping"));
        assertTrue(md.contains("A10:2021"));
        assertTrue(md.contains("A03:2021"));
    }

    @Test
    void markdownDoesNotLetCellContentBreakTheTableStructure() {
        Finding hostile = new Finding("Pipe|Job", "desc|with|pipes", "High", "FIRM",
                "https://x.example/a|b", "CWE-79", "", "fix", "ev`idence", "", List.of("`code`"));
        String md = generator.generateMarkdown(config(ReportType.FULL, hostile));

        // Every table row in the document must still have a consistent pipe count.
        for (String line : md.split("\n")) {
            if (line.startsWith("|") && line.endsWith("|")) {
                // A cell containing an unescaped pipe would add a column.
                long pipes = line.chars().filter(c -> c == '|').count();
                long escaped = line.split("\\\\\\|", -1).length - 1;
                assertTrue(pipes - escaped >= 2, "malformed table row: " + line);
            }
        }
        assertTrue(md.contains("\\|"), "the pipe in the cell must be escaped");
    }

    @Test
    void executiveSummaryMarkdownOmitsTheDetailedFindingsSection() {
        String md = generator.generateMarkdown(config(ReportType.EXECUTIVE,
                finding("Secret", "Critical", "CWE-200", "top secret evidence")));

        assertTrue(md.contains("Findings Overview"));
        assertFalse(md.contains("Detailed Findings"),
                "an executive summary must not leak evidence");
        assertFalse(md.contains("top secret evidence"));
    }

    @Test
    void anEmptyFindingsListProducesAValidReportRatherThanExploding() {
        String md = generator.generateMarkdown(config(ReportType.FULL));
        String html = generator.generateHtml(config(ReportType.FULL));

        assertTrue(md.contains("_No findings were recorded._"));
        assertTrue(md.contains("OWASP Top 10 (2021) Mapping"));
        assertTrue(html.contains("Executive Summary"));
    }

    @Test
    void aNullConfigOrNullFindingsYieldsAnEmptyReportNotAnException() {
        assertDoesNotThrow(() -> generator.generateMarkdown(null));
        assertDoesNotThrow(() -> generator.generateHtml(null));

        ReportConfig nullFindings = new ReportConfig(ReportType.FULL, "p", "c", "t", "s",
                "a", "b", null, null);
        assertTrue(generator.generateMarkdown(nullFindings).contains("No findings"));
    }

    // ── File output ──

    @Test
    void markdownFileIsWrittenToDisk(@TempDir Path tmp) throws IOException {
        Path out = tmp.resolve("report.md");
        generator.generateMarkdownFile(config(ReportType.FULL, finding("Xss", "High", "CWE-79", "ev")),
                out.toFile());

        String written = Files.readString(out, StandardCharsets.UTF_8);
        assertEquals(generator.generateMarkdown(config(ReportType.FULL, finding("Xss", "High", "CWE-79", "ev"))),
                written);
        assertTrue(written.contains("Xss"));
    }

    @Test
    void htmlFileIsWrittenToDisk(@TempDir Path tmp) throws IOException {
        Path out = tmp.resolve("report.html");
        generator.generateHtmlFile(config(ReportType.FULL, finding("Xss", "High", "CWE-79", "ev")),
                out.toFile());

        assertTrue(Files.readString(out, StandardCharsets.UTF_8).contains("Xss"));
    }

    @Test
    void metadataSectionAppearsWhenMetadataIsSupplied() {
        String md = generator.generateMarkdown(config(ReportType.FULL));
        assertTrue(md.contains("## Metadata"));
        assertTrue(md.contains("| Engagement | Annual |"));
    }

    // ── Credential redaction ──

    /**
     * Reports are handed to clients and pasted into third-party trackers, and the evidence is
     * copied verbatim from proxied traffic. A captured credential must therefore never reach the
     * output, in any of the three formats.
     */
    @Test
    void evidenceCredentialsAreRedactedFromEveryFormat() {
        String evidence = "GET /api HTTP/1.1\r\nAuthorization: Bearer abcdefghij0123456789\r\n\r\n";
        Finding f = finding("Leak", "High", "CWE-200", evidence);

        String html = generator.generateHtml(config(ReportType.FULL, f));
        String md = generator.generateMarkdown(config(ReportType.FULL, f));

        // The raw bearer token must not survive into either format.
        assertFalse(html.contains("abcdefghij0123456789"), "HTML report must not contain the token");
        assertFalse(md.contains("abcdefghij0123456789"), "Markdown report must not contain the token");
        // The surrounding evidence must survive, so the report still shows what was found.
        assertTrue(html.contains("GET /api HTTP/1.1"), "the request line must remain");
        assertTrue(md.contains("Authorization: [REDACTED]"),
                "the header name must remain, masked: " + md);
    }

    @Test
    void sessionCookiesInEvidenceAndUrlsAreRedacted() {
        Finding f = new Finding("Session Fixation", "desc", "High", "FIRM",
                "https://t.example/set;jsessionid=ABCDEF0123456789", "CWE-384", "", "fix",
                "Set-Cookie: sessionid=S3CRETSESSIONVALUE0123; HttpOnly", "",
                List.of("https://t.example/x?token=[REDACTED]"));

        String html = generator.generateHtml(config(ReportType.FULL, f));
        String md = generator.generateMarkdown(config(ReportType.FULL, f));

        assertFalse(html.contains("S3CRETSESSIONVALUE0123"), "cookie value must not reach HTML");
        assertFalse(md.contains("S3CRETSESSIONVALUE0123"), "cookie value must not reach Markdown");
        assertFalse(md.contains("tokensecretvalue"), "query token must not reach Markdown");
    }

    @Test
    void evidenceWithoutCredentialsIsLeftIntact() {
        // Redaction is biased toward over-matching, so a clean evidence block must not be mangled
        // into something the client can no longer read.
        String evidence = "GET /search?q=test HTTP/1.1\nHost: t.example\n\n200 OK";
        Finding f = finding("Open Redirect", "Low", "CWE-601", evidence);

        String md = generator.generateMarkdown(config(ReportType.FULL, f));
        assertTrue(md.contains(evidence), "clean evidence must survive redaction unchanged");
    }

    private static int count(String haystack, String needle) {
        int count = 0, idx = 0;
        while ((idx = haystack.indexOf(needle, idx)) >= 0) {
            count++;
            idx += needle.length();
        }
        return count;
    }
}

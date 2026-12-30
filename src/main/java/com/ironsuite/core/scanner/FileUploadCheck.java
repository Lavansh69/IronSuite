package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import java.util.*;
import java.util.regex.*;

/** File upload vulnerability passive detector. CWE-434. */
public class FileUploadCheck implements ScanCheck {
    private boolean enabled = true;
    @Override public String getName() { return "Unrestricted File Upload"; }
    @Override public String getDescription() { return "Detects file upload forms and potential upload vulnerabilities"; }
    @Override public String getCweId() { return "CWE-434"; }
    @Override public boolean isEnabled() { return enabled; }
    @Override public void setEnabled(boolean e) { this.enabled = e; }

    private static final Pattern FILE_INPUT = Pattern.compile("<input[^>]*type=['\"]?file['\"]?[^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern MULTIPART_FORM = Pattern.compile("<form[^>]*enctype=['\"]?multipart/form-data['\"]?[^>]*>", Pattern.CASE_INSENSITIVE);
    private static final Pattern ACCEPT_ATTR = Pattern.compile("accept=['\"]?([^'\"\\s>]+)", Pattern.CASE_INSENSITIVE);

    @Override
    public List<ScanIssue> doPassiveScan(HttpRequestResponse req) {
        List<ScanIssue> issues = new ArrayList<>();
        if (req.getResponseBody() == null) return issues;
        String body = new String(req.getResponseBody());

        Matcher fileMatcher = FILE_INPUT.matcher(body);
        boolean hasFileInput = fileMatcher.find();
        boolean hasMultipart = MULTIPART_FORM.matcher(body).find();

        if (hasFileInput || hasMultipart) {
            // Check if accept attribute restricts file types
            boolean hasRestriction = false;
            if (hasFileInput) {
                fileMatcher.reset();
                while (fileMatcher.find()) {
                    String input = fileMatcher.group();
                    Matcher acceptMatcher = ACCEPT_ATTR.matcher(input);
                    if (acceptMatcher.find()) {
                        hasRestriction = true;
                        String accepted = acceptMatcher.group(1);
                        // Check for dangerous accepts
                        if (accepted.contains("*/*") || accepted.contains("*")) {
                            issues.add(new ScanIssue("Unrestricted File Upload", "File upload accepts all file types (accept='*'). This may allow uploading of web shells or malicious files.",
                                req.getUrl(), Severity.MEDIUM, Confidence.FIRM,
                                "Restrict accepted file types. Validate MIME type and content server-side. Store uploads outside webroot.", "CWE-434", req));
                        }
                    }
                }
            }
            if (!hasRestriction) {
                issues.add(new ScanIssue("File Upload Without Type Restriction", "File upload form found without client-side file type restrictions. Server-side validation should be verified.",
                    req.getUrl(), Severity.LOW, Confidence.TENTATIVE,
                    "Add accept attribute to restrict file types. Implement server-side validation of file type, size, and content.", "CWE-434", req));
            }
        }
        return issues;
    }

    @Override public List<ScanIssue> doActiveScan(HttpRequestResponse b, IScanCallback c) { return List.of(); }
}

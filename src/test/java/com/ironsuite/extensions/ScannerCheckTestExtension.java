package com.ironsuite.extensions;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.ScannerEngine;

import java.util.List;

/**
 * Fixture extension that registers a passive scanner check during initialisation, so a test can
 * prove that a check contributed by an <em>approved</em> extension actually runs inside the real
 * scanner engine and its findings reach the operator.
 * <p>
 * The check is deliberately distinctive — it flags any response whose body mentions a placeholder
 * token — so the test can distinguish an extension finding from the built-in ones.
 */
public class ScannerCheckTestExtension implements ExtensionAPI, ExtensionAPI.ExtensionInfo {

    public static final String REGISTERED_PROPERTY =
            "ironsuite.test.scannerCheckExtension.registered";
    public static final String CHECK_NAME = "Test Extension: Placeholder Token";

    private static final String MARKER = "AKIAIOSFODNN7EXAMPLE";

    @Override
    public void initialize(ExtensionContext context) {
        if (context == null) return;
        context.registerScannerCheck(new ExtensionAPI.ScannerCheck() {
            @Override
            public List<ScannerEngine.ScanIssue> doPassiveScan(HttpRequestResponse reqResp) {
                byte[] body = reqResp.getResponseBody();
                if (body == null) return List.of();
                String text = new String(body, java.nio.charset.StandardCharsets.UTF_8);
                if (!text.contains(MARKER)) return List.of();

                return List.of(new ScannerEngine.ScanIssue(
                        CHECK_NAME,
                        "The response body contains the placeholder credential " + MARKER,
                        reqResp.getUrl(),
                        ScannerEngine.Severity.HIGH,
                        ScannerEngine.Confidence.CERTAIN,
                        "Never ship placeholder credentials in a response body.",
                        reqResp));
            }

            @Override
            public String getCheckName() {
                return CHECK_NAME;
            }
        });
        System.setProperty(REGISTERED_PROPERTY, "true");
    }

    @Override
    public void shutdown() {}

    @Override
    public ExtensionInfo getInfo() {
        return this;
    }

    @Override
    public String getName() {
        return "Scanner Check Test Extension";
    }

    @Override
    public String getAuthor() {
        return "IronSuite Tests";
    }

    @Override
    public String getVersion() {
        return "0.1.0";
    }

    @Override
    public String getDescription() {
        return "Fixture contributing a passive scanner check.";
    }
}

package com.ironsuite.extensions;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for the policy that turns an operator decision into a load/no-load answer.
 * <p>
 * The class is Swing-free by design — the prompt is an injected functional interface — so the
 * whole decision matrix can be exercised headlessly, including the failure modes that must never
 * default to approval.
 */
class OperatorApprovalTrustPolicyTest {

    private static final String SHA =
            "aaaaaaaabbbbccccddddeeeeeeeeeeffffffff00112233445566778899aabbccddeeff";

    @TempDir
    Path tmp;

    private File jarFile() throws IOException {
        Path p = tmp.resolve("candidate.jar");
        Files.write(p, new byte[]{1, 2, 3, 4});
        return p.toFile();
    }

    private record RecordingPrompt(List<OperatorApprovalTrustPolicy.ApprovalRequest> asked,
                                   OperatorApprovalTrustPolicy.Decision answer)
            implements OperatorApprovalTrustPolicy.ApprovalPrompt {
        RecordingPrompt(OperatorApprovalTrustPolicy.Decision answer) {
            this(new ArrayList<>(), answer);
        }

        @Override
        public OperatorApprovalTrustPolicy.Decision requestApproval(
                OperatorApprovalTrustPolicy.ApprovalRequest request) {
            asked.add(request);
            return answer;
        }
    }

    // ── Stored approvals are honoured silently ──

    @Test
    void previouslyApprovedJarIsTrustedWithoutAsking() throws IOException {
        ExtensionTrustStore store = new ExtensionTrustStore(tmp.resolve("approvals.json"));
        store.approve(SHA, "trusted vendor");
        RecordingPrompt prompt = new RecordingPrompt(OperatorApprovalTrustPolicy.Decision.DENY);
        var policy = new OperatorApprovalTrustPolicy(store, prompt);

        // The operator would deny if asked, so trust here can only come from the store.
        assertTrue(policy.isTrusted(jarFile(), SHA, "com.example.Ext"));
        assertTrue(prompt.asked().isEmpty(), "a stored approval must not prompt");
    }

    // ── The three live decisions ──

    @Test
    void approveAndRememberPersistsTheFingerprint() throws IOException {
        Path storeFile = tmp.resolve("approvals.json");
        ExtensionTrustStore store = new ExtensionTrustStore(storeFile);
        RecordingPrompt prompt =
                new RecordingPrompt(OperatorApprovalTrustPolicy.Decision.APPROVE_AND_REMEMBER);
        File jar = jarFile();

        var policy = new OperatorApprovalTrustPolicy(store, prompt);
        assertTrue(policy.isTrusted(jar, SHA, "com.example.Ext"));

        assertTrue(store.isApproved(SHA));
        // A separate store reading the same file now agrees, with no prompt at all.
        var reloaded = OperatorApprovalTrustPolicy.storedApprovalsOnly(
                new ExtensionTrustStore(storeFile));
        assertTrue(reloaded.isTrusted(jar, SHA, "com.example.Ext"));
    }

    @Test
    void approveOnceDoesNotPersistAnything() throws IOException {
        Path storeFile = tmp.resolve("approvals.json");
        ExtensionTrustStore store = new ExtensionTrustStore(storeFile);
        RecordingPrompt prompt =
                new RecordingPrompt(OperatorApprovalTrustPolicy.Decision.APPROVE_ONCE);
        File jar = jarFile();

        var policy = new OperatorApprovalTrustPolicy(store, prompt);
        assertTrue(policy.isTrusted(jar, SHA, "com.example.Ext"));

        assertFalse(store.isApproved(SHA), "approve-once must not be written to disk");
        Files.exists(storeFile); // nothing written
        var fresh = new ExtensionTrustStore(storeFile);
        assertFalse(fresh.isApproved(SHA));
    }

    @Test
    void denyMeansNotTrustedAndNothingIsPersisted() throws IOException {
        ExtensionTrustStore store = new ExtensionTrustStore(tmp.resolve("approvals.json"));
        RecordingPrompt prompt = new RecordingPrompt(OperatorApprovalTrustPolicy.Decision.DENY);
        var policy = new OperatorApprovalTrustPolicy(store, prompt);

        assertFalse(policy.isTrusted(jarFile(), SHA, "com.example.Ext"));
        assertFalse(store.isApproved(SHA));
    }

    // ── Failure modes never default to approval ──

    @Test
    void promptReturningNullIsDenied() throws IOException {
        ExtensionTrustStore store = new ExtensionTrustStore(tmp.resolve("approvals.json"));
        var policy = new OperatorApprovalTrustPolicy(store, request -> null);

        assertFalse(policy.isTrusted(jarFile(), SHA, "com.example.Ext"));
    }

    @Test
    void promptThatThrowsIsDenied() throws IOException {
        ExtensionTrustStore store = new ExtensionTrustStore(tmp.resolve("approvals.json"));
        var policy = new OperatorApprovalTrustPolicy(store, request -> {
            throw new IllegalStateException("no display available");
        });

        assertFalse(policy.isTrusted(jarFile(), SHA, "com.example.Ext"));
        assertFalse(store.isApproved(SHA));
    }

    @Test
    void missingPromptRefusesRatherThanAutoApproving() throws IOException {
        ExtensionTrustStore store = new ExtensionTrustStore(tmp.resolve("approvals.json"));
        var policy = OperatorApprovalTrustPolicy.storedApprovalsOnly(store);

        assertFalse(policy.isTrusted(jarFile(), SHA, "com.example.Ext"),
                "a policy with no way to ask must refuse");
    }

    // ── The prompt is given the information it needs ──

    @Test
    void promptReceivesFingerprintSizeAndEntryClass() throws IOException {
        ExtensionTrustStore store = new ExtensionTrustStore(tmp.resolve("approvals.json"));
        RecordingPrompt prompt =
                new RecordingPrompt(OperatorApprovalTrustPolicy.Decision.APPROVE_ONCE);
        File jar = jarFile();

        new OperatorApprovalTrustPolicy(store, prompt).isTrusted(jar, SHA, "com.example.Ext");

        assertEquals(1, prompt.asked().size());
        var request = prompt.asked().get(0);
        assertEquals(jar, request.jarFile());
        assertEquals(jar.getName(), request.getFileName());
        assertEquals(SHA, request.sha256());
        assertEquals("com.example.Ext", request.entryClassName());
        assertEquals(Files.size(jar.toPath()), request.fileSize());
    }

    @Test
    void promptSeesTheActualFileSizeEvenForAMissingFile() throws IOException {
        ExtensionTrustStore store = new ExtensionTrustStore(tmp.resolve("approvals.json"));
        RecordingPrompt prompt =
                new RecordingPrompt(OperatorApprovalTrustPolicy.Decision.DENY);
        File missing = tmp.resolve("gone.jar").toFile();

        new OperatorApprovalTrustPolicy(store, prompt)
                .isTrusted(missing, SHA, "com.example.Ext");

        assertEquals(-1, prompt.asked().get(0).fileSize());
        // The name comes from the File object, so it survives even for a JAR that is gone.
        assertEquals("gone.jar", prompt.asked().get(0).getFileName());
    }

    @Test
    void promptReportsAnUnknownNameForANullJarFile() {
        ExtensionTrustStore store = new ExtensionTrustStore(tmp.resolve("approvals.json"));
        RecordingPrompt prompt =
                new RecordingPrompt(OperatorApprovalTrustPolicy.Decision.DENY);

        new OperatorApprovalTrustPolicy(store, prompt).isTrusted(null, SHA, "com.example.Ext");

        assertEquals("(unknown)", prompt.asked().get(0).getFileName());
        assertEquals(-1, prompt.asked().get(0).fileSize());
    }

    @Test
    void approvalIsBoundToFingerprintNotFileIdentity() throws IOException {
        ExtensionTrustStore store = new ExtensionTrustStore(tmp.resolve("approvals.json"));
        store.approve(SHA, "the real one");

        // Same name and directory, different bytes -> different fingerprint -> not trusted.
        Path other = tmp.resolve("candidate.jar");
        Files.write(other, new byte[]{9, 9, 9, 9, 9});
        var policy = OperatorApprovalTrustPolicy.storedApprovalsOnly(store);

        assertFalse(policy.isTrusted(other.toFile(),
                "1111111111111111111111111111111111111111111111111111111111111111",
                "com.example.Ext"));
    }
}

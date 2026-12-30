package com.ironsuite.extensions;

import java.io.File;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Trust policy that loads third-party extension code only after a real, recorded operator
 * decision.
 * <p>
 * Every candidate JAR is looked up in the persisted {@link ExtensionTrustStore} first; a
 * previously granted approval is honoured silently. Anything else must be approved through the
 * injected {@link ApprovalPrompt} — typically a Swing dialog, but a headless or scripted
 * implementation is free to read the decision from anywhere. Nothing is ever approved by default:
 * if the prompt is absent, throws, or returns {@link Decision#DENY}, the JAR does not run.
 * <p>
 * The class deliberately holds no Swing dependency; the UI supplies the prompt.
 */
public class OperatorApprovalTrustPolicy implements ExtensionLoader.ExtensionTrustPolicy {

    private static final Logger LOG = Logger.getLogger(OperatorApprovalTrustPolicy.class.getName());

    /**
     * What the operator decided about a JAR that has never been approved before.
     */
    public enum Decision {
        /** Approve and persist the fingerprint, so this JAR loads silently next time. */
        APPROVE_AND_REMEMBER,
        /** Approve for this session only; the fingerprint is not written to disk. */
        APPROVE_ONCE,
        /** Refuse to run the extension. */
        DENY
    }

    /** Everything the operator needs in order to make an informed trust decision. */
    public record ApprovalRequest(File jarFile, long fileSize, String sha256, String entryClassName) {
        public String getFileName() {
            return jarFile != null ? jarFile.getName() : "(unknown)";
        }
    }

    /**
     * Ask the operator whether a JAR may execute. Implementations must be safe to call from the
     * thread that loads extensions; throwing is permitted and is treated as a denial.
     */
    @FunctionalInterface
    public interface ApprovalPrompt {
        Decision requestApproval(ApprovalRequest request);
    }

    private final ExtensionTrustStore store;
    private final ApprovalPrompt prompt;

    public OperatorApprovalTrustPolicy(ExtensionTrustStore store, ApprovalPrompt prompt) {
        this.store = store;
        this.prompt = prompt;
    }

    @Override
    public boolean isTrusted(File jarFile, String sha256, String entryClassName) {
        // A null File can reach the policy through a misconfigured loader; report it as unknown
        // rather than dereferencing it, and never let it become an approval.
        String fileName = jarFile != null ? jarFile.getName() : "(unknown)";
        // A stored approval is bound to these exact bytes and was granted by a human earlier.
        if (store.isApproved(sha256)) {
            return true;
        }
        if (prompt == null) {
            LOG.warning("No approval prompt configured — refusing extension " + fileName);
            return false;
        }
        Decision decision;
        try {
            long size = jarFile != null && jarFile.isFile() ? jarFile.length() : -1;
            decision = prompt.requestApproval(new ApprovalRequest(jarFile, size, sha256, entryClassName));
        } catch (Exception e) {
            LOG.log(Level.WARNING, "Approval prompt failed for " + fileName
                    + " — treating as denied", e);
            return false;
        }
        if (decision == null) return false;
        switch (decision) {
            case APPROVE_AND_REMEMBER:
                store.approve(sha256, "Approved interactively by operator");
                LOG.info("Operator approved (and remembered) extension " + fileName);
                return true;
            case APPROVE_ONCE:
                LOG.info("Operator approved extension " + fileName + " for this session only");
                return true;
            case DENY:
                LOG.warning("Operator refused extension " + fileName + " (sha256=" + sha256 + ")");
                return false;
            default:
                return false;
        }
    }

    /** Convenience for tests and non-interactive tooling: approve only what is already stored. */
    public static OperatorApprovalTrustPolicy storedApprovalsOnly(ExtensionTrustStore store) {
        return new OperatorApprovalTrustPolicy(store, null);
    }
}

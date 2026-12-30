package com.ironsuite.ui.extensions;

import com.ironsuite.extensions.OperatorApprovalTrustPolicy;

import javax.swing.*;
import java.awt.*;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Asks the operator — in a real Swing dialog — whether an extension JAR may execute.
 * <p>
 * The trust policy calls this from the thread that loads the extension, which is not the EDT, so
 * the dialog is marshalled onto the EDT with {@link SwingUtilities#invokeAndWait}. While the
 * dialog is up the load thread blocks; that is intended, since loading cannot proceed before the
 * decision arrives. Any failure (interrupted invoke, closed dialog) is treated as a denial.
 */
public class SwingApprovalPrompt implements OperatorApprovalTrustPolicy.ApprovalPrompt {

    private static final String APPROVE_REMEMBER = "Approve & Remember";
    private static final String APPROVE_ONCE = "Approve Once";
    private static final String REFUSE = "Refuse";

    private final Component parent;

    public SwingApprovalPrompt(Component parent) {
        this.parent = parent;
    }

    @Override
    public OperatorApprovalTrustPolicy.Decision requestApproval(
            OperatorApprovalTrustPolicy.ApprovalRequest request) {
        if (EventQueue.isDispatchThread()) {
            return showDialog(request);
        }
        AtomicReference<OperatorApprovalTrustPolicy.Decision> result =
                new AtomicReference<>(OperatorApprovalTrustPolicy.Decision.DENY);
        try {
            SwingUtilities.invokeAndWait(() -> result.set(showDialog(request)));
        } catch (Exception e) {
            // Interrupted or the dialog could not be shown: never default to approval.
            return OperatorApprovalTrustPolicy.Decision.DENY;
        }
        return result.get();
    }

    private OperatorApprovalTrustPolicy.Decision showDialog(
            OperatorApprovalTrustPolicy.ApprovalRequest request) {
        String message = """
                IronSuite is about to load and execute third-party code:
                ────────────────────────────────────────────
                File:      %s
                Size:      %,d bytes
                Class:     %s
                SHA-256:   %s
                ────────────────────────────────────────────
                Only approve extensions from a source you trust. Loading executes the
                JAR inside this process, with full access to your network, files and
                captured traffic.
                """.formatted(request.getFileName(), Math.max(0, request.fileSize()),
                request.entryClassName(), request.sha256());

        JTextArea text = new JTextArea(message);
        text.setEditable(false);
        text.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        text.setBackground(null);

        int choice = JOptionPane.showOptionDialog(
                parent,
                text,
                "Approve extension?",
                JOptionPane.YES_NO_CANCEL_OPTION,
                JOptionPane.WARNING_MESSAGE,
                null,
                new String[]{APPROVE_REMEMBER, APPROVE_ONCE, REFUSE},
                REFUSE);

        if (choice == 0) return OperatorApprovalTrustPolicy.Decision.APPROVE_AND_REMEMBER;
        if (choice == 1) return OperatorApprovalTrustPolicy.Decision.APPROVE_ONCE;
        return OperatorApprovalTrustPolicy.Decision.DENY;
    }
}

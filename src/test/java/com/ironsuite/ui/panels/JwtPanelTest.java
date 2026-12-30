package com.ironsuite.ui.panels;

import org.junit.jupiter.api.Test;

import javax.swing.SwingUtilities;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for {@link JwtPanel} wiring.
 *
 * <p>The two pure helpers — {@link JwtPanel#expiryStatus} and {@link JwtPanel#defaultSecrets} — are
 * verified directly. Wiring is proven by constructing the panel on the EDT and clicking Decode: the
 * default (canonical HS256) token must populate the header, payload and signature views, which only
 * happens if the button is bound to the analyzer. {@code exp} is read as a Double to match Gson's
 * numeric typing.
 */
class JwtPanelTest {

    @Test
    void expiryStatusReportsExpiredValidAndMissing() {
        assertTrue(JwtPanel.expiryStatus(Map.of("exp", 100.0), 200L).startsWith("EXPIRED"));
        assertTrue(JwtPanel.expiryStatus(Map.of("exp", 300.0), 200L).startsWith("Valid"));
        assertTrue(JwtPanel.expiryStatus(Map.of(), 200L).contains("does not expire"));
        assertTrue(JwtPanel.expiryStatus(Map.of("exp", "bogus"), 200L).startsWith("Invalid"));
    }

    @Test
    void defaultSecretsPrependsTheExtraAndDeduplicates() {
        List<String> withExtra = JwtPanel.defaultSecrets("hunter2");
        assertEquals("hunter2", withExtra.get(0), "the operator's secret is tried first");
        assertTrue(withExtra.contains("your-256-bit-secret"), "built-ins are retained");

        assertEquals(1, JwtPanel.defaultSecrets("secret").stream().filter("secret"::equals).count(),
                "an extra already in the list is not duplicated");
        assertEquals("secret", JwtPanel.defaultSecrets("   ").get(0),
                "a blank extra is ignored, base list unchanged");
    }

    @Test
    void decodeButtonPopulatesTheDecodedViews() throws Exception {
        boolean[] wired = new boolean[1];
        String[] out = new String[3];

        SwingUtilities.invokeAndWait(() -> {
            JwtPanel p = new JwtPanel();
            wired[0] = p.decodeBtn.getActionListeners().length > 0
                    && p.noneBtn.getActionListeners().length > 0
                    && p.confuseBtn.getActionListeners().length > 0
                    && p.bruteBtn.getActionListeners().length > 0
                    && p.resignBtn.getActionListeners().length > 0
                    && p.expireBtn.getActionListeners().length > 0;
            p.decodeBtn.doClick(); // synchronous on the EDT
            out[0] = p.headerArea.getText();
            out[1] = p.payloadArea.getText();
            out[2] = p.sigArea.getText();
        });

        assertTrue(wired[0], "Decode + all five attack buttons must be wired");
        assertTrue(out[0].contains("HS256"), "header view populated");
        assertTrue(out[1].contains("John Doe"), "payload view populated");
        assertTrue(out[2].contains("32 bytes"), "signature view populated");
    }
}

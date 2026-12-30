package com.ironsuite.core;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLContext;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests the upstream-TLS policy.
 * <p>
 * IronSuite is a MITM proxy, so it legitimately needs to reach targets presenting
 * self-signed or expired certificates -- but that must be an explicit, per-install
 * decision, never the default and never global. These tests pin that contract.
 * <p>
 * Deliberately limited to the policy surface: nothing here generates or persists a
 * CA, so the suite does not write into the user's home directory.
 */
class SSLContextManagerTest {

    private SSLContextManager ssl;

    @BeforeEach
    void setUp() {
        ssl = SSLContextManager.getInstance();
        ssl.setAllowInsecureUpstreamTls(false);
    }

    @AfterEach
    void tearDown() {
        // Singleton: never leave the insecure flag set for other tests.
        ssl.setAllowInsecureUpstreamTls(false);
    }

    @Test
    void upstreamValidationIsOnByDefault() {
        assertFalse(ssl.isAllowInsecureUpstreamTls(),
                "certificate validation must be enabled unless explicitly disabled");
    }

    @Test
    void upstreamContextIsAvailableWithoutGeneratingACa() {
        // Snapshot before: the singleton CA may already exist from other test classes.
        boolean caBeforeCall = ssl.isCAGenerated();
        SSLContext ctx = ssl.createUpstreamClientSSLContext();
        assertNotNull(ctx);
        assertNotNull(ctx.getSocketFactory());
        // The validating context uses the JVM trust store, so it needs no CA of ours.
        assertEquals(caBeforeCall, ssl.isCAGenerated(),
                "creating an upstream client context must not trigger CA generation");
    }

    @Test
    void validatingContextIsCachedRatherThanRebuiltPerRequest() {
        SSLContext first = ssl.createUpstreamClientSSLContext();
        SSLContext second = ssl.createUpstreamClientSSLContext();
        assertSame(first, second, "per-request SSLContext construction is expensive");
    }

    @Test
    void insecureContextIsOnlyReachableAfterExplicitOptIn() {
        SSLContext validating = ssl.createUpstreamClientSSLContext();

        ssl.setAllowInsecureUpstreamTls(true);
        assertTrue(ssl.isAllowInsecureUpstreamTls());
        SSLContext insecure = ssl.createUpstreamClientSSLContext();
        assertNotNull(insecure);
        assertNotSame(validating, insecure,
                "the opt-in must hand back a different, trust-all context");

        // And the switch is reversible: turning it off restores validation.
        ssl.setAllowInsecureUpstreamTls(false);
        assertFalse(ssl.isAllowInsecureUpstreamTls());
        assertSame(validating, ssl.createUpstreamClientSSLContext());
    }

    @Test
    void togglingIsIdempotent() {
        assertDoesNotThrow(() -> {
            ssl.setAllowInsecureUpstreamTls(false);
            ssl.setAllowInsecureUpstreamTls(true);
            ssl.setAllowInsecureUpstreamTls(true);
            ssl.setAllowInsecureUpstreamTls(false);
            ssl.setAllowInsecureUpstreamTls(false);
        });
        assertFalse(ssl.isAllowInsecureUpstreamTls());
    }
}

package com.ironsuite.core;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link ScopeManager}.
 *
 * <p>{@code ScopeManager} is a process-wide singleton with mutable state, so
 * every test clears rules before and after to stay isolated.
 *
 * <p>Include rules are anchored to the start of the URL; the
 * {@code includeMatching_isAnchored*} tests assert that embedding an in-scope
 * URL inside a request to an out-of-scope host cannot bypass scope.
 */
class ScopeManagerTest {

    private final ScopeManager scope = ScopeManager.getInstance();

    @BeforeEach
    void resetBefore() {
        scope.clearRules();
    }

    @AfterEach
    void resetAfter() {
        scope.clearRules();
    }

    @Test
    void noRules_meansNothingIsInScope() {
        assertFalse(scope.hasRules());
        assertFalse(scope.isInScope("http://example.com/"));
    }

    @Test
    void includeRule_matchesInAndOutOfScope() {
        scope.addIncludeRule("https?://example\\.com/.*");
        assertTrue(scope.isInScope("http://example.com/path"));
        assertTrue(scope.isInScope("https://example.com/other"));
        assertFalse(scope.isInScope("http://other.com/path"));
    }

    @Test
    void excludeRule_overridesInclude() {
        scope.addIncludeRule("https?://example\\.com/.*");
        scope.addExcludeRule("/admin");

        assertTrue(scope.isInScope("http://example.com/home"));
        assertFalse(scope.isInScope("http://example.com/admin"));
    }

    @Test
    void addHostToScope_matchesHostExactlyWithPortsAndPaths() {
        scope.addHostToScope("example.com");

        assertTrue(scope.isInScope("http://example.com/"));
        assertTrue(scope.isInScope("https://example.com:8443/path"));
        assertFalse(scope.isInScope("http://evil.com/"));
        // A look-alike host must NOT be considered in scope.
        assertFalse(scope.isInScope("http://example.com.evil.com/"));
    }

    @Test
    void ruleManagement_addRemoveCountAndClear() {
        scope.addIncludeRule("inc1");
        scope.addExcludeRule("exc1");

        assertTrue(scope.hasRules());
        assertEquals(2, scope.getRuleCount());
        assertEquals(List.of("inc1"), scope.getIncludeRules());
        assertEquals(List.of("exc1"), scope.getExcludeRules());

        scope.removeIncludeRule("inc1");
        assertEquals(0, scope.getIncludeRules().size());
        assertEquals(1, scope.getRuleCount());

        scope.clearRules();
        assertFalse(scope.hasRules());
        assertEquals(0, scope.getRuleCount());
    }

    @Test
    void nullAndEmptyInputsAreSafe() {
        scope.addIncludeRule("https?://example\\.com/.*");

        assertFalse(scope.isInScope(null));
        assertFalse(scope.isInScope(""));

        // Adding null/empty rules is a no-op.
        scope.addIncludeRule(null);
        scope.addIncludeRule("");
        assertEquals(1, scope.getIncludeRules().size());
    }

    @Test
    void getIncludeRules_isUnmodifiable() {
        scope.addIncludeRule("inc1");
        List<String> rules = scope.getIncludeRules();
        assertThrows(UnsupportedOperationException.class, () -> rules.add("inc2"));
    }

    @Test
    void includeMatching_isAnchoredAtUrlStart_soEmbeddedUrlsDoNotBypassScope() {
        scope.addHostToScope("example.com");

        // A request to an out-of-scope host must NOT become in-scope merely by
        // embedding an in-scope URL in the query string (scope-bypass hardening).
        assertFalse(scope.isInScope("http://evil.com/?next=http://example.com/"));
        assertFalse(scope.isInScope("http://evil.com/redirect?u=https://example.com:8443/a"));

        // The genuine in-scope host is still in scope.
        assertTrue(scope.isInScope("http://example.com/"));
    }

    @Test
    void includeMatching_customRegexIsAlsoAnchored() {
        scope.addIncludeRule("https?://example\\.com/.*");

        assertTrue(scope.isInScope("http://example.com/ok"));
        // Out-of-scope host with an in-scope URL embedded in the query is rejected.
        assertFalse(scope.isInScope("http://attacker.example/?x=http://example.com/ok"));
    }
}

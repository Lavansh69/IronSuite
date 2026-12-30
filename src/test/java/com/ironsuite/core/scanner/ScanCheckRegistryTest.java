package com.ironsuite.core.scanner;

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for {@link ScanCheckRegistry} — the fixed, explicitly-instantiated set of checks the
 * active scanner drives. These are pure in-memory assertions (no network, no scanning).
 */
class ScanCheckRegistryTest {

    @Test
    void defaultRegistryHasTwentyFiveChecksAllEnabled() {
        ScanCheckRegistry registry = new ScanCheckRegistry();
        assertEquals(25, registry.size(), "the built-in registry should expose 25 checks");
        assertEquals(25, registry.getChecks().size());
        assertEquals(25, registry.getEnabledChecks().size(),
                "every built-in check should be enabled by default");
    }

    @Test
    void everyCheckHasAUniqueNonBlankName() {
        ScanCheckRegistry registry = new ScanCheckRegistry();
        Set<String> names = new HashSet<>();
        for (ScanCheck c : registry.getChecks()) {
            assertNotNull(c.getName(), "check name must not be null");
            assertFalse(c.getName().isBlank(), "check name must not be blank");
            assertTrue(names.add(c.getName()), "duplicate check name: " + c.getName());
        }
        assertEquals(25, names.size());
    }

    @Test
    void disablingACheckRemovesItFromEnabledButNotFromAll() {
        ScanCheckRegistry registry = new ScanCheckRegistry();
        ScanCheck first = registry.getChecks().get(0);
        first.setEnabled(false);
        try {
            assertEquals(24, registry.getEnabledChecks().size(),
                    "a disabled check should drop out of the enabled set");
            assertEquals(25, registry.getChecks().size(),
                    "disabling must not remove the check from the full list");
            assertFalse(registry.getEnabledChecks().contains(first));
        } finally {
            first.setEnabled(true); // restore shared instance state
        }
    }

    @Test
    void getChecksListIsUnmodifiable() {
        ScanCheckRegistry registry = new ScanCheckRegistry();
        assertThrows(UnsupportedOperationException.class,
                () -> registry.getChecks().add(new SqliScanCheck()),
                "the registry's check list must be immutable to callers");
    }

    @Test
    void getByNameFindsAKnownCheckAndReturnsNullOtherwise() {
        ScanCheckRegistry registry = new ScanCheckRegistry();
        assertNotNull(registry.getByName("SQL Injection"), "SQL Injection check should be present");
        assertNull(registry.getByName("No Such Check"));
        assertNull(registry.getByName(null));
    }

    @Test
    void customListConstructorHonoursExactlyTheSuppliedChecksAndDropsNulls() {
        List<ScanCheck> supplied = new ArrayList<>();
        supplied.add(new SqliScanCheck());
        supplied.add(null); // must be dropped, not stored
        ScanCheckRegistry registry = new ScanCheckRegistry(supplied);
        assertEquals(1, registry.size());
        assertEquals("SQL Injection", registry.getChecks().get(0).getName());
    }
}

package com.ironsuite.core.scanner;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Canonical registry of the built-in {@link ScanCheck} implementations.
 * <p>
 * The active-scan scheduler ({@code ScannerEngine.scanActive}) drives the checks returned by
 * {@link #getEnabledChecks()}. Checks are instantiated explicitly here — no classpath scanning
 * and no reflection — so the exact set of code that may run during a scan is fixed and
 * auditable. Nothing outside this list can be executed as a scan check.
 */
public final class ScanCheckRegistry {

    private final List<ScanCheck> checks;

    /** Builds a registry populated with every built-in check, each enabled by default. */
    public ScanCheckRegistry() {
        this(defaultChecks());
    }

    /**
     * Builds a registry from a caller-supplied list of checks. Chiefly for tests that want to
     * drive the scheduler with a single, controlled check. Null entries are dropped and the
     * resulting list is unmodifiable.
     */
    public ScanCheckRegistry(List<ScanCheck> checks) {
        List<ScanCheck> copy = new ArrayList<>();
        if (checks != null) {
            for (ScanCheck c : checks) {
                if (c != null) copy.add(c);
            }
        }
        this.checks = Collections.unmodifiableList(copy);
    }

    private static List<ScanCheck> defaultChecks() {
        List<ScanCheck> c = new ArrayList<>();
        // Injection / payload-sending checks first.
        c.add(new SqliScanCheck());
        c.add(new XssScanCheck());
        c.add(new CommandInjectionCheck());
        c.add(new NoSqlInjectionCheck());
        c.add(new SstiScanCheck());
        c.add(new XxeScanCheck());
        c.add(new SsrfScanCheck());
        c.add(new DirectoryTraversalCheck());
        c.add(new FileInclusionCheck());
        c.add(new CrlfInjectionCheck());
        c.add(new OpenRedirectCheck());
        c.add(new HostHeaderCheck());
        c.add(new PrototypePollutionCheck());
        c.add(new FileUploadCheck());
        c.add(new RequestSmugglingCheck());
        // Configuration / response-analysis checks.
        c.add(new CorsMisconfigCheck());
        c.add(new HeaderMisconfigCheck());
        c.add(new ClickjackingCheck());
        c.add(new CookieSecurityCheck());
        c.add(new CachePoisoningCheck());
        c.add(new InfoDisclosureCheck());
        c.add(new SensitiveDataCheck());
        c.add(new IdorCheck());
        c.add(new AuthenticationCheck());
        c.add(new JwtVulnCheck());
        return c;
    }

    /** All registered checks, in a stable order (unmodifiable). */
    public List<ScanCheck> getChecks() {
        return checks;
    }

    /** Only the checks currently enabled, in registry order. */
    public List<ScanCheck> getEnabledChecks() {
        return checks.stream().filter(ScanCheck::isEnabled).collect(Collectors.toList());
    }

    /** The check with the given name, or {@code null} if none matches. */
    public ScanCheck getByName(String name) {
        if (name == null) return null;
        for (ScanCheck c : checks) {
            if (name.equals(c.getName())) return c;
        }
        return null;
    }

    /** Total number of registered checks. */
    public int size() {
        return checks.size();
    }
}

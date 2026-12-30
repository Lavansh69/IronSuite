package com.ironsuite.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Manages URL scope rules for IronSuite security testing.
 * Determines which URLs are in-scope based on include and exclude regex patterns.
 * <p>
 * A URL is considered in scope if:
 * <ol>
 *   <li>At least one include rule exists AND the URL matches at least one include rule.
 *       Include rules are matched from the <em>start</em> of the URL (anchored), so an
 *       out-of-scope host cannot be pulled into scope by embedding an in-scope URL
 *       elsewhere in the string.</li>
 *   <li>The URL does NOT match any exclude rule. Exclude rules match anywhere in the
 *       URL (substring semantics).</li>
 * </ol>
 * Thread-safe singleton.
 */
public final class ScopeManager {

    private static final Logger LOG = Logger.getLogger(ScopeManager.class.getName());

    private static volatile ScopeManager instance;

    private final CopyOnWriteArrayList<ScopeRule> includeRules = new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<ScopeRule> excludeRules = new CopyOnWriteArrayList<>();

    /**
     * Internal holder for a compiled regex scope rule.
     */
    private record ScopeRule(String regex, Pattern pattern) {}

    private ScopeManager() {}

    /**
     * Test-only isolated instance. Avoids tests mutating the shared singleton's rule set, which
     * would leak into any other test relying on the default-deny state.
     */
    static ScopeManager newTestInstance() {
        return new ScopeManager();
    }

    /**
     * Get the singleton instance.
     */
    public static ScopeManager getInstance() {
        if (instance == null) {
            synchronized (ScopeManager.class) {
                if (instance == null) {
                    instance = new ScopeManager();
                }
            }
        }
        return instance;
    }

    /**
     * Check if a URL is in scope.
     *
     * @param url the URL to test
     * @return true if the URL is in scope
     */
    public boolean isInScope(String url) {
        if (url == null || url.isEmpty()) return false;

        // If no include rules, nothing is in scope
        if (includeRules.isEmpty()) return false;

        // Must match at least one include rule
        boolean included = false;
        for (ScopeRule rule : includeRules) {
            try {
                // Include rules are anchored to the START of the URL (lookingAt), so an
                // out-of-scope host cannot be pulled into scope by embedding an in-scope
                // URL elsewhere in the string (e.g. ?next=https://in-scope/). Exclude
                // rules below intentionally use find() to preserve substring semantics.
                if (rule.pattern().matcher(url).lookingAt()) {
                    included = true;
                    break;
                }
            } catch (Exception e) {
                LOG.log(Level.FINE, "Error matching include rule: " + rule.regex(), e);
            }
        }
        if (!included) return false;

        // Must NOT match any exclude rule
        for (ScopeRule rule : excludeRules) {
            try {
                if (rule.pattern().matcher(url).find()) {
                    return false;
                }
            } catch (Exception e) {
                LOG.log(Level.FINE, "Error matching exclude rule: " + rule.regex(), e);
            }
        }

        return true;
    }

    /**
     * Add an include rule (regex pattern).
     * <p>
     * When testing scope the pattern is matched from the start of the URL (see
     * {@link #isInScope(String)}), so patterns should begin at the scheme/host
     * (e.g. {@code https?://example\.com/.*}). Bare-substring patterns will not
     * match because matching is anchored.
     *
     * @param regex the regex pattern for URLs to include
     * @throws PatternSyntaxException if the regex is invalid
     */
    public void addIncludeRule(String regex) {
        if (regex == null || regex.isEmpty()) return;
        Pattern compiled = Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
        includeRules.add(new ScopeRule(regex, compiled));
        LOG.info("Added include scope rule: " + regex);
    }

    /**
     * Add an exclude rule (regex pattern).
     *
     * @param regex the regex pattern for URLs to exclude
     * @throws PatternSyntaxException if the regex is invalid
     */
    public void addExcludeRule(String regex) {
        if (regex == null || regex.isEmpty()) return;
        Pattern compiled = Pattern.compile(regex, Pattern.CASE_INSENSITIVE);
        excludeRules.add(new ScopeRule(regex, compiled));
        LOG.info("Added exclude scope rule: " + regex);
    }

    /**
     * Remove a specific include rule.
     *
     * @param regex the regex string to remove
     */
    public void removeIncludeRule(String regex) {
        includeRules.removeIf(rule -> rule.regex().equals(regex));
        LOG.info("Removed include scope rule: " + regex);
    }

    /**
     * Remove a specific exclude rule.
     *
     * @param regex the regex string to remove
     */
    public void removeExcludeRule(String regex) {
        excludeRules.removeIf(rule -> rule.regex().equals(regex));
        LOG.info("Removed exclude scope rule: " + regex);
    }

    /**
     * Get all include rule patterns as strings.
     */
    public List<String> getIncludeRules() {
        List<String> result = new ArrayList<>();
        for (ScopeRule rule : includeRules) {
            result.add(rule.regex());
        }
        return Collections.unmodifiableList(result);
    }

    /**
     * Get all exclude rule patterns as strings.
     */
    public List<String> getExcludeRules() {
        List<String> result = new ArrayList<>();
        for (ScopeRule rule : excludeRules) {
            result.add(rule.regex());
        }
        return Collections.unmodifiableList(result);
    }

    /**
     * Remove all include and exclude rules.
     */
    public void clearRules() {
        includeRules.clear();
        excludeRules.clear();
        LOG.info("Cleared all scope rules");
    }

    /**
     * Check if any scope rules have been defined.
     */
    public boolean hasRules() {
        return !includeRules.isEmpty() || !excludeRules.isEmpty();
    }

    /**
     * Get the total number of rules (include + exclude).
     */
    public int getRuleCount() {
        return includeRules.size() + excludeRules.size();
    }

    /**
     * Add a simple host-based include rule (convenience method).
     * Creates a regex that matches the given host in any URL.
     *
     * @param host the hostname (e.g., "example.com")
     */
    public void addHostToScope(String host) {
        if (host == null || host.isEmpty()) return;
        String escaped = Pattern.quote(host);
        addIncludeRule("https?://" + escaped + "(:\\d+)?(/|$)");
    }

    @Override
    public String toString() {
        return "ScopeManager{includes=%d, excludes=%d}".formatted(includeRules.size(), excludeRules.size());
    }
}

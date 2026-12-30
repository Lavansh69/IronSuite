package com.ironsuite.core;

import java.util.*;
import java.util.concurrent.*;
import java.util.regex.*;

/**
 * Proxy traffic filter and modification engine.
 * Provides intercept filters and match/replace rules for in-transit HTTP modification.
 */
public class ProxyFilterEngine {

    // ── Filter Types ──
    public enum FilterType { SCOPE, MIME_TYPE, STATUS_CODE, FILE_EXTENSION, METHOD, HEADER_REGEX, BODY_REGEX, URL_REGEX }
    public enum FilterAction { INTERCEPT, FORWARD, DROP }
    public enum RuleType { REQUEST_HEADER, REQUEST_BODY, RESPONSE_HEADER, RESPONSE_BODY, URL }

    // ── Data Records ──
    public record InterceptFilter(String name, boolean enabled, FilterType type, String pattern, FilterAction action) {}

    public record MatchReplaceRule(String name, boolean enabled, RuleType type, String matchRegex, String replaceString, boolean isRegex) {}

    // ── State ──
    private final List<InterceptFilter> filters = new CopyOnWriteArrayList<>();
    private final List<MatchReplaceRule> rules = new CopyOnWriteArrayList<>();
    private static volatile ProxyFilterEngine instance;

    private ProxyFilterEngine() {
        // Default filters
        filters.add(new InterceptFilter("Images", true, FilterType.MIME_TYPE, "image/.*", FilterAction.FORWARD));
        filters.add(new InterceptFilter("CSS", true, FilterType.MIME_TYPE, "text/css", FilterAction.FORWARD));
        filters.add(new InterceptFilter("JavaScript", true, FilterType.FILE_EXTENSION, "\\.(js|map)$", FilterAction.FORWARD));
        filters.add(new InterceptFilter("Fonts", true, FilterType.FILE_EXTENSION, "\\.(woff2?|ttf|eot|otf)$", FilterAction.FORWARD));
    }

    public static ProxyFilterEngine getInstance() {
        if (instance == null) {
            synchronized (ProxyFilterEngine.class) {
                if (instance == null) instance = new ProxyFilterEngine();
            }
        }
        return instance;
    }

    // ── Intercept Decision ──

    /**
     * Determine if a request should be intercepted based on filter rules.
     * First matching enabled filter determines the action.
     * If no filter matches, default is INTERCEPT.
     */
    public FilterAction shouldIntercept(HttpRequestResponse req) {
        for (InterceptFilter filter : filters) {
            if (!filter.enabled()) continue;
            if (matchesFilter(req, filter)) {
                return filter.action();
            }
        }
        return FilterAction.INTERCEPT; // Default: intercept
    }

    private boolean matchesFilter(HttpRequestResponse req, InterceptFilter filter) {
        try {
            return switch (filter.type()) {
                case URL_REGEX -> req.getUrl() != null && Pattern.matches(filter.pattern(), req.getUrl());
                case METHOD -> req.getMethod() != null && req.getMethod().equalsIgnoreCase(filter.pattern());
                case STATUS_CODE -> String.valueOf(req.getStatusCode()).matches(filter.pattern());
                case MIME_TYPE -> req.getMimeType() != null && Pattern.matches(filter.pattern(), req.getMimeType());
                case FILE_EXTENSION -> {
                    String path = req.getPath() != null ? req.getPath() : "";
                    yield Pattern.compile(filter.pattern(), Pattern.CASE_INSENSITIVE).matcher(path).find();
                }
                case HEADER_REGEX -> matchesHeaders(req.getRequestHeaders(), filter.pattern());
                case BODY_REGEX -> {
                    byte[] body = req.getRequestBody();
                    yield body != null && Pattern.compile(filter.pattern()).matcher(new String(body)).find();
                }
                case SCOPE -> {
                    try { yield ScopeManager.getInstance().isInScope(req.getUrl()); }
                    catch (Exception e) { yield false; }
                }
            };
        } catch (PatternSyntaxException e) {
            return false;
        }
    }

    private boolean matchesHeaders(Map<String, List<String>> headers, String pattern) {
        if (headers == null) return false;
        Pattern p = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE);
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            if (p.matcher(entry.getKey()).find()) return true;
            for (String val : entry.getValue()) {
                if (p.matcher(val).find()) return true;
            }
        }
        return false;
    }

    // ── Match & Replace ──

    /**
     * Apply all enabled match/replace rules to a request/response.
     * Returns the modified HttpRequestResponse.
     */
    public HttpRequestResponse applyMatchReplace(HttpRequestResponse req) {
        for (MatchReplaceRule rule : rules) {
            if (!rule.enabled()) continue;
            try {
                applyRule(req, rule);
            } catch (Exception e) {
                System.err.println("[ProxyFilter] Rule '" + rule.name() + "' failed: " + e.getMessage());
            }
        }
        return req;
    }

    private void applyRule(HttpRequestResponse req, MatchReplaceRule rule) {
        switch (rule.type()) {
            case REQUEST_HEADER -> {
                Map<String, List<String>> headers = req.getRequestHeaders();
                if (headers != null) {
                    Map<String, List<String>> modified = replaceInHeaders(headers, rule);
                    req.setRequestHeaders(modified);
                }
            }
            case REQUEST_BODY -> {
                byte[] body = req.getRequestBody();
                if (body != null) {
                    String bodyStr = new String(body);
                    String replaced = doReplace(bodyStr, rule);
                    if (!replaced.equals(bodyStr)) {
                        req.setRequestBody(replaced.getBytes());
                    }
                }
            }
            case RESPONSE_HEADER -> {
                Map<String, List<String>> headers = req.getResponseHeaders();
                if (headers != null) {
                    req.setResponseHeaders(replaceInHeaders(headers, rule));
                }
            }
            case RESPONSE_BODY -> {
                byte[] body = req.getResponseBody();
                if (body != null) {
                    String bodyStr = new String(body);
                    String replaced = doReplace(bodyStr, rule);
                    if (!replaced.equals(bodyStr)) {
                        req.setResponseBody(replaced.getBytes());
                    }
                }
            }
            case URL -> {
                String url = req.getUrl();
                if (url != null) {
                    String replaced = doReplace(url, rule);
                    if (!replaced.equals(url)) {
                        req.setUrl(replaced);
                    }
                }
            }
        }
    }

    private Map<String, List<String>> replaceInHeaders(Map<String, List<String>> headers, MatchReplaceRule rule) {
        Map<String, List<String>> result = new LinkedHashMap<>();
        for (Map.Entry<String, List<String>> entry : headers.entrySet()) {
            String key = doReplace(entry.getKey(), rule);
            List<String> values = new ArrayList<>();
            for (String val : entry.getValue()) {
                values.add(doReplace(val, rule));
            }
            result.put(key, values);
        }
        headers.clear();
        headers.putAll(result);
        return headers;
    }

    private String doReplace(String input, MatchReplaceRule rule) {
        if (rule.isRegex()) {
            return input.replaceAll(rule.matchRegex(), rule.replaceString());
        } else {
            return input.replace(rule.matchRegex(), rule.replaceString());
        }
    }

    // ── Filter Management ──

    public void addFilter(InterceptFilter filter) { filters.add(filter); }
    public void removeFilter(String name) { filters.removeIf(f -> f.name().equals(name)); }
    public List<InterceptFilter> getFilters() { return Collections.unmodifiableList(filters); }
    public void clearFilters() { filters.clear(); }

    public void moveFilterUp(int index) {
        if (index > 0 && index < filters.size()) {
            InterceptFilter f = filters.remove(index);
            filters.add(index - 1, f);
        }
    }

    public void moveFilterDown(int index) {
        if (index >= 0 && index < filters.size() - 1) {
            InterceptFilter f = filters.remove(index);
            filters.add(index + 1, f);
        }
    }

    // ── Rule Management ──

    public void addRule(MatchReplaceRule rule) { rules.add(rule); }
    public void removeRule(String name) { rules.removeIf(r -> r.name().equals(name)); }
    public List<MatchReplaceRule> getRules() { return Collections.unmodifiableList(rules); }
    public void clearRules() { rules.clear(); }
}

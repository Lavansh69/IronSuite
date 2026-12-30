package com.ironsuite.core;

import com.google.gson.*;
import com.google.gson.reflect.TypeToken;
import java.util.*;
import java.util.concurrent.*;

/**
 * Session management engine providing login macros, cookie jar, and session handling rules.
 * Maintains authentication state across all IronSuite tools.
 */
public class SessionHandler {

    // ── Cookie ──
    public record Cookie(
            String name, String value, String domain, String path,
            boolean secure, boolean httpOnly, String sameSite,
            long expiresAt // 0 = session cookie
    ) {
        public boolean isExpired() { return expiresAt > 0 && System.currentTimeMillis() > expiresAt; }
        public boolean matchesDomain(String targetDomain) {
            if (domain == null || targetDomain == null) return false;
            return targetDomain.equals(domain) || targetDomain.endsWith("." + domain);
        }
        public boolean matchesPath(String targetPath) {
            if (path == null || targetPath == null) return true;
            return targetPath.startsWith(path);
        }
    }

    // ── Session Handling Rules ──
    public enum SessionAction { USE_COOKIES, RUN_MACRO, ADD_HEADERS }

    public record SessionRule(
            String name, String scopeRegex, SessionAction action,
            String macroName, Map<String, String> headers
    ) {}

    // ── Login Macros ──
    public record MacroStep(
            String method, String url, Map<String, String> headers,
            String body, String responseValidationRegex
    ) {}

    public record LoginMacro(String name, List<MacroStep> steps) {}

    // ── State ──
    private final ConcurrentHashMap<String, List<Cookie>> cookieJar = new ConcurrentHashMap<>();
    private final List<SessionRule> rules = new CopyOnWriteArrayList<>();
    private final Map<String, LoginMacro> macros = new ConcurrentHashMap<>();
    private static volatile SessionHandler instance;

    private SessionHandler() {}

    public static SessionHandler getInstance() {
        if (instance == null) {
            synchronized (SessionHandler.class) {
                if (instance == null) instance = new SessionHandler();
            }
        }
        return instance;
    }

    // ═══════ Cookie Jar ═══════

    public void addCookie(String domain, String name, String value, Map<String, String> attrs) {
        boolean secure = "true".equalsIgnoreCase(attrs.getOrDefault("Secure", "false"));
        boolean httpOnly = "true".equalsIgnoreCase(attrs.getOrDefault("HttpOnly", "false"));
        String sameSite = attrs.getOrDefault("SameSite", "Lax");
        String path = attrs.getOrDefault("Path", "/");
        long expires = 0;
        try {
            String maxAge = attrs.get("Max-Age");
            if (maxAge != null) expires = System.currentTimeMillis() + Long.parseLong(maxAge) * 1000;
        } catch (NumberFormatException ignored) {}

        Cookie cookie = new Cookie(name, value, domain, path, secure, httpOnly, sameSite, expires);

        cookieJar.compute(domain, (k, existing) -> {
            List<Cookie> list = existing != null ? new ArrayList<>(existing) : new ArrayList<>();
            list.removeIf(c -> c.name().equals(name) && Objects.equals(c.path(), path));
            list.add(cookie);
            return list;
        });
    }

    public void addCookieFromHeader(String domain, String setCookieHeader) {
        String[] parts = setCookieHeader.split(";");
        if (parts.length == 0) return;

        String[] nameVal = parts[0].trim().split("=", 2);
        if (nameVal.length < 2) return;

        String name = nameVal[0].trim();
        String value = nameVal[1].trim();
        Map<String, String> attrs = new LinkedHashMap<>();

        for (int i = 1; i < parts.length; i++) {
            String part = parts[i].trim();
            String[] kv = part.split("=", 2);
            String key = kv[0].trim();
            String val = kv.length > 1 ? kv[1].trim() : "true";
            attrs.put(key, val);
        }

        addCookie(domain, name, value, attrs);
    }

    public List<Cookie> getCookies(String domain, String path) {
        List<Cookie> result = new ArrayList<>();
        for (Map.Entry<String, List<Cookie>> entry : cookieJar.entrySet()) {
            for (Cookie c : entry.getValue()) {
                if (!c.isExpired() && c.matchesDomain(domain) && c.matchesPath(path)) {
                    result.add(c);
                }
            }
        }
        return result;
    }

    public List<Cookie> getAllCookies() {
        List<Cookie> all = new ArrayList<>();
        cookieJar.values().forEach(all::addAll);
        return all;
    }

    public String getCookieHeader(String domain, String path) {
        List<Cookie> cookies = getCookies(domain, path);
        if (cookies.isEmpty()) return null;
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < cookies.size(); i++) {
            if (i > 0) sb.append("; ");
            sb.append(cookies.get(i).name()).append("=").append(cookies.get(i).value());
        }
        return sb.toString();
    }

    public void clearCookies() { cookieJar.clear(); }
    public void clearCookies(String domain) { cookieJar.remove(domain); }

    public String exportCookiesAsJson() {
        return new GsonBuilder().setPrettyPrinting().create().toJson(cookieJar);
    }

    public void importCookiesFromJson(String json) {
        try {
            java.lang.reflect.Type type = new TypeToken<Map<String, List<Cookie>>>() {}.getType();
            Map<String, List<Cookie>> imported = new Gson().fromJson(json, type);
            if (imported != null) cookieJar.putAll(imported);
        } catch (Exception e) {
            System.err.println("[SessionHandler] Import failed: " + e.getMessage());
        }
    }

    // ═══════ Session Rules ═══════

    public void addRule(SessionRule rule) { rules.add(rule); }
    public void removeRule(String name) { rules.removeIf(r -> r.name().equals(name)); }
    public List<SessionRule> getRules() { return Collections.unmodifiableList(rules); }

    public Optional<SessionRule> getMatchingRule(String url) {
        for (SessionRule rule : rules) {
            try {
                if (java.util.regex.Pattern.matches(rule.scopeRegex(), url)) {
                    return Optional.of(rule);
                }
            } catch (Exception ignored) {}
        }
        return Optional.empty();
    }

    public void applySessionRules(HttpRequestResponse req) {
        Optional<SessionRule> match = getMatchingRule(req.getUrl());
        if (match.isEmpty()) return;

        SessionRule rule = match.get();
        switch (rule.action()) {
            case USE_COOKIES -> {
                String cookieHeader = getCookieHeader(req.getHost(), req.getPath());
                if (cookieHeader != null) {
                    Map<String, List<String>> headers = req.getRequestHeaders();
                    headers.put("Cookie", List.of(cookieHeader));
                    req.setRequestHeaders(headers);
                }
            }
            case ADD_HEADERS -> {
                if (rule.headers() != null) {
                    for (Map.Entry<String, String> h : rule.headers().entrySet()) {
                        Map<String, List<String>> headers = req.getRequestHeaders();
                        headers.put(h.getKey(), List.of(h.getValue()));
                        req.setRequestHeaders(headers);
                    }
                }
            }
            case RUN_MACRO -> {
                LoginMacro macro = macros.get(rule.macroName());
                if (macro != null) {
                    LoggerEngine.getInstance().info(LoggerEngine.Source.PROXY,
                            "Running login macro: " + macro.name());
                }
            }
        }
    }

    // ═══════ Login Macros ═══════

    public void addMacro(LoginMacro macro) { macros.put(macro.name(), macro); }
    public void removeMacro(String name) { macros.remove(name); }
    public LoginMacro getMacro(String name) { return macros.get(name); }
    public List<LoginMacro> getMacros() { return new ArrayList<>(macros.values()); }

    public String exportMacroAsJson(String name) {
        LoginMacro macro = macros.get(name);
        if (macro == null) return null;
        return new GsonBuilder().setPrettyPrinting().create().toJson(macro);
    }

    public void importMacroFromJson(String json) {
        try {
            LoginMacro macro = new Gson().fromJson(json, LoginMacro.class);
            if (macro != null && macro.name() != null) {
                macros.put(macro.name(), macro);
            }
        } catch (Exception e) {
            System.err.println("[SessionHandler] Macro import failed: " + e.getMessage());
        }
    }
}

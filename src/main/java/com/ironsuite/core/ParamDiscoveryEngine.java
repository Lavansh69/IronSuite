package com.ironsuite.core;

import java.util.*;
import java.util.concurrent.*;

/**
 * Hidden parameter discovery engine.
 * Brute-forces parameter names against URLs to find hidden/undocumented parameters.
 */
public class ParamDiscoveryEngine {

    public record ParamResult(String paramName, int originalLength, int newLength,
                              int originalStatus, int newStatus, boolean influential) {}

    public interface ParamDiscoveryListener {
        void onResult(ParamResult result);
        void onComplete(List<ParamResult> results);
        void onProgress(int tested, int total);
    }

    public static final List<String> DEFAULT_WORDLIST = List.of(
            "debug", "test", "admin", "verbose", "_method", "callback", "jsonp", "format",
            "token", "key", "secret", "api_key", "access_token", "id", "user", "username",
            "password", "email", "page", "limit", "offset", "sort", "order", "filter",
            "search", "q", "query", "action", "cmd", "command", "type", "mode", "view",
            "lang", "locale", "redirect", "url", "next", "return", "goto", "ref",
            "source", "file", "path", "dir", "include", "template", "config", "env",
            "XDEBUG_SESSION", "XDEBUG_SESSION_START", "_debug", "trace", "profile",
            "authenticity_token", "csrf_token", "_token", "nonce", "state"
    );

    public void discover(String baseUrl, List<String> paramNames, int threads, ParamDiscoveryListener listener) {
        ExecutorService executor = Executors.newFixedThreadPool(Math.min(threads, 20));
        List<ParamResult> results = Collections.synchronizedList(new ArrayList<>());
        java.util.concurrent.atomic.AtomicInteger counter = new java.util.concurrent.atomic.AtomicInteger(0);

        // Get baseline response
        int[] baseline = getBaseline(baseUrl);
        int baselineStatus = baseline[0];
        int baselineLength = baseline[1];

        for (String param : paramNames) {
            executor.submit(() -> {
                try {
                    String testUrl = baseUrl + (baseUrl.contains("?") ? "&" : "?") + param + "=ironsuite_test";
                    int[] response = sendGet(testUrl);
                    int status = response[0];
                    int length = response[1];

                    boolean influential = status != baselineStatus ||
                            Math.abs(length - baselineLength) > Math.max(50, baselineLength * 0.05);

                    ParamResult result = new ParamResult(param, baselineLength, length,
                            baselineStatus, status, influential);
                    results.add(result);
                    if (listener != null) {
                        listener.onResult(result);
                        listener.onProgress(counter.incrementAndGet(), paramNames.size());
                    }
                } catch (Exception e) {
                    counter.incrementAndGet();
                }
            });
        }

        executor.shutdown();
        try { executor.awaitTermination(120, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}

        if (listener != null) {
            results.sort((a, b) -> Boolean.compare(b.influential(), a.influential()));
            listener.onComplete(results);
        }
    }

    private int[] getBaseline(String url) { return sendGet(url); }

    private int[] sendGet(String urlStr) {
        try {
            java.net.http.HttpClient client = java.net.http.HttpClient.newBuilder()
                    .connectTimeout(java.time.Duration.ofSeconds(10)).build();
            java.net.http.HttpRequest req = java.net.http.HttpRequest.newBuilder()
                    .uri(java.net.URI.create(urlStr))
                    .header("User-Agent", "IronSuite/2.0")
                    .GET().timeout(java.time.Duration.ofSeconds(10)).build();
            java.net.http.HttpResponse<String> resp = client.send(req, java.net.http.HttpResponse.BodyHandlers.ofString());
            return new int[]{resp.statusCode(), resp.body().length()};
        } catch (Exception e) {
            return new int[]{0, 0};
        }
    }
}

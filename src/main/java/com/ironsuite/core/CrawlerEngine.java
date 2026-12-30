package com.ironsuite.core;

import org.jsoup.Connection;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.select.Elements;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Multi-threaded web crawler engine using JSoup.
 * Performs BFS crawling with configurable depth, thread count, and delay.
 * Extracts links from HTML elements, CSS url() references, JavaScript strings,
 * and meta refresh tags.
 */
public class CrawlerEngine {

    private static final Logger LOG = Logger.getLogger(CrawlerEngine.class.getName());

    // Patterns for extracting URLs from non-HTML sources
    private static final Pattern CSS_URL_PATTERN = Pattern.compile("url\\(['\"]?([^)'\">]+)['\"]?\\)");
    private static final Pattern JS_URL_PATTERN = Pattern.compile(
            "['\"]((https?://[^'\"\\s]{5,})|(/[a-zA-Z0-9._~:/?#\\[\\]@!$&'()*+,;=%-]{2,}))['\"]");
    private static final Pattern META_REFRESH_PATTERN = Pattern.compile(
            "content=['\"]\\d+;\\s*url=([^'\"]+)['\"]", Pattern.CASE_INSENSITIVE);

    private final CopyOnWriteArrayList<CrawlerListener> listeners = new CopyOnWriteArrayList<>();
    private final Set<String> visitedUrls = ConcurrentHashMap.newKeySet();
    private final Set<String> discoveredUrls = ConcurrentHashMap.newKeySet();
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicInteger pagesCrawled = new AtomicInteger(0);

    private ExecutorService executorService;
    private int maxPages = 10_000;
    private boolean followRedirects = true;
    private String userAgent = "IronSuite Crawler/1.0 (Security Testing)";
    private long requestDelayMs = 100;
    private Map<String, Set<String>> robotsDisallowed = new ConcurrentHashMap<>();

    /**
     * Authorisation boundary for the crawl. Default-deny: when enforcement is on, only URLs that
     * match an include rule (and no exclude rule) are fetched. The UI adds the seed host to the
     * scope before starting, mirroring the active-scanner's per-run authorisation.
     */
    private ScopeManager scope = ScopeManager.getInstance();
    private boolean scopeEnforced = true;

    /**
     * Listener for crawler events.
     */
    public interface CrawlerListener {
        /** Called when a new URL is discovered. */
        void onUrlFound(String url, String source, int depth);

        /** Called when a page has been successfully crawled. */
        void onPageCrawled(String url, int statusCode, int depth);

        /** Called when the crawl is complete. */
        void onComplete(int totalUrls, int totalPages);

        /** Called when an error occurs for a specific URL. */
        void onError(String url, String error);
    }

    /**
     * Internal work item for the BFS queue.
     */
    private record CrawlTask(String url, int depth, String source) {}

    // ========== Public API ==========

    /**
     * Start crawling from the seed URL.
     *
     * @param url the starting URL
     * @param maxDepth the maximum crawl depth
     * @param threads the number of concurrent threads
     */
    public void start(String url, int maxDepth, int threads) {
        if (!running.compareAndSet(false, true)) {
            LOG.warning("Crawler is already running");
            return;
        }
        visitedUrls.clear();
        discoveredUrls.clear();
        pagesCrawled.set(0);
        robotsDisallowed.clear();

        executorService = Executors.newFixedThreadPool(threads, r -> {
            Thread t = new Thread(r, "IronSuite-Crawler");
            t.setDaemon(true);
            return t;
        });

        LOG.info("Starting crawler: url=%s, maxDepth=%d, threads=%d".formatted(url, maxDepth, threads));

        // Run crawl in a separate management thread
        Thread manager = new Thread(() -> runCrawl(url, maxDepth), "IronSuite-CrawlManager");
        manager.setDaemon(true);
        manager.start();
    }

    /**
     * Stop the crawler.
     */
    public void stop() {
        if (!running.get()) return;
        LOG.info("Stopping crawler...");
        running.set(false);
        if (executorService != null) {
            executorService.shutdownNow();
        }
    }

    /**
     * Check if the crawler is currently running.
     */
    public boolean isRunning() {
        return running.get();
    }

    public void addListener(CrawlerListener listener) {
        if (listener != null) listeners.add(listener);
    }

    public void removeListener(CrawlerListener listener) {
        listeners.remove(listener);
    }

    public Set<String> getDiscoveredUrls() {
        return Collections.unmodifiableSet(discoveredUrls);
    }

    public void setMaxPages(int maxPages) { this.maxPages = maxPages; }
    public void setFollowRedirects(boolean follow) { this.followRedirects = follow; }
    public void setUserAgent(String ua) { this.userAgent = ua; }
    public void setRequestDelay(long delayMs) { this.requestDelayMs = delayMs; }

    /** Override the scope manager (mainly for tests). */
    public void setScopeManager(ScopeManager scope) { this.scope = scope; }

    /**
     * Toggle scope enforcement. When enabled (the default) the seed and every discovered URL must
     * satisfy {@link ScopeManager#isInScope(String)}; when disabled the crawler falls back to the
     * seed-host filter. Left mutable so operators can widen a crawl beyond the scope deliberately.
     */
    public void setScopeEnforced(boolean enforced) { this.scopeEnforced = enforced; }

    // ========== Crawl Logic ==========

    private void runCrawl(String seedUrl, int maxDepth) {
        try {
            // Normalize and validate seed URL
            String normalizedSeed = normalizeUrl(seedUrl);
            if (normalizedSeed == null) {
                notifyError(seedUrl, "Invalid seed URL");
                return;
            }

            String seedHost = extractHost(normalizedSeed);

            // Default-deny: refuse to crawl a target the operator has not authorised. Without this
            // the seed fetch would happen before any scope check, leaking a request off-scope.
            if (scopeEnforced && !scope.isInScope(normalizedSeed)) {
                notifyError(seedUrl,
                        "Out of scope — add the target host to the scope before crawling it");
                return;
            }

            // Fetch robots.txt
            fetchRobotsTxt(normalizedSeed);

            // BFS queue
            BlockingQueue<CrawlTask> queue = new LinkedBlockingQueue<>();
            queue.add(new CrawlTask(normalizedSeed, 0, "seed"));

            // Parallel BFS using CompletionService
            record CrawlResult(CrawlTask task, Set<String> urls) {}
            ExecutorCompletionService<CrawlResult> cs = new ExecutorCompletionService<>(executorService);
            int inFlight = 0;

            while (running.get() && pagesCrawled.get() < maxPages) {
                // Submit all queued tasks to the pool
                CrawlTask task;
                while ((task = queue.poll()) != null && running.get()) {
                    if (visitedUrls.contains(task.url()) || task.depth() > maxDepth) continue;
                    visitedUrls.add(task.url());
                    final CrawlTask ft = task;
                    cs.submit(() -> new CrawlResult(ft, crawlPage(ft, seedHost)));
                    inFlight++;
                }

                if (inFlight == 0) break; // queue empty and nothing in flight

                // Collect one completed result (blocks up to 1s)
                Future<CrawlResult> done = cs.poll(1, TimeUnit.SECONDS);
                if (done == null) continue;
                inFlight--;

                try {
                    CrawlResult cr = done.get(); // already done, won't block
                    for (String newUrl : cr.urls()) {
                        if (!visitedUrls.contains(newUrl) && cr.task().depth() + 1 <= maxDepth) {
                            queue.add(new CrawlTask(newUrl, cr.task().depth() + 1, cr.task().url()));
                        }
                    }
                } catch (ExecutionException e) {
                    // crawlPage already handles its own error reporting
                }
            }

            // Drain remaining in-flight tasks so we don't lose results
            while (inFlight > 0) {
                try {
                    Future<CrawlResult> done = cs.poll(30, TimeUnit.SECONDS);
                    if (done == null) break;
                    inFlight--;
                    done.get();
                } catch (Exception e) {
                    inFlight--;
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            LOG.log(Level.SEVERE, "Crawler error", e);
        } finally {
            running.set(false);
            if (executorService != null) {
                executorService.shutdown();
            }

            // Notify completion
            for (CrawlerListener listener : listeners) {
                try {
                    listener.onComplete(discoveredUrls.size(), pagesCrawled.get());
                } catch (Exception e) {
                    LOG.log(Level.WARNING, "Error in crawler completion listener", e);
                }
            }

            LOG.info("Crawl complete: %d URLs discovered, %d pages crawled"
                    .formatted(discoveredUrls.size(), pagesCrawled.get()));
        }
    }

    /**
     * Crawl a single page and return discovered URLs.
     */
    private Set<String> crawlPage(CrawlTask task, String seedHost) {
        Set<String> foundUrls = new HashSet<>();

        try {
            // Check robots.txt
            if (isDisallowedByRobots(task.url())) {
                LOG.fine("Blocked by robots.txt: " + task.url());
                return foundUrls;
            }

            // Apply delay
            if (requestDelayMs > 0) {
                Thread.sleep(requestDelayMs);
            }

            // Fetch the page
            Connection.Response response = Jsoup.connect(task.url())
                    .userAgent(userAgent)
                    .timeout(15000)
                    .followRedirects(followRedirects)
                    .ignoreContentType(true)
                    .ignoreHttpErrors(true)
                    .maxBodySize(5 * 1024 * 1024)
                    .execute();

            int statusCode = response.statusCode();
            pagesCrawled.incrementAndGet();

            // Notify page crawled
            for (CrawlerListener listener : listeners) {
                try {
                    listener.onPageCrawled(task.url(), statusCode, task.depth());
                } catch (Exception e) {
                    LOG.log(Level.FINE, "Error in page crawled listener", e);
                }
            }

            // Only parse HTML responses
            String contentType = response.contentType();
            if (contentType != null && !contentType.contains("text/html") && !contentType.contains("application/xhtml")) {
                return foundUrls;
            }

            Document doc = response.parse();

            // Extract links from HTML elements
            extractHtmlLinks(doc, task.url(), foundUrls);

            // Extract URLs from CSS
            extractCssUrls(doc, task.url(), foundUrls);

            // Extract URLs from JavaScript
            extractJsUrls(doc, task.url(), foundUrls);

            // Extract meta refresh URLs
            extractMetaRefresh(doc, task.url(), foundUrls);

            // Filter to authorised URLs and notify
            Set<String> filtered = new HashSet<>();
            for (String url : foundUrls) {
                if (!isCrawlable(url, seedHost)) continue;
                if (!visitedUrls.contains(url) && discoveredUrls.add(url)) {
                    filtered.add(url);
                    notifyUrlFound(url, task.url(), task.depth() + 1);
                }
            }

            return filtered;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return foundUrls;
        } catch (Exception e) {
            notifyError(task.url(), e.getMessage());
            return foundUrls;
        }
    }

    // ========== Link Extraction ==========

    private void extractHtmlLinks(Document doc, String baseUrl, Set<String> urls) {
        // <a href>, <link href>, <script src>, <img src>, <form action>, <area href>, <iframe src>
        String[][] selectors = {
                {"a[href]", "abs:href"},
                {"link[href]", "abs:href"},
                {"script[src]", "abs:src"},
                {"img[src]", "abs:src"},
                {"form[action]", "abs:action"},
                {"area[href]", "abs:href"},
                {"iframe[src]", "abs:src"},
                {"video[src]", "abs:src"},
                {"audio[src]", "abs:src"},
                {"source[src]", "abs:src"},
                {"embed[src]", "abs:src"},
                {"object[data]", "abs:data"},
        };

        for (String[] sel : selectors) {
            Elements elements = doc.select(sel[0]);
            for (Element el : elements) {
                String url = el.attr(sel[1]);
                if (isValidCrawlUrl(url)) {
                    urls.add(stripFragment(url));
                }
            }
        }

        // data-* attributes that may contain URLs
        for (Element el : doc.select("[data-url], [data-href], [data-src], [data-action]")) {
            for (String attr : List.of("data-url", "data-href", "data-src", "data-action")) {
                String val = el.attr(attr);
                if (!val.isEmpty()) {
                    String resolved = resolveUrl(baseUrl, val);
                    if (isValidCrawlUrl(resolved)) {
                        urls.add(stripFragment(resolved));
                    }
                }
            }
        }
    }

    private void extractCssUrls(Document doc, String baseUrl, Set<String> urls) {
        // Inline styles
        for (Element el : doc.select("[style]")) {
            extractFromPattern(CSS_URL_PATTERN, el.attr("style"), baseUrl, urls);
        }
        // <style> tags
        for (Element style : doc.select("style")) {
            extractFromPattern(CSS_URL_PATTERN, style.data(), baseUrl, urls);
        }
    }

    private void extractJsUrls(Document doc, String baseUrl, Set<String> urls) {
        for (Element script : doc.select("script")) {
            String scriptContent = script.data();
            if (!scriptContent.isEmpty()) {
                extractFromPattern(JS_URL_PATTERN, scriptContent, baseUrl, urls);
            }
        }
    }

    private void extractMetaRefresh(Document doc, String baseUrl, Set<String> urls) {
        for (Element meta : doc.select("meta[http-equiv=refresh]")) {
            String content = meta.attr("content");
            Matcher m = META_REFRESH_PATTERN.matcher("content=\"" + content + "\"");
            if (m.find()) {
                String url = resolveUrl(baseUrl, m.group(1).trim());
                if (isValidCrawlUrl(url)) {
                    urls.add(stripFragment(url));
                }
            }
        }
    }

    private void extractFromPattern(Pattern pattern, String text, String baseUrl, Set<String> urls) {
        Matcher matcher = pattern.matcher(text);
        while (matcher.find()) {
            String url = matcher.group(1);
            String resolved = resolveUrl(baseUrl, url);
            if (isValidCrawlUrl(resolved)) {
                urls.add(stripFragment(resolved));
            }
        }
    }

    // ========== Scope ==========

    /**
     * Decide whether a discovered URL may be crawled. When scope enforcement is active the scope
     * manager is authoritative (it already implies the authorised hosts, and honours exclude
     * rules); otherwise the historical same-seed-host filter applies.
     */
    private boolean isCrawlable(String url, String seedHost) {
        if (scopeEnforced) return scope.isInScope(url);
        String host = extractHost(url);
        return host != null && host.equalsIgnoreCase(seedHost);
    }

    // ========== Robots.txt ==========

    private void fetchRobotsTxt(String seedUrl) {
        try {
            URI uri = URI.create(seedUrl);
            String robotsUrl = uri.getScheme() + "://" + uri.getHost()
                    + (uri.getPort() > 0 ? ":" + uri.getPort() : "") + "/robots.txt";

            Connection.Response response = Jsoup.connect(robotsUrl)
                    .userAgent(userAgent)
                    .timeout(10000)
                    .ignoreContentType(true)
                    .ignoreHttpErrors(true)
                    .execute();

            if (response.statusCode() == 200) {
                parseRobotsTxt(uri.getHost(), response.body());
            }
        } catch (Exception e) {
            LOG.fine("Could not fetch robots.txt: " + e.getMessage());
        }
    }

    private void parseRobotsTxt(String host, String content) {
        Set<String> disallowed = new HashSet<>();
        boolean inUserAgent = false;

        for (String line : content.split("\\r?\\n")) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;

            if (line.toLowerCase().startsWith("user-agent:")) {
                String agent = line.substring(11).trim();
                inUserAgent = agent.equals("*") || agent.toLowerCase().contains("ironsuite");
            } else if (inUserAgent && line.toLowerCase().startsWith("disallow:")) {
                String path = line.substring(9).trim();
                if (!path.isEmpty()) {
                    disallowed.add(path);
                }
            }
        }

        if (!disallowed.isEmpty()) {
            robotsDisallowed.put(host, disallowed);
            LOG.fine("Loaded %d robots.txt rules for %s".formatted(disallowed.size(), host));
        }
    }

    private boolean isDisallowedByRobots(String url) {
        try {
            URI uri = URI.create(url);
            Set<String> rules = robotsDisallowed.get(uri.getHost());
            if (rules == null) return false;

            String path = uri.getPath();
            if (path == null) path = "/";

            for (String rule : rules) {
                if (path.startsWith(rule)) return true;
            }
        } catch (Exception ignored) {}
        return false;
    }

    // ========== URL Utilities ==========

    private static String normalizeUrl(String url) {
        if (url == null || url.isEmpty()) return null;
        if (!url.startsWith("http://") && !url.startsWith("https://")) {
            url = "http://" + url;
        }
        try {
            URI.create(url);
            return stripFragment(url);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String extractHost(String url) {
        try {
            return URI.create(url).getHost();
        } catch (Exception e) {
            return null;
        }
    }

    private static String resolveUrl(String baseUrl, String relative) {
        if (relative == null || relative.isEmpty()) return null;
        if (relative.startsWith("http://") || relative.startsWith("https://")) return relative;
        if (relative.startsWith("//")) return "http:" + relative;
        try {
            return URI.create(baseUrl).resolve(relative).toString();
        } catch (Exception e) {
            return null;
        }
    }

    private static boolean isValidCrawlUrl(String url) {
        if (url == null || url.isEmpty()) return false;
        if (!url.startsWith("http://") && !url.startsWith("https://")) return false;
        // Skip common non-page resources
        String lower = url.toLowerCase();
        String[] skipExtensions = {".jpg", ".jpeg", ".png", ".gif", ".svg", ".ico", ".bmp", ".webp",
                ".mp4", ".mp3", ".avi", ".mov", ".wmv", ".flv", ".wav", ".ogg",
                ".zip", ".tar", ".gz", ".rar", ".7z", ".pdf", ".doc", ".docx",
                ".xls", ".xlsx", ".ppt", ".pptx", ".woff", ".woff2", ".ttf", ".eot"};
        for (String ext : skipExtensions) {
            if (lower.endsWith(ext)) return false;
        }
        // Skip javascript: and mailto: and data: URIs
        if (lower.startsWith("javascript:") || lower.startsWith("mailto:")
                || lower.startsWith("data:") || lower.startsWith("tel:")) return false;
        return true;
    }

    private static String stripFragment(String url) {
        int hashIdx = url.indexOf('#');
        return hashIdx > 0 ? url.substring(0, hashIdx) : url;
    }

    // ========== Listener Notifications ==========

    private void notifyUrlFound(String url, String source, int depth) {
        for (CrawlerListener listener : listeners) {
            try {
                listener.onUrlFound(url, source, depth);
            } catch (Exception e) {
                LOG.log(Level.FINE, "Error in URL found listener", e);
            }
        }
    }

    private void notifyError(String url, String error) {
        for (CrawlerListener listener : listeners) {
            try {
                listener.onError(url, error);
            } catch (Exception e) {
                LOG.log(Level.FINE, "Error in crawler error listener", e);
            }
        }
    }
}

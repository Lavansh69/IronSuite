package com.ironsuite.extensions;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.ProjectDatabase;
import com.ironsuite.core.ProxyServer;
import com.ironsuite.core.ScannerEngine;
import com.ironsuite.core.ScopeManager;
import com.ironsuite.core.TechFingerprinter;
import com.ironsuite.core.net.IronHttpClient;
import com.ironsuite.core.scanner.ScanCheck;

import java.util.List;

/**
 * Production {@link ExtensionAPI.ExtensionContext}, handing extensions the same real services the
 * rest of IronSuite uses rather than a parallel, fake set.
 * <p>
 * Every method here is wired to a live subsystem:
 * <ul>
 *   <li>{@link #getProxyServer()} / {@link #registerProxyListener()} go to the live Netty proxy;</li>
 *   <li>{@link #registerScannerCheck(ExtensionAPI.ScannerCheck)} adapts the extension's check onto
 *   a {@link ScanCheck} that the real {@link ScannerEngine} drives — this is the only route by
 *   which third-party code can add findings;</li>
 *   <li>{@link #sendRequest(HttpRequestResponse)} uses the shared {@link IronHttpClient}, so
 *   extension traffic is subject to the same timeouts and connection reuse;</li>
 *   <li>{@link #log(String)} / {@link #logError(String)} reach the Extender panel's Output tab.</li>
 * </ul>
 * Methods tolerate broken extensions (nulls and exceptions are contained) because a misbehaving
 * extension must not take down the platform.
 */
public class IronSuiteExtensionContext implements ExtensionAPI.ExtensionContext {

    private final ScannerEngine scannerEngine;
    private final IronHttpClient httpClient;
    private final ExtensionOutputLog outputLog;
    private final ExtensionLoader loader;
    private final TechFingerprinter fingerprinter;
    private String extensionName;

    /**
     * Checks this context has registered, keyed by the source name they were registered under, so
     * they can be withdrawn again when the extension that supplied them is unloaded.
     */
    private final java.util.Map<String, java.util.List<ScanCheck>> checksBySource =
            new java.util.concurrent.ConcurrentHashMap<>();

    public IronSuiteExtensionContext(ScannerEngine scannerEngine,
                                     IronHttpClient httpClient,
                                     ExtensionOutputLog outputLog,
                                     ExtensionLoader loader,
                                     String extensionName) {
        this.scannerEngine = scannerEngine;
        this.httpClient = httpClient != null ? httpClient : new IronHttpClient();
        this.outputLog = outputLog != null ? outputLog : new ExtensionOutputLog();
        this.loader = loader;
        this.fingerprinter = new TechFingerprinter();
        this.extensionName = extensionName;
    }

    @Override
    public ProxyServer getProxyServer() {
        return ProxyServer.getInstance();
    }

    @Override
    public ScopeManager getScopeManager() {
        return ScopeManager.getInstance();
    }

    @Override
    public ProjectDatabase getDatabase() {
        return ProjectDatabase.getInstance();
    }

    @Override
    public ScannerEngine getScannerEngine() {
        return scannerEngine;
    }

    @Override
    public TechFingerprinter getTechFingerprinter() {
        return fingerprinter;
    }

    @Override
    public void log(String message) {
        outputLog.info(extensionName, message);
    }

    @Override
    public void logError(String message) {
        outputLog.error(extensionName, message);
    }

    /**
     * Registers an observer for all proxied traffic, by adapting it onto the proxy's interceptor
     * list. Observers never modify traffic: whatever they return is forwarded untouched.
     */
    @Override
    public void registerHttpListener(ExtensionAPI.HttpListener listener) {
        if (listener == null) return;
        getProxyServer().addListener(new ProxyServer.ProxyListener() {
            @Override
            public HttpRequestResponse onRequest(HttpRequestResponse request) {
                notify(listener::onHttpRequest, request);
                return request;
            }

            @Override
            public HttpRequestResponse onResponse(HttpRequestResponse response) {
                notify(listener::onHttpResponse, response);
                return response;
            }

            private void notify(java.util.function.Consumer<HttpRequestResponse> cb,
                                HttpRequestResponse msg) {
                try {
                    cb.accept(msg);
                } catch (Exception e) {
                    outputLog.error(extensionName,
                            "HTTP listener threw: " + e.getMessage());
                }
            }
        });
        outputLog.info(extensionName, "Registered an HTTP listener");
    }

    @Override
    public void registerProxyListener(ExtensionAPI.ProxyListener listener) {
        if (listener == null) return;
        getProxyServer().addListener(new ProxyServer.ProxyListener() {
            @Override
            public HttpRequestResponse onRequest(HttpRequestResponse request) {
                return forward(listener::onInterceptRequest, request, "request");
            }

            @Override
            public HttpRequestResponse onResponse(HttpRequestResponse response) {
                return forward(listener::onInterceptResponse, response, "response");
            }

            private HttpRequestResponse forward(
                    java.util.function.Function<HttpRequestResponse, HttpRequestResponse> interceptor,
                    HttpRequestResponse message, String phase) {
                try {
                    HttpRequestResponse modified = interceptor.apply(message);
                    // An interceptor returning null means "drop the message" — that is the
                    // documented contract, so honour it rather than silently forwarding.
                    return modified != null ? modified : null;
                } catch (Exception e) {
                    outputLog.error(extensionName, "Proxy listener threw on " + phase
                            + " — forwarding the message unmodified: " + e.getMessage());
                    return message;
                }
            }
        });
        outputLog.info(extensionName, "Registered a proxy listener");
    }

    /**
     * Adds the extension's passive check to the scanner engine so its findings appear alongside
     * the built-in ones.
     */
    @Override
    public void registerScannerCheck(ExtensionAPI.ScannerCheck check) {
        if (check == null) return;
        if (scannerEngine == null) {
            outputLog.error(extensionName,
                    "Cannot register scanner check: no scanner engine is available");
            return;
        }
        ScanCheck adapter = new ExtensionScannerCheckAdapter(check, extensionName);
        if (scannerEngine.addExtensionCheck(adapter)) {
            checksBySource.computeIfAbsent(extensionName, k -> new java.util.concurrent.CopyOnWriteArrayList<>())
                    .add(adapter);
            outputLog.info(extensionName, "Registered scanner check '" + check.getCheckName() + "'");
        } else {
            outputLog.warn(extensionName, "Scanner check '" + check.getCheckName()
                    + "' was not registered (duplicate name?)");
        }
    }

    /**
     * Unregisters every scanner check this extension registered, keyed by the source name it
     * registered them under. Called when the extension is unloaded, so a removed extension cannot
     * keep contributing findings from a class loader that has been closed.
     *
     * @return the number of checks removed
     */
    int unregisterChecks(String source) {
        java.util.List<ScanCheck> mine = checksBySource.remove(source);
        if (mine == null || mine.isEmpty()) return 0;
        int removed = 0;
        for (ScanCheck check : mine) {
            if (scannerEngine != null && scannerEngine.removeExtensionCheck(check.getName())) {
                removed++;
            }
        }
        if (removed > 0) {
            outputLog.info(source, "Unregistered " + removed + " scanner check(s)");
        }
        return removed;
    }

    @Override
    public HttpRequestResponse sendRequest(HttpRequestResponse request) {
        if (request == null) return null;
        try {
            return httpClient.send(request);
        } catch (Exception e) {
            outputLog.error(extensionName, "sendRequest failed: " + e.getMessage());
            return null;
        }
    }

    @Override
    public List<HttpRequestResponse> getHttpHistory() {
        try {
            return getDatabase().getAllHistory();
        } catch (Exception e) {
            outputLog.error(extensionName, "getHttpHistory failed: " + e.getMessage());
            return List.of();
        }
    }

    @Override
    public String getIronSuiteVersion() {
        return com.ironsuite.IronSuiteApp.APP_VERSION;
    }

    /** Labels subsequent log lines as coming from this extension. */
    void setLogSource(String extensionName) {
        this.extensionName = extensionName;
    }

    /** The loader this context belongs to, so tests can drive lifecycle through one object. */
    ExtensionLoader getLoader() {
        return loader;
    }
}

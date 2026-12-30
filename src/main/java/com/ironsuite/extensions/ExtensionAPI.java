package com.ironsuite.extensions;

import com.ironsuite.core.*;

import java.util.List;
import java.util.Map;

/**
 * Public API interface for IronSuite extensions.
 * Extensions implement this interface to integrate with the platform.
 * All extension callbacks are invoked on the extension's own thread.
 */
public interface ExtensionAPI {

    /**
     * Extension metadata that must be provided by all extensions.
     */
    interface ExtensionInfo {
        String getName();
        String getAuthor();
        String getVersion();
        String getDescription();
    }

    /**
     * Called when the extension is loaded. Initialize resources here.
     */
    void initialize(ExtensionContext context);

    /**
     * Called when the extension is unloaded. Clean up resources here.
     */
    void shutdown();

    /**
     * Returns metadata about this extension.
     */
    ExtensionInfo getInfo();

    /**
     * Context object providing access to IronSuite's core APIs.
     * Passed to extensions during initialization.
     */
    interface ExtensionContext {
        /**
         * Gets the proxy server instance for traffic interception.
         */
        ProxyServer getProxyServer();

        /**
         * Gets the scope manager for scope-aware filtering.
         */
        ScopeManager getScopeManager();

        /**
         * Gets the project database for data storage.
         */
        ProjectDatabase getDatabase();

        /**
         * Gets the scanner engine for adding custom scan checks.
         */
        ScannerEngine getScannerEngine();

        /**
         * Gets the tech fingerprinter for technology identification.
         */
        TechFingerprinter getTechFingerprinter();

        /**
         * Logs an informational message to the extension output.
         */
        void log(String message);

        /**
         * Logs an error message to the extension output.
         */
        void logError(String message);

        /**
         * Registers an HTTP listener that receives all proxied traffic.
         */
        void registerHttpListener(HttpListener listener);

        /**
         * Registers a proxy listener for intercepting/modifying requests.
         */
        void registerProxyListener(ProxyListener listener);

        /**
         * Registers a scanner check that runs during passive scanning.
         */
        void registerScannerCheck(ScannerCheck check);

        /**
         * Sends an HTTP request and returns the response.
         */
        HttpRequestResponse sendRequest(HttpRequestResponse request);

        /**
         * Gets all captured HTTP history.
         */
        List<HttpRequestResponse> getHttpHistory();

        /**
         * Gets the current IronSuite version.
         */
        String getIronSuiteVersion();
    }

    /**
     * HTTP listener for observing all traffic.
     */
    interface HttpListener {
        void onHttpRequest(HttpRequestResponse reqResp);
        void onHttpResponse(HttpRequestResponse reqResp);
    }

    /**
     * Proxy listener for intercepting and modifying requests/responses.
     */
    interface ProxyListener {
        /**
         * Called before a request is forwarded. Return modified request or null to drop.
         */
        HttpRequestResponse onInterceptRequest(HttpRequestResponse request);

        /**
         * Called before a response is returned. Return modified response or null to drop.
         */
        HttpRequestResponse onInterceptResponse(HttpRequestResponse response);
    }

    /**
     * Custom scanner check for passive vulnerability detection.
     */
    interface ScannerCheck {
        /**
         * Performs a passive scan on the given request/response pair.
         * Returns a list of discovered issues, or empty list if none found.
         */
        List<ScannerEngine.ScanIssue> doPassiveScan(HttpRequestResponse reqResp);

        /**
         * Returns the name of this scanner check.
         */
        String getCheckName();
    }
}

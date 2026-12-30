package com.ironsuite.core.scanner;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.net.IronHttpClient;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;
import java.util.logging.Logger;

/**
 * The bridge between the scan checks and the network: a real {@link ScanCheck.IScanCallback}
 * that sends each check's request through the shared {@link IronHttpClient} and returns the
 * genuine response. This is what turns the checks from "build a request and inspect nothing"
 * into real, request-sending detections.
 * <p>
 * Three protections are enforced on every outgoing request:
 * <ul>
 *   <li><b>Scope gating</b> — a request whose URL is not in scope is never sent. This is a
 *       transport-level backstop on top of the scheduler only scanning in-scope targets, so a
 *       check can never be tricked into sending attack traffic to an out-of-scope host.</li>
 *   <li><b>Cancellation</b> — once the abort signal is raised (or the running thread is
 *       interrupted), {@link #sendRequest} short-circuits and {@link #isAborted()} reports
 *       {@code true}, so checks stop promptly.</li>
 *   <li><b>Rate limiting</b> — an optional fixed delay is applied before each send to bound the
 *       request rate against the target.</li>
 * </ul>
 * A callback instance backs a single scan at a time; the counters are atomic so a progress
 * observer on another thread can read them safely.
 */
public final class HttpScanCallback implements ScanCheck.IScanCallback {

    private static final Logger LOG = Logger.getLogger(HttpScanCallback.class.getName());

    private final IronHttpClient httpClient;
    private final BooleanSupplier aborted;
    private final Predicate<String> inScope;
    private final long rateLimitMs;

    private final AtomicInteger requestsSent = new AtomicInteger();
    private final AtomicInteger requestsBlockedOutOfScope = new AtomicInteger();

    /**
     * @param httpClient  the shared sender (a default client is used if null)
     * @param aborted     supplies the current cancellation state (treated as "not aborted" if null)
     * @param inScope     decides whether a given request URL may be sent (allow-all if null)
     * @param rateLimitMs delay applied before each send, in milliseconds (clamped to &gt;= 0)
     */
    public HttpScanCallback(IronHttpClient httpClient,
                            BooleanSupplier aborted,
                            Predicate<String> inScope,
                            long rateLimitMs) {
        this.httpClient = httpClient != null ? httpClient : new IronHttpClient();
        this.aborted = aborted != null ? aborted : () -> false;
        this.inScope = inScope != null ? inScope : url -> true;
        this.rateLimitMs = Math.max(0, rateLimitMs);
    }

    @Override
    public HttpRequestResponse sendRequest(HttpRequestResponse request) {
        if (isAborted()) return null;
        if (request == null) return null;

        String url = request.getUrl();
        // Scope backstop: never emit attack traffic to a target the operator hasn't scoped in.
        if (!inScope.test(url)) {
            requestsBlockedOutOfScope.incrementAndGet();
            LOG.fine(() -> "Scan request suppressed -- target not in scope: " + url);
            return null;
        }

        if (rateLimitMs > 0) {
            try {
                Thread.sleep(rateLimitMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return null; // an interrupt during throttling is treated as an abort
            }
        }

        requestsSent.incrementAndGet();
        // IronHttpClient never returns null: a transport failure comes back as a status-0
        // response, which the checks already handle.
        return httpClient.send(request);
    }

    @Override
    public boolean isAborted() {
        return aborted.getAsBoolean() || Thread.currentThread().isInterrupted();
    }

    /** Number of requests actually put on the wire. */
    public int getRequestsSent() {
        return requestsSent.get();
    }

    /** Number of requests suppressed because their target was out of scope. */
    public int getRequestsBlockedOutOfScope() {
        return requestsBlockedOutOfScope.get();
    }
}

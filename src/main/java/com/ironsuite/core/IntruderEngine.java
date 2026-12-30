package com.ironsuite.core;

import com.ironsuite.core.net.IronHttpClient;

import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Automated attack/fuzzing engine supporting four attack modes:
 * Sniper, Battering Ram, Pitchfork, and Cluster Bomb.
 * Sends modified requests with payloads at marked positions.
 */
public class IntruderEngine {

    private static final Logger LOG = Logger.getLogger(IntruderEngine.class.getName());

    /**
     * Attack type determines how payloads are distributed across positions.
     */
    public enum AttackType {
        /** Single payload set, one position at a time, others use original values */
        SNIPER,
        /** Single payload set, same payload in all positions simultaneously */
        BATTERING_RAM,
        /** Multiple payload sets, iterate in lockstep (1-to-1 mapping) */
        PITCHFORK,
        /** Multiple payload sets, test every combination (cartesian product) */
        CLUSTER_BOMB
    }

    /**
     * Configuration for an intruder attack.
     */
    public static class IntruderConfig {
        private String requestTemplate;
        private String host;
        private int port = 80;
        private boolean useHttps = false;
        private List<int[]> positions = new ArrayList<>(); // [start, end] pairs
        private List<List<String>> payloadSets = new ArrayList<>();
        private AttackType attackType = AttackType.SNIPER;
        private int threads = 5;
        private int delayMs = 0;
        private boolean followRedirects = false;
        private Map<String, String> grepMatch = new LinkedHashMap<>(); // name -> regex
        private Map<String, String> grepExtract = new LinkedHashMap<>(); // name -> regex

        public String getRequestTemplate() { return requestTemplate; }
        public void setRequestTemplate(String requestTemplate) { this.requestTemplate = requestTemplate; }
        public String getHost() { return host; }
        public void setHost(String host) { this.host = host; }
        public int getPort() { return port; }
        public void setPort(int port) { this.port = port; }
        public boolean isUseHttps() { return useHttps; }
        public void setUseHttps(boolean useHttps) { this.useHttps = useHttps; }
        public List<int[]> getPositions() { return positions; }
        public void setPositions(List<int[]> positions) { this.positions = positions; }
        public void addPosition(int start, int end) { positions.add(new int[]{start, end}); }
        public List<List<String>> getPayloadSets() { return payloadSets; }
        public void setPayloadSets(List<List<String>> payloadSets) { this.payloadSets = payloadSets; }
        public void addPayloadSet(List<String> payloads) { payloadSets.add(payloads); }
        public AttackType getAttackType() { return attackType; }
        public void setAttackType(AttackType attackType) { this.attackType = attackType; }
        public int getThreads() { return threads; }
        public void setThreads(int threads) { this.threads = Math.max(1, Math.min(threads, 100)); }
        public int getDelayMs() { return delayMs; }
        public void setDelayMs(int delayMs) { this.delayMs = Math.max(0, delayMs); }
        public boolean isFollowRedirects() { return followRedirects; }
        public void setFollowRedirects(boolean followRedirects) { this.followRedirects = followRedirects; }
        public Map<String, String> getGrepMatch() { return grepMatch; }
        public Map<String, String> getGrepExtract() { return grepExtract; }
    }

    /**
     * Result of a single intruder attack request.
     */
    public static class IntruderResult {
        private final int requestNumber;
        private final String[] payloads;
        private final int statusCode;
        private final int responseLength;
        private final long responseTime;
        private final String responseBody;
        private final Map<String, Boolean> grepMatches;
        private final Map<String, String> grepExtracts;
        private final HttpRequestResponse reqResp;
        private boolean error = false;
        private String errorMessage;

        public IntruderResult(int requestNumber, String[] payloads, int statusCode,
                              int responseLength, long responseTime, String responseBody,
                              HttpRequestResponse reqResp) {
            this.requestNumber = requestNumber;
            this.payloads = payloads;
            this.statusCode = statusCode;
            this.responseLength = responseLength;
            this.responseTime = responseTime;
            this.responseBody = responseBody;
            this.reqResp = reqResp;
            this.grepMatches = new LinkedHashMap<>();
            this.grepExtracts = new LinkedHashMap<>();
        }

        public static IntruderResult error(int requestNumber, String[] payloads, String error) {
            IntruderResult result = new IntruderResult(requestNumber, payloads, 0, 0, 0, "", null);
            result.error = true;
            result.errorMessage = error;
            return result;
        }

        public int getRequestNumber() { return requestNumber; }
        public String[] getPayloads() { return payloads; }
        public int getStatusCode() { return statusCode; }
        public int getResponseLength() { return responseLength; }
        public long getResponseTime() { return responseTime; }
        public String getResponseBody() { return responseBody; }
        public HttpRequestResponse getReqResp() { return reqResp; }
        public boolean isError() { return error; }
        public String getErrorMessage() { return errorMessage; }
        public Map<String, Boolean> getGrepMatches() { return grepMatches; }
        public Map<String, String> getGrepExtracts() { return grepExtracts; }
    }

    /**
     * Listener for attack progress and results.
     */
    public interface IntruderListener {
        void onResult(IntruderResult result);
        void onProgress(int completed, int total);
        void onAttackComplete(List<IntruderResult> allResults);
        void onError(String message);
    }

    private final List<IntruderListener> listeners = new CopyOnWriteArrayList<>();
    private final List<IntruderResult> results = Collections.synchronizedList(new ArrayList<>());
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicInteger requestCounter = new AtomicInteger(0);
    private final IronHttpClient httpClient;
    private ExecutorService attackPool;
    private int totalRequests;

    public IntruderEngine() {
        this(new IronHttpClient());
    }

    /** Allows a preconfigured client (e.g. custom timeouts) to be supplied, chiefly for tests. */
    public IntruderEngine(IronHttpClient httpClient) {
        this.httpClient = httpClient != null ? httpClient : new IronHttpClient();
    }

    /**
     * Starts an intruder attack with the given configuration.
     */
    public void start(IntruderConfig config) {
        if (config.getRequestTemplate() == null || config.getRequestTemplate().isEmpty()) {
            notifyError("No request template specified");
            return;
        }
        if (config.getPositions().isEmpty()) {
            notifyError("No payload positions defined");
            return;
        }
        if (config.getPayloadSets().isEmpty()) {
            notifyError("No payload sets configured");
            return;
        }
        if (!running.compareAndSet(false, true)) {
            notifyError("Attack already in progress");
            return;
        }
        results.clear();
        requestCounter.set(0);

        // Submit all attack requests on a coordinator thread so payload generation
        // (which can be expensive for CLUSTER_BOMB) never blocks the caller.
        Thread attackCoordinator = new Thread(() -> {
            try {
                // Generate all payload combinations based on attack type
                List<String[]> payloadCombinations = generatePayloadCombinations(config);
                totalRequests = payloadCombinations.size();

                if (totalRequests == 0) {
                    notifyError("No payload combinations generated");
                    return;
                }

                attackPool = Executors.newFixedThreadPool(config.getThreads());

                List<Future<?>> futures = new ArrayList<>();

                for (String[] payloads : payloadCombinations) {
                    if (!running.get()) break;

                    futures.add(attackPool.submit(() -> {
                        if (!running.get()) return;
                        int reqNum = requestCounter.incrementAndGet();
                        executeAttackRequest(config, payloads, reqNum);

                        if (config.getDelayMs() > 0) {
                            try {
                                Thread.sleep(config.getDelayMs());
                            } catch (InterruptedException ie) {
                                Thread.currentThread().interrupt();
                            }
                        }
                    }));
                }

                // Wait for completion. Each task is already time-bounded by the HTTP
                // client's connect/read timeouts, so we wait unbounded here — a fixed cap
                // could otherwise fire before a slow-but-valid request finishes and make
                // us report completion while worker threads are still running.
                for (Future<?> f : futures) {
                    try {
                        f.get();
                    } catch (CancellationException | ExecutionException | InterruptedException e) {
                        if (e instanceof InterruptedException) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                        // Individual request was cancelled (stop) or threw; already recorded.
                    }
                }

            } finally {
                if (attackPool != null) {
                    attackPool.shutdown();
                }
                running.set(false);
                notifyAttackComplete();
            }
        }, "IntruderCoordinator");
        attackCoordinator.setDaemon(true);
        attackCoordinator.start();
    }

    /**
     * Generates payload combinations based on the attack type.
     */
    private List<String[]> generatePayloadCombinations(IntruderConfig config) {
        List<String[]> combinations = new ArrayList<>();
        List<int[]> positions = config.getPositions();
        List<List<String>> payloadSets = config.getPayloadSets();

        switch (config.getAttackType()) {
            case SNIPER -> {
                // One position at a time, one payload set
                List<String> payloads = payloadSets.isEmpty() ?
                        Collections.emptyList() : payloadSets.get(0);
                for (int posIdx = 0; posIdx < positions.size(); posIdx++) {
                    for (String payload : payloads) {
                        // A new String[] is null-initialised; null entries mean "leave the
                        // original template value at that position" (see buildRequest). Only the
                        // one sniper position carries a payload.
                        String[] combo = new String[positions.size()];
                        combo[posIdx] = payload;
                        combinations.add(combo);
                    }
                }
            }
            case BATTERING_RAM -> {
                // Same payload in all positions simultaneously
                List<String> payloads = payloadSets.isEmpty() ?
                        Collections.emptyList() : payloadSets.get(0);
                for (String payload : payloads) {
                    String[] combo = new String[positions.size()];
                    Arrays.fill(combo, payload);
                    combinations.add(combo);
                }
            }
            case PITCHFORK -> {
                // Iterate sets in parallel (lockstep)
                int minLen = payloadSets.stream()
                        .mapToInt(List::size).min().orElse(0);
                for (int i = 0; i < minLen; i++) {
                    String[] combo = new String[positions.size()];
                    for (int j = 0; j < positions.size(); j++) {
                        combo[j] = j < payloadSets.size() ?
                                payloadSets.get(j).get(i) : "";
                    }
                    combinations.add(combo);
                }
            }
            case CLUSTER_BOMB -> {
                // Cartesian product of all payload sets
                generateCartesianProduct(payloadSets, positions.size(),
                        new String[positions.size()], 0, combinations);
            }
        }

        return combinations;
    }

    /**
     * Recursively generates the cartesian product of payload sets.
     */
    private void generateCartesianProduct(List<List<String>> sets, int totalPositions,
                                           String[] current, int depth,
                                           List<String[]> result) {
        if (depth == totalPositions) {
            result.add(Arrays.copyOf(current, current.length));
            return;
        }
        List<String> payloads = depth < sets.size() ? sets.get(depth) : List.of("");
        for (String payload : payloads) {
            current[depth] = payload;
            generateCartesianProduct(sets, totalPositions, current, depth + 1, result);
            // Safety limit — prevent OOM for large combinations
            if (result.size() > 1_000_000) return;
        }
    }

    /**
     * Executes a single attack request: substitutes payloads into the template, sends the
     * exact bytes over the wire, and records the real response.
     */
    private void executeAttackRequest(IntruderConfig config, String[] payloads, int reqNum) {
        long startTime = System.currentTimeMillis();
        try {
            // Build the modified request by replacing positions with payloads.
            String modifiedRequest = buildRequest(config.getRequestTemplate(),
                    config.getPositions(), payloads);

            // Send the exact bytes. Intruder is a byte-exact attack tool, so the raw
            // template — including any deliberately malformed framing — is transmitted
            // verbatim via sendRaw (no header normalisation).
            byte[] rawRequest = modifiedRequest.getBytes(StandardCharsets.UTF_8);
            HttpRequestResponse reqResp = httpClient.sendRaw(
                    rawRequest, config.getHost(), config.getPort(), config.isUseHttps());

            long elapsed = System.currentTimeMillis() - startTime;
            byte[] respBody = reqResp.getResponseBody();
            String bodyStr = respBody != null ? new String(respBody, StandardCharsets.UTF_8) : "";
            int respLen = respBody != null ? respBody.length : 0;

            IntruderResult result = new IntruderResult(
                    reqNum, payloads,
                    reqResp.getStatusCode(),   // real status (0 on transport failure)
                    respLen,                   // real response body length
                    elapsed,                   // measured round-trip
                    bodyStr,                   // real response body
                    reqResp);                  // carries the sent request + received response

            // Apply grep rules over the real response body.
            applyGrepRules(config, result);

            results.add(result);
            notifyResult(result);
            notifyProgress(results.size(), totalRequests);

        } catch (Exception e) {
            IntruderResult errorResult = IntruderResult.error(reqNum, payloads, e.getMessage());
            results.add(errorResult);
            notifyResult(errorResult);
            notifyProgress(results.size(), totalRequests);
        }
    }

    /**
     * Builds the modified request by substituting payloads at marked positions.
     */
    private String buildRequest(String template, List<int[]> positions, String[] payloads) {
        StringBuilder sb = new StringBuilder(template);
        // Process positions in reverse order to preserve offsets
        for (int i = positions.size() - 1; i >= 0; i--) {
            int[] pos = positions.get(i);
            String payload = i < payloads.length ? payloads[i] : null;
            if (payload == null) continue; // null = keep the original template text at this position
            int start = Math.min(pos[0], sb.length());
            int end = Math.min(pos[1], sb.length());
            if (start <= end) {
                sb.replace(start, end, payload);
            }
        }
        return sb.toString();
    }

    /**
     * Applies grep-match and grep-extract rules to an intruder result.
     */
    private void applyGrepRules(IntruderConfig config, IntruderResult result) {
        String body = result.getResponseBody();
        if (body == null) body = "";

        for (Map.Entry<String, String> entry : config.getGrepMatch().entrySet()) {
            try {
                boolean matches = java.util.regex.Pattern.compile(entry.getValue())
                        .matcher(body).find();
                result.getGrepMatches().put(entry.getKey(), matches);
            } catch (Exception e) {
                result.getGrepMatches().put(entry.getKey(), false);
            }
        }

        for (Map.Entry<String, String> entry : config.getGrepExtract().entrySet()) {
            try {
                java.util.regex.Matcher m = java.util.regex.Pattern.compile(entry.getValue())
                        .matcher(body);
                result.getGrepExtracts().put(entry.getKey(),
                        m.find() ? m.group() : "");
            } catch (Exception e) {
                result.getGrepExtracts().put(entry.getKey(), "");
            }
        }
    }

    /**
     * Stops the currently running attack.
     */
    public void stop() {
        running.set(false);
        if (attackPool != null) {
            attackPool.shutdownNow();
        }
    }

    public boolean isRunning() { return running.get(); }
    public List<IntruderResult> getResults() { return Collections.unmodifiableList(results); }
    public int getTotalRequests() { return totalRequests; }

    public void addListener(IntruderListener listener) {
        if (listener != null) listeners.add(listener);
    }

    public void removeListener(IntruderListener listener) {
        listeners.remove(listener);
    }

    private void notifyResult(IntruderResult result) {
        for (IntruderListener l : listeners) {
            try { l.onResult(result); } catch (Exception e) {
                LOG.log(Level.WARNING, "Intruder onResult listener failed", e);
            }
        }
    }

    private void notifyProgress(int completed, int total) {
        for (IntruderListener l : listeners) {
            try { l.onProgress(completed, total); } catch (Exception e) {
                LOG.log(Level.WARNING, "Intruder onProgress listener failed", e);
            }
        }
    }

    private void notifyAttackComplete() {
        for (IntruderListener l : listeners) {
            try { l.onAttackComplete(new ArrayList<>(results)); } catch (Exception e) {
                LOG.log(Level.WARNING, "Intruder onAttackComplete listener failed", e);
            }
        }
    }

    private void notifyError(String message) {
        for (IntruderListener l : listeners) {
            try { l.onError(message); } catch (Exception e) {
                LOG.log(Level.WARNING, "Intruder onError listener failed", e);
            }
        }
    }
}

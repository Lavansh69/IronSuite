package com.ironsuite.core;

import com.ironsuite.core.net.IronHttpClient;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Token randomness analysis engine.
 *
 * <p>Collects session/CSRF tokens by replaying a request through the shared
 * {@link IronHttpClient}, then measures the randomness of the <em>generator</em> that
 * produced them: position-wise Shannon entropy, a chi-squared byte-uniformity test,
 * serial correlation, character frequency, and the two FIPS-style sanity checks
 * (monobit frequency and runs) from NIST SP 800-22.
 *
 * <h2>Why entropy is measured position-wise</h2>
 * <p>The obvious-but-wrong implementation measures character diversity <em>within</em>
 * each token and averages that across the sample set. That number says nothing about
 * predictability: a generator that returns the same hard-coded 64-character base64
 * string on every request scores ~6 bits/char under that scheme, while being 100%
 * predictable. This engine instead builds, for each character position, the frequency
 * distribution of the characters observed <em>at that position across the whole
 * sample set</em>, and sums the per-position entropies. Identical tokens therefore
 * score 0 bits (correct: the generator carries no information), and a uniform hex
 * generator scores 4 bits per character (log2 of the 16-symbol alphabet).
 *
 * <p>Sampling is sequential and ordered on purpose. Serial correlation and the runs
 * test are only meaningful if sample <i>i+1</i> really was generated after sample
 * <i>i</i>; the previous concurrent implementation appended tokens in completion order,
 * which silently scrambled the sequence the statistics claim to describe.
 *
 * <p>Statistical methods are pure functions of their argument and safe to call from any
 * thread. {@link #collectSamples} performs blocking network I/O and must never be
 * called on the Swing EDT.
 */
public final class SequencerEngine {

    private static final double LOG2 = Math.log(2.0);

    /** Below this many bits the FIPS-style tests have no meaningful power (NIST SP 800-22). */
    private static final int MIN_FIPS_BITS = 100;

    /** Significance level for the FIPS-style tests; p &lt; alpha means "reject as non-random". */
    private static final double FIPS_ALPHA = 0.01;

    // ── Rating enum ────────────────────────────────────────────────────
    public enum Rating {
        EXCELLENT,
        REASONABLE,
        POOR,
        FAILED
    }

    // ── Listener interface ─────────────────────────────────────────────
    public interface SequencerListener {
        /** @param index zero-based position of this token in the ordered sample set */
        void onSampleCollected(int index, String token);

        void onComplete(List<String> tokens);
    }

    /**
     * Result of a position-wise entropy analysis.
     *
     * @param totalBits        summed entropy over all analysed positions (the effective
     *                         key space of the generator, in bits)
     * @param bitsPerChar      {@code totalBits / analyzedLength}
     * @param analyzedLength   number of positions analysed (the shortest token's length)
     * @param sampleCount      number of non-null tokens analysed
     * @param perPositionBits  entropy at each analysed position
     */
    public record EntropyResult(double totalBits, double bitsPerChar, int analyzedLength,
                                int sampleCount, double[] perPositionBits) {
        public EntropyResult {
            perPositionBits = perPositionBits == null ? new double[0] : perPositionBits.clone();
        }

        @Override
        public double[] perPositionBits() {
            return perPositionBits.clone();
        }
    }

    /**
     * Outcome of one FIPS-style statistical check.
     *
     * @param applicable {@code false} when the sample is too small (or a precondition
     *                   fails) for the test to carry any power; {@code passed} is then
     *                   meaningless and must not be reported as a pass or a failure
     */
    public record FipsCheck(String name, boolean applicable, boolean passed,
                            double statistic, double pValue, String detail) {}

    // ── State ──────────────────────────────────────────────────────────
    private final IronHttpClient client;
    private final CopyOnWriteArrayList<String> samples = new CopyOnWriteArrayList<>();
    private volatile double lastEntropy = 0.0;
    private volatile boolean aborted = false;
    private volatile int failedRequests = 0;
    private volatile int unmatchedResponses = 0;

    public SequencerEngine() {
        this(new IronHttpClient());
    }

    /** @param client transport to use; {@code null} falls back to a default client */
    public SequencerEngine(IronHttpClient client) {
        this.client = client != null ? client : new IronHttpClient();
    }

    // ── Sample collection ──────────────────────────────────────────────

    /**
     * Replays {@code request} {@code sampleCount} times, extracting one token per response
     * with {@code tokenRegex}.
     *
     * <p>The regex is matched against the <em>whole</em> response (status line, headers and
     * body) so that tokens carried in {@code Set-Cookie} or any other response header are
     * matched, not just tokens embedded in the body. It must contain at least one capture
     * group; group 1 is the token.
     *
     * <p>Requests are sent one at a time, in order, and each response is appended in that
     * same order, so the sequence the statistics describe is the sequence the server
     * actually produced. Responses that fail in transport or that do not match the regex
     * are counted ({@link #getFailedRequestCount()}, {@link #getUnmatchedResponseCount()})
     * and skipped rather than being recorded as empty tokens, which would fabricate
     * structure that the generator does not have.
     *
     * <p>Blocking: returns only once collection has finished or {@link #stop()} was called.
     * Call from a worker thread, never from the EDT.
     *
     * @param listener progress callbacks, may be {@code null}
     * @return the ordered tokens collected
     * @throws IllegalArgumentException if the request is null, the count is not positive,
     *                                  or the regex is invalid / has no capture group
     */
    public List<String> collectSamples(HttpRequestResponse request, String tokenRegex,
                                       int sampleCount, SequencerListener listener) {
        if (request == null) {
            throw new IllegalArgumentException("request must not be null");
        }
        if (sampleCount <= 0) {
            throw new IllegalArgumentException("sampleCount must be positive, was " + sampleCount);
        }
        Pattern pattern;
        try {
            pattern = Pattern.compile(tokenRegex == null ? "" : tokenRegex);
        } catch (PatternSyntaxException e) {
            throw new IllegalArgumentException("invalid token regex: " + e.getDescription(), e);
        }
        if (pattern.matcher("").groupCount() < 1) {
            throw new IllegalArgumentException(
                    "token regex must contain a capture group for the token value");
        }

        samples.clear();
        aborted = false;
        failedRequests = 0;
        unmatchedResponses = 0;

        for (int i = 0; i < sampleCount && !aborted; i++) {
            // Send a copy: the client mutates the exchange it returns, and reusing the
            // caller's object would let response i leak into request i+1.
            HttpRequestResponse response = client.send(request.copy());
            if (response.getStatusCode() == 0) {
                failedRequests++;
                continue;
            }
            Matcher matcher = pattern.matcher(response.getResponseAsString());
            if (matcher.find() && matcher.group(1) != null) {
                String token = matcher.group(1);
                samples.add(token);
                if (listener != null) {
                    listener.onSampleCollected(samples.size() - 1, token);
                }
            } else {
                unmatchedResponses++;
            }
        }

        List<String> collected = new ArrayList<>(samples);
        lastEntropy = analyzeEntropy(collected).bitsPerChar();
        if (listener != null) {
            listener.onComplete(collected);
        }
        return collected;
    }

    /** Requests that the in-flight {@link #collectSamples} run stop after the current send. */
    public void stop() {
        aborted = true;
    }

    // ── Statistical analysis ───────────────────────────────────────────

    /**
     * Position-wise Shannon entropy of the sample set.
     *
     * <p>For each character position, the entropy of the characters observed at that
     * position across all tokens is computed; the per-position values are summed to give
     * the generator's effective key space in bits. Only the first
     * {@code min(token length)} positions are analysed, since a shorter token has no
     * character to contribute at the later positions.
     *
     * <p>A single sample yields 0 bits at every position, which is the honest answer: one
     * observation cannot distinguish a constant from a perfect generator.
     */
    public EntropyResult analyzeEntropy(List<String> tokens) {
        List<String> valid = new ArrayList<>();
        int minLength = Integer.MAX_VALUE;
        if (tokens != null) {
            for (String t : tokens) {
                if (t == null) continue;
                valid.add(t);
                minLength = Math.min(minLength, t.length());
            }
        }
        int n = valid.size();
        if (n == 0 || minLength == Integer.MAX_VALUE || minLength == 0) {
            return new EntropyResult(0.0, 0.0, 0, n, new double[0]);
        }

        double[] perPosition = new double[minLength];
        double total = 0.0;
        Map<Character, Integer> freq = new HashMap<>();
        for (int pos = 0; pos < minLength; pos++) {
            freq.clear();
            for (String token : valid) {
                freq.merge(token.charAt(pos), 1, Integer::sum);
            }
            double h = 0.0;
            for (int count : freq.values()) {
                double p = (double) count / n;
                h -= p * (Math.log(p) / LOG2);
            }
            perPosition[pos] = h;
            total += h;
        }
        return new EntropyResult(total, total / minLength, minLength, n, perPosition);
    }

    /** Position-wise Shannon entropy in bits per character. */
    public double shannonEntropy(List<String> tokens) {
        return analyzeEntropy(tokens).bitsPerChar();
    }

    /** Total position-wise Shannon entropy in bits (the generator's effective key space). */
    public double totalEntropyBits(List<String> tokens) {
        return analyzeEntropy(tokens).totalBits();
    }

    /**
     * Perform chi-squared test on token bytes.
     * <p>
     * Concatenates all tokens, counts byte frequencies across 256 bins,
     * compares against expected uniform distribution.
     * </p>
     *
     * @param tokens list of token strings
     * @return chi-squared statistic
     */
    public double chiSquared(List<String> tokens) {
        byte[] allBytes = concatBytes(tokens);
        int totalBytes = allBytes.length;
        if (totalBytes == 0) return 0.0;

        long[] observed = new long[256];
        for (byte b : allBytes) {
            observed[b & 0xFF]++;
        }

        double expected = (double) totalBytes / 256.0;
        double chiSq = 0.0;
        for (int i = 0; i < 256; i++) {
            double diff = observed[i] - expected;
            chiSq += (diff * diff) / expected;
        }
        return chiSq;
    }

    /**
     * Compute serial correlation coefficient of token bytes.
     * <p>
     * Concatenates all tokens in collection order, then computes the Pearson correlation
     * coefficient between each byte and the next byte in the sequence.
     * </p>
     *
     * @param tokens list of token strings
     * @return serial correlation coefficient (-1.0 to 1.0)
     */
    public double serialCorrelation(List<String> tokens) {
        byte[] allBytes = concatBytes(tokens);
        int n = allBytes.length;
        if (n < 2) return 0.0;

        double sumX = 0, sumY = 0;
        for (int i = 0; i < n - 1; i++) {
            sumX += (allBytes[i] & 0xFF);
            sumY += (allBytes[i + 1] & 0xFF);
        }
        double meanX = sumX / (n - 1);
        double meanY = sumY / (n - 1);

        double sumXY = 0, sumX2 = 0, sumY2 = 0;
        for (int i = 0; i < n - 1; i++) {
            double x = (allBytes[i] & 0xFF) - meanX;
            double y = (allBytes[i + 1] & 0xFF) - meanY;
            sumXY += x * y;
            sumX2 += x * x;
            sumY2 += y * y;
        }

        double denominator = Math.sqrt(sumX2 * sumY2);
        if (denominator == 0) return 0.0;
        return sumXY / denominator;
    }

    /**
     * Compute character frequency distribution across all tokens.
     *
     * @param tokens list of token strings
     * @return map of character to its proportion (0.0 to 1.0)
     */
    public Map<Character, Double> characterFrequency(List<String> tokens) {
        if (tokens == null || tokens.isEmpty()) return Collections.emptyMap();

        Map<Character, Integer> counts = new HashMap<>();
        int total = 0;
        for (String token : tokens) {
            if (token == null) continue;
            for (char c : token.toCharArray()) {
                counts.merge(c, 1, Integer::sum);
                total++;
            }
        }
        if (total == 0) return Collections.emptyMap();

        Map<Character, Double> frequencies = new HashMap<>();
        for (Map.Entry<Character, Integer> entry : counts.entrySet()) {
            frequencies.put(entry.getKey(), (double) entry.getValue() / total);
        }
        return frequencies;
    }

    // ── FIPS-style checks ──────────────────────────────────────────────

    /** Runs the FIPS-style sanity checks over the concatenated token bit stream. */
    public List<FipsCheck> fipsChecks(List<String> tokens) {
        return List.of(monobitFrequencyTest(tokens), runsTest(tokens));
    }

    /**
     * NIST SP 800-22 frequency (monobit) test: are zeroes and ones present in roughly
     * equal proportion? Fails for a token stream dominated by one bit value, e.g. tokens
     * drawn from a small alphabet whose encoding pins several bits per byte.
     */
    public FipsCheck monobitFrequencyTest(List<String> tokens) {
        boolean[] bits = toBits(tokens);
        int n = bits.length;
        if (n < MIN_FIPS_BITS) {
            return new FipsCheck("Monobit frequency", false, false, 0.0, 1.0,
                    "needs at least " + MIN_FIPS_BITS + " bits, got " + n);
        }
        int ones = 0;
        for (boolean b : bits) {
            if (b) ones++;
        }
        double sObs = Math.abs(2.0 * ones - n) / Math.sqrt(n);
        double p = erfc(sObs / Math.sqrt(2.0));
        return new FipsCheck("Monobit frequency", true, p >= FIPS_ALPHA, sObs, p,
                ones + " of " + n + " bits set (proportion " + fmt((double) ones / n)
                        + "), p=" + fmt(p));
    }

    /**
     * NIST SP 800-22 runs test: does the bit stream oscillate too fast or too slowly for a
     * random source? Catches strictly alternating patterns that the monobit test passes.
     *
     * <p>Not applicable unless the proportion of ones is already within
     * {@code 2/sqrt(n)} of one half; on a stream that lopsided the runs statistic is
     * uninformative and the monobit result is the finding.
     */
    public FipsCheck runsTest(List<String> tokens) {
        boolean[] bits = toBits(tokens);
        int n = bits.length;
        if (n < MIN_FIPS_BITS) {
            return new FipsCheck("Runs", false, false, 0.0, 1.0,
                    "needs at least " + MIN_FIPS_BITS + " bits, got " + n);
        }
        int ones = 0;
        for (boolean b : bits) {
            if (b) ones++;
        }
        double pi = (double) ones / n;
        if (Math.abs(pi - 0.5) >= 2.0 / Math.sqrt(n)) {
            return new FipsCheck("Runs", false, false, 0.0, 1.0,
                    "not applicable: proportion of ones " + fmt(pi)
                            + " is too far from 0.5 (see the monobit result)");
        }
        int runs = 1;
        for (int i = 1; i < n; i++) {
            if (bits[i] != bits[i - 1]) runs++;
        }
        double expected = 2.0 * n * pi * (1.0 - pi);
        double z = Math.abs(runs - expected) / (2.0 * Math.sqrt(n) * pi * (1.0 - pi));
        double p = erfc(z / Math.sqrt(2.0));
        return new FipsCheck("Runs", true, p >= FIPS_ALPHA, runs, p,
                runs + " runs, expected " + fmt(expected) + ", p=" + fmt(p));
    }

    // ── Rating ─────────────────────────────────────────────────────────

    /**
     * Rate a token set by its total position-wise entropy, i.e. the effective key space an
     * attacker would have to search.
     *
     * <ul>
     *   <li>EXCELLENT: &ge; 128 bits</li>
     *   <li>REASONABLE: &ge; 64 bits</li>
     *   <li>POOR: &ge; 32 bits</li>
     *   <li>FAILED: below 32 bits, or fewer than two samples</li>
     * </ul>
     *
     * <p>Total bits rather than bits-per-character, because bits-per-character has no
     * fixed ceiling to compare against: a perfectly random hex token tops out at 4
     * bits/char and a base64 one at 6, so a per-character threshold rates a flawless
     * generator as broken purely for using a small alphabet.
     */
    public Rating rate(List<String> tokens) {
        EntropyResult result = analyzeEntropy(tokens);
        if (result.sampleCount() < 2) return Rating.FAILED;
        double total = result.totalBits();
        if (total >= 128.0) return Rating.EXCELLENT;
        if (total >= 64.0) return Rating.REASONABLE;
        if (total >= 32.0) return Rating.POOR;
        return Rating.FAILED;
    }

    /** Rating of the currently collected samples. */
    public Rating overallRating() {
        List<String> snapshot = new ArrayList<>(samples);
        lastEntropy = analyzeEntropy(snapshot).bitsPerChar();
        return rate(snapshot);
    }

    // ── Accessors ──────────────────────────────────────────────────────

    /** Collected samples, in the order the server produced them. */
    public List<String> getSamples() {
        return new ArrayList<>(samples);
    }

    /** Last computed entropy, in bits per character. */
    public double getLastEntropy() {
        return lastEntropy;
    }

    /** Requests in the last run that never produced a response. */
    public int getFailedRequestCount() {
        return failedRequests;
    }

    /** Responses in the last run that the token regex did not match. */
    public int getUnmatchedResponseCount() {
        return unmatchedResponses;
    }

    // ── Helpers ────────────────────────────────────────────────────────

    /**
     * Concatenated token bytes. ISO-8859-1 keeps one byte per character so the byte-level
     * statistics describe the token text itself rather than a platform-default encoding
     * that would vary between machines.
     */
    private static byte[] concatBytes(List<String> tokens) {
        if (tokens == null || tokens.isEmpty()) return new byte[0];
        StringBuilder sb = new StringBuilder();
        for (String token : tokens) {
            if (token != null) sb.append(token);
        }
        return sb.toString().getBytes(StandardCharsets.ISO_8859_1);
    }

    /** Concatenated tokens as a most-significant-bit-first bit stream. */
    private static boolean[] toBits(List<String> tokens) {
        byte[] bytes = concatBytes(tokens);
        boolean[] bits = new boolean[bytes.length * 8];
        for (int i = 0; i < bytes.length; i++) {
            int b = bytes[i] & 0xFF;
            for (int j = 0; j < 8; j++) {
                bits[i * 8 + j] = ((b >> (7 - j)) & 1) == 1;
            }
        }
        return bits;
    }

    /**
     * Complementary error function, Numerical Recipes {@code erfcc} rational approximation
     * (absolute error &lt; 1.2e-7) — enough for a pass/fail decision at alpha=0.01, and it
     * avoids pulling in a statistics dependency for two call sites.
     */
    private static double erfc(double x) {
        double z = Math.abs(x);
        double t = 2.0 / (2.0 + z);
        double ty = 4.0 * t - 2.0;
        double[] cof = {
                -1.3026537197817094, 6.4196979235649026e-1, 1.9476473204185836e-2,
                -9.561514786808631e-3, -9.46595344482036e-4, 3.66839497852761e-4,
                4.2523324806907e-5, -2.0278578112534e-5, -1.624290004647e-6,
                1.303655835580e-6, 1.5626441722e-8, -8.5238095915e-8,
                6.529054439e-9, 5.059343495e-9, -9.91364156e-10,
                -2.27365122e-10, 9.6467911e-11, 2.394038e-12,
                -6.886027e-12, 8.94487e-13, 3.13092e-13,
                -1.12708e-13, 3.81e-16, 7.106e-15,
                -1.523e-15, -9.4e-17, 1.21e-16, -2.8e-17
        };
        double d = 0.0, dd = 0.0;
        for (int j = cof.length - 1; j > 0; j--) {
            double tmp = d;
            d = ty * d - dd + cof[j];
            dd = tmp;
        }
        double ans = t * Math.exp(-z * z + 0.5 * (cof[0] + ty * d) - dd);
        return x >= 0.0 ? ans : 2.0 - ans;
    }

    /** Locale-independent formatting, so log/report text does not vary by machine locale. */
    private static String fmt(double v) {
        return String.format(Locale.ROOT, "%.4f", v);
    }
}

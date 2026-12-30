package com.ironsuite.core;

import com.ironsuite.core.net.IronHttpClient;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for {@link SequencerEngine}.
 *
 * <p>The statistical methods are checked against hand-computable known-answer vectors
 * rather than against "looks random enough" heuristics: a set of identical tokens must
 * measure 0 bits (a constant generator carries no information) and a uniform hex
 * generator must measure exactly log2(16) = 4 bits per character. Those two vectors are
 * what pin the position-wise definition of entropy in place — the previous
 * within-token implementation scored 0 bits for the hex vector and ~3 bits for a set of
 * identical tokens, i.e. exactly backwards.
 *
 * <p>Collection is exercised against a real loopback {@link HttpServer} on an ephemeral
 * port, so the suite needs no network access.
 */
class SequencerEngineTest {

    // Case-insensitive on purpose: header casing is not guaranteed on the wire (the JDK's
    // HttpServer emits "Set-cookie", HTTP/2 origins lowercase everything), so a
    // case-sensitive token regex silently collects nothing against a conforming server.
    private static final String COOKIE_REGEX = "(?i)Set-Cookie:\\s*JSESSIONID=([^;]+)";

    private HttpServer server;
    private String baseUrl;
    private final AtomicInteger counter = new AtomicInteger();

    @BeforeEach
    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        counter.set(0);

        // Issues an incrementing session cookie, so the collected order is verifiable.
        server.createContext("/token", exchange -> {
            int n = counter.getAndIncrement();
            exchange.getResponseHeaders().add("Set-Cookie", "JSESSIONID=tok" + n + "; Path=/");
            byte[] body = "ok".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });

        // Sets the cookie on every other request, to exercise the unmatched-response path.
        server.createContext("/flaky", exchange -> {
            int n = counter.getAndIncrement();
            if (n % 2 == 0) {
                exchange.getResponseHeaders().add("Set-Cookie", "JSESSIONID=even" + n + "; Path=/");
            }
            byte[] body = "ok".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });

        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    private HttpRequestResponse get(String path) {
        HttpRequestResponse req = new HttpRequestResponse();
        req.setMethod("GET");
        req.setUrl(baseUrl + path);
        return req;
    }

    /** 16 tokens of {@code length} chars; token k is hex digit k repeated. */
    private static List<String> uniformHexTokens(int length) {
        List<String> tokens = new ArrayList<>();
        for (char c : "0123456789abcdef".toCharArray()) {
            tokens.add(String.valueOf(c).repeat(length));
        }
        return tokens;
    }

    // ── Entropy: known-answer vectors ──────────────────────────────────

    @Test
    void identicalTokensCarryZeroEntropy() {
        SequencerEngine engine = new SequencerEngine();
        List<String> tokens = Collections.nCopies(10, "abcdefgh");

        SequencerEngine.EntropyResult result = engine.analyzeEntropy(tokens);

        assertEquals(0.0, result.totalBits(), 1e-12);
        assertEquals(0.0, result.bitsPerChar(), 1e-12);
        assertEquals(8, result.analyzedLength());
        assertEquals(10, result.sampleCount());
        assertEquals(SequencerEngine.Rating.FAILED, engine.rate(tokens));
    }

    @Test
    void entropyIsPositionWiseAcrossSamplesNotCharacterSpreadWithinAToken() {
        // Regression pin. Each token has 8 distinct characters, so a within-token measure
        // reports 3 bits/char and calls this generator healthy - while every sample is
        // identical and the generator is fully predictable.
        SequencerEngine engine = new SequencerEngine();
        List<String> constant = Collections.nCopies(8, "abcdefgh");

        assertEquals(0.0, engine.shannonEntropy(constant), 1e-12);
        assertEquals(0.0, engine.totalEntropyBits(constant), 1e-12);
    }

    @Test
    void uniformHexGeneratorScoresFourBitsPerCharacter() {
        SequencerEngine engine = new SequencerEngine();
        List<String> tokens = uniformHexTokens(32);

        SequencerEngine.EntropyResult result = engine.analyzeEntropy(tokens);

        assertEquals(4.0, result.bitsPerChar(), 1e-9, "log2(16) per position");
        assertEquals(128.0, result.totalBits(), 1e-9);
        assertEquals(32, result.analyzedLength());
        assertEquals(16, result.sampleCount());
        for (double bits : result.perPositionBits()) {
            assertEquals(4.0, bits, 1e-9);
        }
    }

    @Test
    void twoSymbolAlphabetScoresOneBitPerCharacter() {
        SequencerEngine engine = new SequencerEngine();
        List<String> tokens = List.of("00000000", "11111111");

        SequencerEngine.EntropyResult result = engine.analyzeEntropy(tokens);

        assertEquals(1.0, result.bitsPerChar(), 1e-12);
        assertEquals(8.0, result.totalBits(), 1e-12);
        // 8 bits of key space is trivially brute-forced, however clean the distribution.
        assertEquals(SequencerEngine.Rating.FAILED, engine.rate(tokens));
    }

    @Test
    void aSingleSampleCannotEvidenceAnyEntropy() {
        SequencerEngine engine = new SequencerEngine();
        List<String> tokens = List.of("9f3c8a1b7e5d2064");

        SequencerEngine.EntropyResult result = engine.analyzeEntropy(tokens);

        assertEquals(0.0, result.totalBits(), 1e-12);
        assertEquals(1, result.sampleCount());
        assertEquals(SequencerEngine.Rating.FAILED, engine.rate(tokens));
    }

    @Test
    void raggedTokensAreAnalysedOnlyToTheCommonLength() {
        SequencerEngine engine = new SequencerEngine();
        List<String> tokens = List.of("ab", "cdef");

        SequencerEngine.EntropyResult result = engine.analyzeEntropy(tokens);

        assertEquals(2, result.analyzedLength());
        assertEquals(2.0, result.totalBits(), 1e-12);
        assertEquals(1.0, result.bitsPerChar(), 1e-12);
    }

    @Test
    void nullAndEmptyAndAllNullInputsAreHandled() {
        SequencerEngine engine = new SequencerEngine();

        for (List<String> input : List.<List<String>>of(List.of(), java.util.Arrays.asList((String) null))) {
            SequencerEngine.EntropyResult result = engine.analyzeEntropy(input);
            assertEquals(0.0, result.totalBits());
            assertEquals(0, result.analyzedLength());
        }
        assertEquals(0.0, engine.analyzeEntropy(null).totalBits());
        assertEquals(0.0, engine.shannonEntropy(null));
        assertEquals(0.0, engine.chiSquared(null));
        assertEquals(0.0, engine.serialCorrelation(null));
        assertTrue(engine.characterFrequency(null).isEmpty());
        assertEquals(SequencerEngine.Rating.FAILED, engine.rate(null));
    }

    // ── Rating thresholds ──────────────────────────────────────────────

    @Test
    void ratingTracksTotalKeySpaceRatherThanAlphabetSize() {
        SequencerEngine engine = new SequencerEngine();

        // 4 bits/char * length, so a flawless hex generator is rated on how long its
        // tokens are, not penalised for having only 16 symbols.
        assertEquals(SequencerEngine.Rating.EXCELLENT, engine.rate(uniformHexTokens(32))); // 128 bits
        assertEquals(SequencerEngine.Rating.REASONABLE, engine.rate(uniformHexTokens(16))); // 64 bits
        assertEquals(SequencerEngine.Rating.POOR, engine.rate(uniformHexTokens(8)));        // 32 bits
        assertEquals(SequencerEngine.Rating.FAILED, engine.rate(uniformHexTokens(4)));      // 16 bits
    }

    // ── Byte-level statistics ──────────────────────────────────────────

    @Test
    void chiSquaredAndCharacterFrequencyDescribeTheTokenAlphabet() {
        SequencerEngine engine = new SequencerEngine();
        List<String> tokens = List.of("aaaa", "bbbb");

        // Two of 256 byte values used: a long way from uniform.
        assertTrue(engine.chiSquared(tokens) > 0.0);

        Map<Character, Double> freq = engine.characterFrequency(tokens);
        assertEquals(2, freq.size());
        assertEquals(0.5, freq.get('a'), 1e-12);
        assertEquals(0.5, freq.get('b'), 1e-12);
        assertEquals(1.0, freq.values().stream().mapToDouble(Double::doubleValue).sum(), 1e-12);
    }

    @Test
    void serialCorrelationIsZeroForAConstantByteStream() {
        SequencerEngine engine = new SequencerEngine();
        // Zero variance means an undefined coefficient; report 0 rather than NaN.
        assertEquals(0.0, engine.serialCorrelation(List.of("aaaaaaaa", "aaaaaaaa")), 1e-12);
    }

    // ── FIPS-style checks ──────────────────────────────────────────────

    @Test
    void balancedBitStreamPassesBothFipsChecks() {
        SequencerEngine engine = new SequencerEngine();
        // '3' is 0x33 = 00110011: half the bits set, and a run length that matches the
        // random expectation, so both tests should pass.
        List<String> tokens = Collections.nCopies(20, "33333333");

        List<SequencerEngine.FipsCheck> checks = engine.fipsChecks(tokens);
        assertEquals(2, checks.size());
        for (SequencerEngine.FipsCheck check : checks) {
            assertTrue(check.applicable(), check.name() + " should be applicable: " + check.detail());
            assertTrue(check.passed(), check.name() + " should pass: " + check.detail());
        }
    }

    @Test
    void runsTestCatchesStrictlyAlternatingBitsThatMonobitPasses() {
        SequencerEngine engine = new SequencerEngine();
        // 'U' is 0x55 = 01010101: perfectly balanced (monobit is happy) but oscillating on
        // every single bit, which no random source does. Only the runs test sees it.
        List<String> tokens = Collections.nCopies(20, "UUUUUUUU");

        SequencerEngine.FipsCheck monobit = engine.monobitFrequencyTest(tokens);
        assertTrue(monobit.applicable());
        assertTrue(monobit.passed(), "monobit should not flag a balanced stream: " + monobit.detail());

        SequencerEngine.FipsCheck runs = engine.runsTest(tokens);
        assertTrue(runs.applicable());
        assertFalse(runs.passed(), "runs test missed a strictly alternating stream: " + runs.detail());
        assertTrue(runs.pValue() < 0.01);
    }

    @Test
    void monobitFailsALopsidedBitStreamAndRunsBecomesInapplicable() {
        SequencerEngine engine = new SequencerEngine();
        // '0' is 0x30 = 00110000: only a quarter of the bits are set.
        List<String> tokens = Collections.nCopies(20, "00000000");

        SequencerEngine.FipsCheck monobit = engine.monobitFrequencyTest(tokens);
        assertTrue(monobit.applicable());
        assertFalse(monobit.passed(), "monobit missed a 25%-ones stream: " + monobit.detail());
        assertTrue(monobit.pValue() < 0.01);

        // With the proportion that far from 0.5 the runs statistic carries no information;
        // reporting it as a pass or a failure would be misleading either way.
        assertFalse(engine.runsTest(tokens).applicable());
    }

    @Test
    void fipsChecksAreReportedInapplicableBelowTheMinimumBitCount() {
        SequencerEngine engine = new SequencerEngine();
        List<String> tokens = List.of("abc"); // 24 bits

        for (SequencerEngine.FipsCheck check : engine.fipsChecks(tokens)) {
            assertFalse(check.applicable(), check.name() + " must not claim power over 24 bits");
            assertTrue(check.detail().contains("100"));
        }
    }

    // ── Collection ─────────────────────────────────────────────────────

    @Test
    void collectSamplesExtractsHeaderTokensInServerOrder() {
        SequencerEngine engine = new SequencerEngine();
        List<String> seen = new ArrayList<>();
        List<Integer> indices = new ArrayList<>();
        List<String> completed = new ArrayList<>();

        List<String> tokens = engine.collectSamples(get("/token"), COOKIE_REGEX, 5,
                new SequencerEngine.SequencerListener() {
                    @Override
                    public void onSampleCollected(int index, String token) {
                        indices.add(index);
                        seen.add(token);
                    }

                    @Override
                    public void onComplete(List<String> t) {
                        completed.addAll(t);
                    }
                });

        // Tokens live in Set-Cookie, not the body: body-only extraction finds nothing here.
        assertEquals(List.of("tok0", "tok1", "tok2", "tok3", "tok4"), tokens);
        assertEquals(tokens, seen);
        assertEquals(tokens, completed);
        assertEquals(List.of(0, 1, 2, 3, 4), indices, "listener indices must match sample order");
        assertEquals(tokens, engine.getSamples());
        assertEquals(0, engine.getFailedRequestCount());
        assertEquals(0, engine.getUnmatchedResponseCount());
    }

    @Test
    void unmatchedResponsesAreCountedAndSkippedRatherThanRecordedAsEmptyTokens() {
        SequencerEngine engine = new SequencerEngine();

        List<String> tokens = engine.collectSamples(get("/flaky"), COOKIE_REGEX, 4, null);

        assertEquals(List.of("even0", "even2"), tokens);
        assertEquals(2, engine.getUnmatchedResponseCount());
        assertEquals(0, engine.getFailedRequestCount());
    }

    @Test
    void transportFailuresAreCountedNotTreatedAsTokens() throws IOException {
        int deadPort;
        try (ServerSocket probe = new ServerSocket(0, 0, InetAddress.getByName("127.0.0.1"))) {
            deadPort = probe.getLocalPort();
        }
        SequencerEngine engine = new SequencerEngine(new IronHttpClient(500, 500));
        HttpRequestResponse req = new HttpRequestResponse();
        req.setMethod("GET");
        req.setUrl("http://127.0.0.1:" + deadPort + "/token");

        List<String> tokens = engine.collectSamples(req, COOKIE_REGEX, 3, null);

        assertTrue(tokens.isEmpty());
        assertEquals(3, engine.getFailedRequestCount());
        assertEquals(0, engine.getUnmatchedResponseCount());
        assertEquals(SequencerEngine.Rating.FAILED, engine.overallRating());
    }

    @Test
    void stopHaltsCollectionAfterTheCurrentRequest() {
        SequencerEngine engine = new SequencerEngine();

        List<String> tokens = engine.collectSamples(get("/token"), COOKIE_REGEX, 500,
                new SequencerEngine.SequencerListener() {
                    @Override
                    public void onSampleCollected(int index, String token) {
                        if (index == 1) engine.stop();
                    }

                    @Override
                    public void onComplete(List<String> t) {
                    }
                });

        assertEquals(2, tokens.size(), "stop() must end the run, not just flag it");
        assertEquals(List.of("tok0", "tok1"), tokens);
    }

    @Test
    void collectionUpdatesTheCachedEntropyAndRating() {
        SequencerEngine engine = new SequencerEngine();

        engine.collectSamples(get("/token"), COOKIE_REGEX, 4, null);

        // tok0..tok3 differ only in the last character, so entropy is 2 bits over 4
        // positions: a sequential counter must not be rated as random.
        assertEquals(2.0, engine.totalEntropyBits(engine.getSamples()), 1e-12);
        assertEquals(0.5, engine.getLastEntropy(), 1e-12);
        assertEquals(SequencerEngine.Rating.FAILED, engine.overallRating());
    }

    // ── Input validation ───────────────────────────────────────────────

    @Test
    void invalidCollectionArgumentsAreRejected() {
        SequencerEngine engine = new SequencerEngine();

        assertThrows(IllegalArgumentException.class,
                () -> engine.collectSamples(null, COOKIE_REGEX, 5, null));
        assertThrows(IllegalArgumentException.class,
                () -> engine.collectSamples(get("/token"), COOKIE_REGEX, 0, null));
        assertThrows(IllegalArgumentException.class,
                () -> engine.collectSamples(get("/token"), "JSESSIONID=([a", 5, null));
        // No capture group means there is nothing to extract; failing fast beats collecting
        // 500 samples and reporting zero matches.
        assertThrows(IllegalArgumentException.class,
                () -> engine.collectSamples(get("/token"), "JSESSIONID=[^;]+", 5, null));
    }
}

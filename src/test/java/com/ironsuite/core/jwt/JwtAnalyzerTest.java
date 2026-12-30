package com.ironsuite.core.jwt;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for {@link JwtAnalyzer}, a pure-crypto engine (no network).
 *
 * <p>The load-bearing assertion is the HMAC known-answer: {@link #KNOWN_TOKEN} is the canonical
 * jwt.io HS256 example signed with {@link #KNOWN_SECRET}. {@code bruteForceSecret} recovering that
 * secret means the engine's HMAC-SHA256 + Base64URL signing reproduces a real-world signature
 * byte-for-byte — if the MAC algorithm, the signing-input framing, or the Base64URL alphabet were
 * off, no candidate would match. The re-signing attacks are then checked by round-tripping the
 * emitted token back through {@code bruteForceSecret}, which proves each one is self-consistently
 * signed rather than merely well-formed.
 */
class JwtAnalyzerTest {

    // Canonical jwt.io HS256 example: {"alg":"HS256","typ":"JWT"} /
    // {"sub":"1234567890","name":"John Doe","iat":1516239022} signed with the secret below.
    private static final String KNOWN_TOKEN =
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            + ".eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ"
            + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
    private static final String KNOWN_SECRET = "your-256-bit-secret";

    private final JwtAnalyzer analyzer = new JwtAnalyzer();

    /** Builds a 3-part token with a dummy signature; decode() does not verify signatures. */
    private static String token(String headerJson, String payloadJson) {
        Base64.Encoder enc = Base64.getUrlEncoder().withoutPadding();
        return enc.encodeToString(headerJson.getBytes(StandardCharsets.UTF_8))
                + "." + enc.encodeToString(payloadJson.getBytes(StandardCharsets.UTF_8))
                + ".AAAA";
    }

    // ── decode ─────────────────────────────────────────────────────────

    @Test
    void decodeParsesHeaderPayloadAndSignatureOfAKnownToken() {
        JwtAnalyzer.JwtToken t = analyzer.decode(KNOWN_TOKEN);

        assertEquals("HS256", t.header().get("alg"));
        assertEquals("JWT", t.header().get("typ"));
        assertEquals("1234567890", t.payload().get("sub"));
        assertEquals("John Doe", t.payload().get("name"));
        assertEquals(32, t.signature().length, "HS256 signature is 32 bytes");
        assertEquals(3, t.rawParts().length);
    }

    @Test
    void decodeAcceptsAnUnsignedTwoPartToken() {
        String twoPart = KNOWN_TOKEN.substring(0, KNOWN_TOKEN.lastIndexOf('.'));

        JwtAnalyzer.JwtToken t = analyzer.decode(twoPart);

        assertEquals(2, t.rawParts().length);
        assertEquals(0, t.signature().length, "no signature part means empty signature");
    }

    @Test
    void malformedTokensAreRejected() {
        assertThrows(IllegalArgumentException.class, () -> analyzer.decode(null));
        assertThrows(IllegalArgumentException.class, () -> analyzer.decode("   "));
        assertThrows(IllegalArgumentException.class, () -> analyzer.decode("onlyonepart"));
        assertThrows(IllegalArgumentException.class, () -> analyzer.decode("a.b.c.d"));
        // Empty payload segment → Gson returns null; the decode() guard must reject it rather
        // than emit a JwtToken that NPEs later.
        String emptyPayload = "eyJhbGciOiJIUzI1NiJ9.." ; // header . <empty> . <empty>
        assertThrows(IllegalArgumentException.class, () -> analyzer.decode(emptyPayload));
    }

    // ── bruteForceSecret (HMAC known-answer) ───────────────────────────

    @Test
    void bruteForceRecoversTheSecretOfARealSignature() {
        // Recovering the jwt.io secret proves HMAC-SHA256 + Base64URL signing is byte-exact.
        String found = analyzer.bruteForceSecret(
                KNOWN_TOKEN, List.of("wrong", "password", KNOWN_SECRET, "admin"));

        assertEquals(KNOWN_SECRET, found);
    }

    @Test
    void bruteForceReturnsNullWhenTheSecretIsNotInTheWordlist() {
        assertNull(analyzer.bruteForceSecret(KNOWN_TOKEN, List.of("nope", "still-nope")));
    }

    @Test
    void bruteForceReturnsNullForAnUnsignedToken() {
        String twoPart = KNOWN_TOKEN.substring(0, KNOWN_TOKEN.lastIndexOf('.'));
        assertNull(analyzer.bruteForceSecret(twoPart, List.of(KNOWN_SECRET)));
    }

    // ── noneAlgorithm ──────────────────────────────────────────────────

    @Test
    void noneAlgorithmSetsAlgNoneAndStripsTheSignature() {
        String forged = analyzer.noneAlgorithm(KNOWN_TOKEN);

        assertTrue(forged.endsWith("."), "none-alg token carries an empty signature part");
        JwtAnalyzer.JwtToken t = analyzer.decode(forged);
        assertEquals("none", t.header().get("alg"));
        assertEquals(0, t.signature().length);
        // Payload is preserved from the original.
        assertEquals("1234567890", t.payload().get("sub"));
    }

    // ── algorithmConfusion ─────────────────────────────────────────────

    @Test
    void algorithmConfusionSignsWithHs256UsingThePublicKeyAsSecret() {
        byte[] publicKey = "-----BEGIN PUBLIC KEY-----\nMFkw...\n-----END PUBLIC KEY-----"
                .getBytes(StandardCharsets.UTF_8);

        String forged = analyzer.algorithmConfusion(KNOWN_TOKEN, publicKey);

        JwtAnalyzer.JwtToken t = analyzer.decode(forged);
        assertEquals("HS256", t.header().get("alg"), "alg switched to the symmetric algorithm");
        // The forged token verifies when the public-key bytes are used as the HMAC secret —
        // exactly the confusion the attack exploits.
        assertEquals(new String(publicKey, StandardCharsets.UTF_8),
                analyzer.bruteForceSecret(forged, List.of(new String(publicKey, StandardCharsets.UTF_8))));
    }

    // ── manipulateClaim ────────────────────────────────────────────────

    @Test
    void manipulateClaimChangesTheClaimAndReSignsWithTheSecret() {
        String forged = analyzer.manipulateClaim(KNOWN_TOKEN, "admin", true, KNOWN_SECRET);

        JwtAnalyzer.JwtToken t = analyzer.decode(forged);
        assertEquals(Boolean.TRUE, t.payload().get("admin"), "new claim present");
        assertEquals("1234567890", t.payload().get("sub"), "existing claims preserved");
        // Re-signing is correct: the new token brute-forces back to the same secret.
        assertEquals(KNOWN_SECRET, analyzer.bruteForceSecret(forged, List.of(KNOWN_SECRET)));
    }

    @Test
    void manipulateClaimHonoursTheHeaderAlgorithm() {
        // HS512 header → 64-byte HMAC-SHA512 signature, and it must round-trip.
        String hs512 = token("{\"alg\":\"HS512\"}", "{\"role\":\"user\"}");

        String forged = analyzer.manipulateClaim(hs512, "role", "admin", "sekret");

        JwtAnalyzer.JwtToken t = analyzer.decode(forged);
        assertEquals("admin", t.payload().get("role"));
        assertEquals(64, t.signature().length, "HS512 signature is 64 bytes");
        assertEquals("sekret", analyzer.bruteForceSecret(forged, List.of("sekret")));
    }

    @Test
    void unsupportedSigningAlgorithmIsRejected() {
        // An asymmetric alg has no HMAC equivalent; re-signing must fail loudly, not silently.
        String rs256 = token("{\"alg\":\"RS256\"}", "{\"sub\":\"x\"}");

        assertThrows(IllegalArgumentException.class,
                () -> analyzer.manipulateClaim(rs256, "sub", "y", "secret"));
    }

    // ── sign (edit & re-sign primitive) ────────────────────────────────

    @Test
    void signProducesATokenThatBruteForceRecoversItsSecret() {
        // Round-trip is the load-bearing check: an emitted token whose secret brute-forces back
        // is self-consistently signed. (Equality vs. the jwt.io string is impossible because Gson
        // re-types iat=1516239022 as a Double, so self-consistency is the right invariant.)
        String jwt = analyzer.sign("{\"alg\":\"HS256\",\"typ\":\"JWT\"}", "{\"sub\":\"42\",\"admin\":true}", "topsecret");

        JwtAnalyzer.JwtToken t = analyzer.decode(jwt);
        assertEquals("42", t.payload().get("sub"));
        assertEquals(Boolean.TRUE, t.payload().get("admin"));
        assertEquals(32, t.signature().length, "HS256 signature is 32 bytes");
        assertEquals("topsecret", analyzer.bruteForceSecret(jwt, List.of("nope", "topsecret")));
    }

    @Test
    void signHonoursTheHs512HeaderAlgorithm() {
        String jwt = analyzer.sign("{\"alg\":\"HS512\"}", "{\"role\":\"user\"}", "k");

        assertEquals(64, analyzer.decode(jwt).signature().length, "HS512 signature is 64 bytes");
        assertEquals("k", analyzer.bruteForceSecret(jwt, List.of("k")));
    }

    @Test
    void signRejectsMalformedOrNullJson() {
        // Operator-editable input: a Gson parse failure must surface as IllegalArgumentException,
        // not an unchecked JsonParseException that escapes the panel's error handling.
        assertThrows(IllegalArgumentException.class, () -> analyzer.sign("not json", "{}", "s"));
        assertThrows(IllegalArgumentException.class, () -> analyzer.sign("{}", "[1,2,3]", "s"));
        assertThrows(IllegalArgumentException.class, () -> analyzer.sign(null, "{}", "s"));
    }
}

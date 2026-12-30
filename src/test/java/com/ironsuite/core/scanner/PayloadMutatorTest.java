package com.ironsuite.core.scanner;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link PayloadMutator}.
 *
 * <p>All methods are static, pure, and deterministic (the partial-encoder uses a
 * fixed RNG seed), so these are stable known-answer / property-based tests that
 * pass against the current implementation.
 */
class PayloadMutatorTest {

    // ---------- encode: single strategies ----------

    @Test
    void urlEncoding_encodesAngleBrackets() {
        assertEquals("%3Cx%3E", PayloadMutator.encode("<x>", PayloadMutator.EncodingType.URL));
    }

    @Test
    void doubleUrlEncoding_encodesThePercentSigns() {
        assertEquals("%253Cx%253E", PayloadMutator.encode("<x>", PayloadMutator.EncodingType.DOUBLE_URL));
    }

    @Test
    void htmlEncoding_usesNumericEntities() {
        assertEquals("&#60;x&#62;", PayloadMutator.encode("<x>", PayloadMutator.EncodingType.HTML));
    }

    @Test
    void base64Encoding_matchesStandardBase64() {
        assertEquals("dGVzdA==", PayloadMutator.encode("test", PayloadMutator.EncodingType.BASE64));
    }

    @Test
    void unicodeEncoding_emitsBackslashUAndHex() {
        String r = PayloadMutator.encode("A", PayloadMutator.EncodingType.UNICODE);
        assertEquals(6, r.length());
        assertEquals('\\', r.charAt(0));
        assertEquals('u', r.charAt(1));
        assertTrue(r.endsWith("0041"));
    }

    @Test
    void hexEncoding_emitsBackslashXAndHex() {
        String r = PayloadMutator.encode("A", PayloadMutator.EncodingType.HEX);
        assertEquals(4, r.length());
        assertEquals('\\', r.charAt(0));
        assertEquals('x', r.charAt(1));
        assertTrue(r.endsWith("41"));
    }

    @Test
    void utf8OverlongEncoding_mapsSpecialCharacters() {
        assertEquals("%c0%bca%c0%be",
                PayloadMutator.encode("<a>", PayloadMutator.EncodingType.UTF8_OVERLONG));
    }

    // ---------- chain ----------

    @Test
    void chain_appliesEncodingsInSequence() {
        String chained = PayloadMutator.chain("<x>",
                List.of(PayloadMutator.EncodingType.URL, PayloadMutator.EncodingType.URL));
        assertEquals("%253Cx%253E", chained);
        assertEquals(PayloadMutator.encode("<x>", PayloadMutator.EncodingType.DOUBLE_URL), chained);
    }

    @Test
    void chain_emptyListReturnsOriginal() {
        assertEquals("abc", PayloadMutator.chain("abc", List.of()));
    }

    // ---------- mutate / mutateXss / mutateSqli ----------

    @Test
    void mutate_firstEntryIsOriginalAndIncludesKnownVariants() {
        List<String> mutations = PayloadMutator.mutate("abc");
        assertEquals(16, mutations.size());
        assertEquals("abc", mutations.get(0));
        assertTrue(mutations.contains("ABC"));       // uppercase variant
        assertTrue(mutations.contains("abc%00"));     // trailing null byte
        assertTrue(mutations.contains("%00abc"));     // leading null byte
    }

    @Test
    void mutateXss_extendsBaseMutationsWithXssBypasses() {
        List<String> mutations = PayloadMutator.mutateXss("<script>");
        assertEquals(24, mutations.size());
        assertEquals("<script>", mutations.get(0));
        assertTrue(mutations.contains("<ScRiPt>"));
    }

    @Test
    void mutateSqli_extendsBaseMutationsWithSqliBypasses() {
        List<String> mutations = PayloadMutator.mutateSqli("1 OR 1=1");
        assertEquals(26, mutations.size());
        assertEquals("1 OR 1=1", mutations.get(0));
        assertTrue(mutations.contains("1 OR 1=1-- -"));
        assertTrue(mutations.contains("1 OR 1=1#"));
    }

    @Test
    void encodingType_hasExpectedStrategyCount() {
        assertEquals(7, PayloadMutator.EncodingType.values().length);
    }
}

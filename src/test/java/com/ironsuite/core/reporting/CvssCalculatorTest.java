package com.ironsuite.core.reporting;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link CvssCalculator}.
 *
 * <p>Uses canonical, published CVSS v3.1 base scores as known-answer fixtures.
 */
class CvssCalculatorTest {

    @Test
    void unauthenticatedRce_scopeUnchanged_scores98Critical() {
        CvssCalculator.CvssResult r =
                CvssCalculator.calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
        assertEquals(9.8, r.baseScore(), 0.001);
        assertEquals("Critical", r.severity());
    }

    @Test
    void unauthenticatedRce_scopeChanged_scores10Critical() {
        CvssCalculator.CvssResult r =
                CvssCalculator.calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H");
        assertEquals(10.0, r.baseScore(), 0.001);
        assertEquals("Critical", r.severity());
    }

    @Test
    void noImpact_scoresZeroNone() {
        CvssCalculator.CvssResult r =
                CvssCalculator.calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N");
        assertEquals(0.0, r.baseScore(), 0.001);
        assertEquals("None", r.severity());
    }

    @Test
    void reflectedXss_scores61Medium() {
        CvssCalculator.CvssResult r =
                CvssCalculator.calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N");
        assertEquals(6.1, r.baseScore(), 0.001);
        assertEquals("Medium", r.severity());
    }

    @Test
    void qualitativeRating_respectsSpecBoundaries() {
        assertEquals("None", CvssCalculator.qualitativeRating(0.0));
        assertEquals("Low", CvssCalculator.qualitativeRating(0.1));
        assertEquals("Low", CvssCalculator.qualitativeRating(3.9));
        assertEquals("Medium", CvssCalculator.qualitativeRating(4.0));
        assertEquals("Medium", CvssCalculator.qualitativeRating(6.9));
        assertEquals("High", CvssCalculator.qualitativeRating(7.0));
        assertEquals("High", CvssCalculator.qualitativeRating(8.9));
        assertEquals("Critical", CvssCalculator.qualitativeRating(9.0));
        assertEquals("Critical", CvssCalculator.qualitativeRating(10.0));
    }

    @Test
    void vectorString_roundTripsThroughParse() {
        String v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        CvssCalculator.CvssVector parsed = CvssCalculator.CvssVector.parse(v);
        assertEquals(v, parsed.toVectorString());
    }

    @Test
    void result_reportsImpactAndExploitabilitySubScores() {
        CvssCalculator.CvssResult r =
                CvssCalculator.calculate("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
        // Sub-scores are populated and positive for a high-impact network vector.
        assertTrue(r.impactScore() > 0.0);
        assertTrue(r.exploitabilityScore() > 0.0);
        assertEquals("9.8 (Critical)", r.formatted());
    }

    @Test
    void presets_resolveToExpectedScores() {
        assertTrue(CvssCalculator.PRESETS.containsKey("SQL Injection"));

        CvssCalculator.CvssResult sqli =
                CvssCalculator.calculate(CvssCalculator.PRESETS.get("SQL Injection"));
        assertEquals(9.8, sqli.baseScore(), 0.001);
        assertEquals("Critical", sqli.severity());
    }
}

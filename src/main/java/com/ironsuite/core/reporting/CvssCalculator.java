package com.ironsuite.core.reporting;

import java.util.*;

/**
 * CVSS v3.1 Base Score Calculator.
 * Implements the Common Vulnerability Scoring System specification
 * for quantifying the severity of security vulnerabilities.
 *
 * @see <a href="https://www.first.org/cvss/v3.1/specification-document">CVSS v3.1 Specification</a>
 */
public class CvssCalculator {

    // Attack Vector (AV)
    public enum AttackVector { NETWORK(0.85), ADJACENT(0.62), LOCAL(0.55), PHYSICAL(0.20);
        final double weight; AttackVector(double w) { this.weight = w; }
    }
    // Attack Complexity (AC)
    public enum AttackComplexity { LOW(0.77), HIGH(0.44);
        final double weight; AttackComplexity(double w) { this.weight = w; }
    }
    // Privileges Required (PR)
    public enum PrivilegesRequired {
        NONE(0.85, 0.85), LOW(0.62, 0.68), HIGH(0.27, 0.50);
        final double weightUnchanged, weightChanged;
        PrivilegesRequired(double wu, double wc) { this.weightUnchanged = wu; this.weightChanged = wc; }
        double weight(boolean scopeChanged) { return scopeChanged ? weightChanged : weightUnchanged; }
    }
    // User Interaction (UI)
    public enum UserInteraction { NONE(0.85), REQUIRED(0.62);
        final double weight; UserInteraction(double w) { this.weight = w; }
    }
    // Scope (S)
    public enum Scope { UNCHANGED, CHANGED }
    // CIA Impact
    public enum Impact { NONE(0.0), LOW(0.22), HIGH(0.56);
        final double weight; Impact(double w) { this.weight = w; }
    }

    /**
     * CVSS v3.1 input vector with all base metrics.
     */
    public record CvssVector(
            AttackVector attackVector,
            AttackComplexity attackComplexity,
            PrivilegesRequired privilegesRequired,
            UserInteraction userInteraction,
            Scope scope,
            Impact confidentiality,
            Impact integrity,
            Impact availability
    ) {
        /**
         * Parse a CVSS vector string like "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
         */
        public static CvssVector parse(String vectorString) {
            Map<String, String> parts = new LinkedHashMap<>();
            for (String part : vectorString.split("/")) {
                String[] kv = part.split(":");
                if (kv.length == 2) parts.put(kv[0], kv[1]);
            }

            return new CvssVector(
                    switch (parts.getOrDefault("AV", "N")) {
                        case "A" -> AttackVector.ADJACENT;
                        case "L" -> AttackVector.LOCAL;
                        case "P" -> AttackVector.PHYSICAL;
                        default -> AttackVector.NETWORK;
                    },
                    "H".equals(parts.getOrDefault("AC", "L")) ? AttackComplexity.HIGH : AttackComplexity.LOW,
                    switch (parts.getOrDefault("PR", "N")) {
                        case "L" -> PrivilegesRequired.LOW;
                        case "H" -> PrivilegesRequired.HIGH;
                        default -> PrivilegesRequired.NONE;
                    },
                    "R".equals(parts.getOrDefault("UI", "N")) ? UserInteraction.REQUIRED : UserInteraction.NONE,
                    "C".equals(parts.getOrDefault("S", "U")) ? Scope.CHANGED : Scope.UNCHANGED,
                    parseImpact(parts.getOrDefault("C", "N")),
                    parseImpact(parts.getOrDefault("I", "N")),
                    parseImpact(parts.getOrDefault("A", "N"))
            );
        }

        private static Impact parseImpact(String val) {
            return switch (val) {
                case "L" -> Impact.LOW;
                case "H" -> Impact.HIGH;
                default -> Impact.NONE;
            };
        }

        /**
         * Generate the vector string representation.
         */
        public String toVectorString() {
            return String.format("CVSS:3.1/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s",
                    avCode(), acCode(), prCode(), uiCode(), sCode(),
                    impactCode(confidentiality), impactCode(integrity), impactCode(availability));
        }

        private String avCode() { return switch (attackVector) {
            case NETWORK -> "N"; case ADJACENT -> "A"; case LOCAL -> "L"; case PHYSICAL -> "P";
        }; }
        private String acCode() { return attackComplexity == AttackComplexity.HIGH ? "H" : "L"; }
        private String prCode() { return switch (privilegesRequired) {
            case NONE -> "N"; case LOW -> "L"; case HIGH -> "H";
        }; }
        private String uiCode() { return userInteraction == UserInteraction.REQUIRED ? "R" : "N"; }
        private String sCode() { return scope == Scope.CHANGED ? "C" : "U"; }
        private String impactCode(Impact i) { return switch (i) {
            case NONE -> "N"; case LOW -> "L"; case HIGH -> "H";
        }; }
    }

    /**
     * CVSS calculation result with score and qualitative rating.
     */
    public record CvssResult(
            double baseScore,
            String severity,
            double impactScore,
            double exploitabilityScore,
            String vectorString
    ) {
        public String formatted() {
            return String.format("%.1f (%s)", baseScore, severity);
        }
    }

    /**
     * Calculate the CVSS v3.1 base score from a vector.
     */
    public static CvssResult calculate(CvssVector vector) {
        boolean scopeChanged = vector.scope() == Scope.CHANGED;

        // Impact Sub-Score (ISS)
        double iss = 1.0 - (
                (1.0 - vector.confidentiality().weight) *
                (1.0 - vector.integrity().weight) *
                (1.0 - vector.availability().weight)
        );

        // Impact
        double impact;
        if (scopeChanged) {
            impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
        } else {
            impact = 6.42 * iss;
        }

        // Exploitability
        double exploitability = 8.22 *
                vector.attackVector().weight *
                vector.attackComplexity().weight *
                vector.privilegesRequired().weight(scopeChanged) *
                vector.userInteraction().weight;

        // Base Score
        double baseScore;
        if (impact <= 0) {
            baseScore = 0;
        } else if (scopeChanged) {
            baseScore = Math.min(1.08 * (impact + exploitability), 10.0);
        } else {
            baseScore = Math.min(impact + exploitability, 10.0);
        }
        baseScore = roundUp(baseScore);

        String severity = qualitativeRating(baseScore);

        return new CvssResult(baseScore, severity, roundUp(impact), roundUp(exploitability), vector.toVectorString());
    }

    /**
     * Calculate from a vector string.
     */
    public static CvssResult calculate(String vectorString) {
        return calculate(CvssVector.parse(vectorString));
    }

    /**
     * Get qualitative severity rating per CVSS v3.1 spec.
     */
    public static String qualitativeRating(double score) {
        if (score == 0.0) return "None";
        if (score <= 3.9) return "Low";
        if (score <= 6.9) return "Medium";
        if (score <= 8.9) return "High";
        return "Critical";
    }

    /**
     * CVSS roundup function per specification.
     */
    private static double roundUp(double value) {
        return Math.ceil(value * 10.0) / 10.0;
    }

    /**
     * Common preset vectors for quick scoring.
     */
    public static final Map<String, String> PRESETS = Map.ofEntries(
            Map.entry("Remote Code Execution (Unauthenticated)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"),
            Map.entry("SQL Injection", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Map.entry("Reflected XSS", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            Map.entry("Stored XSS", "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N"),
            Map.entry("SSRF (Internal)", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N"),
            Map.entry("CSRF", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"),
            Map.entry("Open Redirect", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"),
            Map.entry("Missing Security Headers", "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"),
            Map.entry("IDOR", "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"),
            Map.entry("Directory Traversal", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"),
            Map.entry("Command Injection", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            Map.entry("XXE", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:L"),
            Map.entry("Information Disclosure", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N")
    );
}

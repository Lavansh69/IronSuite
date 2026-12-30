package com.ironsuite.core.scanner;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.*;

/**
 * Payload mutation and encoding engine for WAF bypass and vulnerability testing.
 * Supports encoding chains and WAF evasion mutations.
 */
public class PayloadMutator {

    public enum EncodingType {
        URL, DOUBLE_URL, HTML, UNICODE, BASE64, HEX, UTF8_OVERLONG
    }

    /**
     * Encode a payload with a specific encoding type.
     */
    public static String encode(String payload, EncodingType type) {
        return switch (type) {
            case URL -> URLEncoder.encode(payload, StandardCharsets.UTF_8);
            case DOUBLE_URL -> URLEncoder.encode(URLEncoder.encode(payload, StandardCharsets.UTF_8), StandardCharsets.UTF_8);
            case HTML -> htmlEncode(payload);
            case UNICODE -> unicodeEncode(payload);
            case BASE64 -> Base64.getEncoder().encodeToString(payload.getBytes(StandardCharsets.UTF_8));
            case HEX -> hexEncode(payload);
            case UTF8_OVERLONG -> utf8OverlongEncode(payload);
        };
    }

    /**
     * Apply a chain of encodings in sequence.
     */
    public static String chain(String payload, List<EncodingType> types) {
        String result = payload;
        for (EncodingType type : types) {
            result = encode(result, type);
        }
        return result;
    }

    /**
     * Generate all common mutations of a payload for WAF bypass.
     */
    public static List<String> mutate(String payload) {
        List<String> mutations = new ArrayList<>();
        mutations.add(payload); // Original

        // URL encoded
        mutations.add(encode(payload, EncodingType.URL));
        // Double URL encoded
        mutations.add(encode(payload, EncodingType.DOUBLE_URL));
        // HTML entity encoded
        mutations.add(encode(payload, EncodingType.HTML));
        // Unicode encoded
        mutations.add(encode(payload, EncodingType.UNICODE));
        // Case variations
        mutations.add(payload.toUpperCase());
        mutations.add(caseAlternate(payload));
        // Null byte insertion
        mutations.add(payload + "%00");
        mutations.add("%00" + payload);
        // Comment insertion (for SQL/HTML)
        mutations.add(insertComments(payload));
        // Whitespace alternatives
        mutations.add(payload.replace(" ", "%09"));  // tab
        mutations.add(payload.replace(" ", "%0a"));  // newline
        mutations.add(payload.replace(" ", "%0d"));  // carriage return
        mutations.add(payload.replace(" ", "/**/"));  // SQL comment
        // Encoding mixing
        mutations.add(partialUrlEncode(payload));
        // Line break insertion
        mutations.add(payload.replace(">", "%0a>"));

        return mutations;
    }

    /**
     * Generate XSS-specific payload mutations.
     */
    public static List<String> mutateXss(String basePayload) {
        List<String> mutations = new ArrayList<>(mutate(basePayload));
        // Additional XSS-specific bypasses
        mutations.add(basePayload.replace("script", "scr\nipt"));
        mutations.add(basePayload.replace("script", "scr%00ipt"));
        mutations.add(basePayload.replace("<", "\u003c").replace(">", "\u003e"));
        mutations.add(basePayload.replace("alert", "al\\u0065rt"));
        mutations.add(basePayload.replace("onerror", "ONERROR"));
        mutations.add(basePayload.replace("<script>", "<script >"));
        mutations.add(basePayload.replace("<script>", "<ScRiPt>"));
        mutations.add(basePayload.replace("<", "<<").replace(">", ">>"));
        return mutations;
    }

    /**
     * Generate SQL injection payload mutations.
     */
    public static List<String> mutateSqli(String basePayload) {
        List<String> mutations = new ArrayList<>(mutate(basePayload));
        mutations.add(basePayload.replace(" ", "/**/"));
        mutations.add(basePayload.replace("'", "\\'" ));
        mutations.add(basePayload.replace("SELECT", "SeLeCt"));
        mutations.add(basePayload.replace("UNION", "UnIoN"));
        mutations.add(basePayload.replace("OR", "||"));
        mutations.add(basePayload.replace("AND", "&&"));
        mutations.add(basePayload.replace(" ", "%20"));
        mutations.add(basePayload + "-- -");
        mutations.add(basePayload + "#");
        mutations.add(basePayload + ";%00");
        return mutations;
    }

    // ── Private encoding helpers ──

    private static String htmlEncode(String input) {
        StringBuilder sb = new StringBuilder();
        for (char c : input.toCharArray()) {
            if (c > 127 || c == '<' || c == '>' || c == '&' || c == '"' || c == '\'') {
                sb.append("&#").append((int) c).append(";");
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static String unicodeEncode(String input) {
        StringBuilder sb = new StringBuilder();
        for (char c : input.toCharArray()) {
            sb.append(String.format("\\u%04x", (int) c));
        }
        return sb.toString();
    }

    private static String hexEncode(String input) {
        StringBuilder sb = new StringBuilder();
        for (byte b : input.getBytes(StandardCharsets.UTF_8)) {
            sb.append(String.format("\\x%02x", b));
        }
        return sb.toString();
    }

    private static String utf8OverlongEncode(String input) {
        StringBuilder sb = new StringBuilder();
        for (char c : input.toCharArray()) {
            if (c == '<') sb.append("%c0%bc");
            else if (c == '>') sb.append("%c0%be");
            else if (c == '/') sb.append("%c0%af");
            else if (c == '\'') sb.append("%c0%a7");
            else if (c == '"') sb.append("%c0%a2");
            else sb.append(c);
        }
        return sb.toString();
    }

    private static String caseAlternate(String input) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            sb.append(i % 2 == 0 ? Character.toUpperCase(c) : Character.toLowerCase(c));
        }
        return sb.toString();
    }

    private static String insertComments(String input) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < input.length(); i++) {
            sb.append(input.charAt(i));
            if (i < input.length() - 1 && i % 3 == 2) {
                sb.append("/**/");
            }
        }
        return sb.toString();
    }

    private static String partialUrlEncode(String input) {
        StringBuilder sb = new StringBuilder();
        Random rng = new Random(42); // deterministic
        for (char c : input.toCharArray()) {
            if (!Character.isLetterOrDigit(c) || rng.nextBoolean()) {
                sb.append(String.format("%%%02x", (int) c));
            } else {
                sb.append(c);
            }
        }
        return sb.toString();
    }
}

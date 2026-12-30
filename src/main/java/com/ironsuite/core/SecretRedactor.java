package com.ironsuite.core;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Removes credentials and other secrets from text before it is logged, exported,
 * or written into a report.
 * <p>
 * IronSuite proxies real authenticated traffic, so raw requests routinely contain
 * session cookies, bearer tokens and API keys. Those values must not end up in
 * log buffers, JSON exports or report files, all of which are long-lived and are
 * frequently shared with third parties.
 * <p>
 * Redaction is deliberately biased toward over-matching: losing a little log
 * fidelity is preferable to persisting a live credential. All patterns preserve
 * the surrounding structure (header name, parameter name, JSON key) so the text
 * stays readable and the presence of the credential is still evident.
 * <p>
 * This class is stateless and thread-safe.
 */
public final class SecretRedactor {

    /** Text substituted for a redacted value. */
    public static final String MASK = "[REDACTED]";

    /**
     * Parameter / field names treated as secret-bearing.
     * <p>
     * An optional prefix ending in a separator is allowed so that
     * {@code aws_secret_access_key} or {@code user.password} are also caught,
     * while identifiers that merely contain a keyword as a substring
     * (for example {@code totalTokensUsed}) are not, because the name must match
     * completely up to the delimiter.
     */
    private static final String SECRET_NAME =
            "(?:[A-Za-z0-9_.\\-\\[\\]]*[_.\\-])?"
            + "(?:passwd|password|pwd|pass|secret|apikey|api[_\\-]?key"
            + "|access[_\\-]?token|refresh[_\\-]?token|id[_\\-]?token|auth[_\\-]?token"
            + "|session[_\\-]?token|csrf[_\\-]?token|xsrf[_\\-]?token|client[_\\-]?secret"
            + "|private[_\\-]?key|token|signature|sig|credential|credentials"
            + "|authorization|cookie|set[_\\-]?cookie|sessionid|jsessionid|phpsessid|asp\\.net_sessionid"
            + "|otp|passcode|pin|key)";

    /** HTTP header names whose entire value is sensitive. */
    private static final String SECRET_HEADER =
            "(?:Authorization|Proxy-Authorization|WWW-Authenticate|Proxy-Authenticate"
            + "|Cookie|Set-Cookie|Cookie2|Set-Cookie2"
            + "|X-Api-Key|Api-Key|X-Auth-Token|X-Authorization|X-Goog-Api-Key"
            + "|X-Amz-Security-Token|X-Csrf-Token|X-Xsrf-Token|X-Session-Token"
            + "|Anthropic-Api-Key|Openai-Api-Key)";

    // Ordered from most specific to most general.

    /** PEM-encoded private keys, including the multi-line body. */
    private static final Pattern PEM_PRIVATE_KEY = Pattern.compile(
            "-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\\s\\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----");

    /** JSON string field with a secret-bearing key. */
    private static final Pattern JSON_FIELD = Pattern.compile(
            "(?i)(\"" + SECRET_NAME + "\"\\s*:\\s*\")(?:[^\"\\\\]|\\\\.)*(\")");

    /**
     * {@code Header: value} up to end of line.
     * <p>
     * The lookbehind skips a name preceded by a quote so that a JSON object on a
     * single line is not destroyed by swallowing everything after the colon --
     * quoted keys are handled by {@link #JSON_FIELD}, which runs first.
     */
    private static final Pattern HEADER_VALUE = Pattern.compile(
            "(?i)(?<![\"'\\w])(" + SECRET_HEADER + "\\s*:\\s*)([^\\r\\n]+)");

    /** Query-string or form-encoded parameter with a secret-bearing name. */
    private static final Pattern PARAM_VALUE = Pattern.compile(
            "(?im)(^|[?&;\\s])(" + SECRET_NAME + "=)([^&\\r\\n\\s]*)");

    /** Credentials in a URL authority: {@code scheme://user:password@host}. */
    private static final Pattern URL_USERINFO = Pattern.compile(
            "(?i)([a-z][a-z0-9+.\\-]*://)([^/\\s:@]+):([^/\\s@]+)@");

    /** JSON Web Tokens, which are bearer credentials wherever they appear. */
    private static final Pattern JWT = Pattern.compile(
            "\\beyJ[A-Za-z0-9_\\-]{4,}\\.[A-Za-z0-9_\\-]{4,}\\.[A-Za-z0-9_\\-]*");

    /** {@code Bearer <token>} / {@code Basic <base64>} outside a header context. */
    private static final Pattern AUTH_SCHEME_TOKEN = Pattern.compile(
            "(?i)\\b(Bearer|Basic|Digest|Negotiate|Token)\\s+([A-Za-z0-9\\-._~+/=]{8,})");

    /** Well-known provider key formats that carry no surrounding context. */
    private static final Pattern KNOWN_KEY_FORMATS = Pattern.compile(
            "\\b(?:AKIA[0-9A-Z]{16}"                 // AWS access key id
            + "|ASIA[0-9A-Z]{16}"                    // AWS temporary access key id
            + "|sk-[A-Za-z0-9\\-_]{16,}"             // OpenAI style
            + "|sk-ant-[A-Za-z0-9\\-_]{16,}"         // Anthropic style
            + "|AIza[0-9A-Za-z\\-_]{20,}"            // Google API key
            + "|gh[pousr]_[A-Za-z0-9]{16,}"          // GitHub tokens
            + "|xox[baprs]-[A-Za-z0-9\\-]{10,}"      // Slack tokens
            + "|glpat-[A-Za-z0-9\\-_]{16,})\\b");    // GitLab PAT

    private SecretRedactor() {}

    /**
     * Returns {@code text} with any recognised credentials replaced by {@link #MASK}.
     *
     * @param text text to scrub; may be null
     * @return the scrubbed text, or null if {@code text} was null
     */
    public static String redact(String text) {
        if (text == null || text.isEmpty()) {
            return text;
        }

        String out = text;
        out = PEM_PRIVATE_KEY.matcher(out)
                .replaceAll("-----BEGIN PRIVATE KEY-----" + MASK + "-----END PRIVATE KEY-----");
        // JSON before headers: a quoted key is redacted precisely, which keeps the
        // header pass from consuming the remainder of a single-line JSON object.
        out = JSON_FIELD.matcher(out).replaceAll(mr -> Matcher.quoteReplacement(mr.group(1) + MASK + mr.group(2)));
        out = HEADER_VALUE.matcher(out).replaceAll(mr -> Matcher.quoteReplacement(mr.group(1) + MASK));
        out = PARAM_VALUE.matcher(out)
                .replaceAll(mr -> Matcher.quoteReplacement(mr.group(1) + mr.group(2) + MASK));
        out = URL_USERINFO.matcher(out)
                .replaceAll(mr -> Matcher.quoteReplacement(mr.group(1) + mr.group(2) + ":" + MASK + "@"));
        out = JWT.matcher(out).replaceAll(Matcher.quoteReplacement(MASK));
        out = AUTH_SCHEME_TOKEN.matcher(out)
                .replaceAll(mr -> Matcher.quoteReplacement(mr.group(1) + " " + MASK));
        out = KNOWN_KEY_FORMATS.matcher(out).replaceAll(Matcher.quoteReplacement(MASK));
        return out;
    }

    /**
     * True if {@link #redact} would change the given text.
     * Useful for warning an operator before an export is written.
     */
    public static boolean containsSecret(String text) {
        if (text == null || text.isEmpty()) return false;
        return !text.equals(redact(text));
    }
}

package com.ironsuite.core;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for credential scrubbing.
 * <p>
 * Each test asserts two things: that the secret value is gone, and that the
 * surrounding structure survived. Both matter -- a redactor that destroys the log
 * line is almost as useless as one that leaks.
 */
class SecretRedactorTest {

    @Test
    void redactsAuthorizationHeaderValue() {
        String raw = "GET /api HTTP/1.1\r\n"
                + "Host: example.com\r\n"
                + "Authorization: Bearer aVeryRealLookingAccessToken123\r\n"
                + "Accept: */*\r\n";
        String out = SecretRedactor.redact(raw);

        assertFalse(out.contains("aVeryRealLookingAccessToken123"));
        assertTrue(out.contains("Authorization: [REDACTED]"));
        // Non-sensitive headers are preserved.
        assertTrue(out.contains("Host: example.com"));
        assertTrue(out.contains("Accept: */*"));
        assertTrue(out.contains("GET /api HTTP/1.1"));
    }

    @Test
    void redactsCookieAndSetCookieHeaders() {
        String raw = "Cookie: JSESSIONID=8FA1B2C3D4E5; theme=dark\r\n"
                + "Set-Cookie: session=abcdef123456; HttpOnly\r\n";
        String out = SecretRedactor.redact(raw);

        assertFalse(out.contains("8FA1B2C3D4E5"));
        assertFalse(out.contains("abcdef123456"));
        assertTrue(out.contains("Cookie: [REDACTED]"));
    }

    @Test
    void redactsQueryAndFormParametersButKeepsBenignOnes() {
        String out = SecretRedactor.redact(
                "POST /login?next=/home&api_key=AKQ12345XYZ HTTP/1.1 body: user=bob&password=hunter2&remember=1");

        assertFalse(out.contains("AKQ12345XYZ"));
        assertFalse(out.contains("hunter2"));
        assertTrue(out.contains("api_key=[REDACTED]"));
        assertTrue(out.contains("password=[REDACTED]"));
        // Parameter names, and non-secret parameters, are untouched.
        assertTrue(out.contains("next=/home"));
        assertTrue(out.contains("user=bob"));
        assertTrue(out.contains("remember=1"));
    }

    @Test
    void redactsPrefixedSecretNamesLikeAwsSecretAccessKey() {
        String out = SecretRedactor.redact("aws_secret_access_key=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY");
        assertFalse(out.contains("wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY"));
        assertTrue(out.contains("aws_secret_access_key=[REDACTED]"));
    }

    @Test
    void redactsJsonFieldsWithoutDestroyingSurroundingJson() {
        String out = SecretRedactor.redact(
                "{\"username\":\"bob\",\"password\":\"hunter2\",\"client_secret\":\"cs_abc123\",\"count\":7}");

        assertFalse(out.contains("hunter2"));
        assertFalse(out.contains("cs_abc123"));
        assertTrue(out.contains("\"password\":\"[REDACTED]\""));
        assertTrue(out.contains("\"client_secret\":\"[REDACTED]\""));
        // The rest of the object must remain intact and parseable.
        assertTrue(out.contains("\"username\":\"bob\""));
        assertTrue(out.contains("\"count\":7"));
        assertTrue(out.endsWith("}"));
    }

    @Test
    void redactsQuotedAuthorizationInJsonWithoutSwallowingTheRestOfTheLine() {
        // Regression: an unanchored "Header: value" match would consume everything
        // after the colon, wrecking single-line JSON.
        String out = SecretRedactor.redact(
                "{\"Authorization\":\"Bearer tok_abc123456\",\"path\":\"/admin\"}");

        assertFalse(out.contains("tok_abc123456"));
        assertTrue(out.contains("\"path\":\"/admin\""));
        assertTrue(out.endsWith("}"));
    }

    @Test
    void redactsJsonWebTokensAnywhere() {
        String jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
                + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
                + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";
        String out = SecretRedactor.redact("Captured token in response body: " + jwt + " (expires soon)");

        assertFalse(out.contains(jwt));
        assertTrue(out.contains("[REDACTED]"));
        assertTrue(out.contains("(expires soon)"));
    }

    @Test
    void redactsCredentialsEmbeddedInUrlAuthority() {
        String out = SecretRedactor.redact("Connecting to https://admin:s3cr3tP4ss@internal.example.com/db");

        assertFalse(out.contains("s3cr3tP4ss"));
        assertTrue(out.contains("https://admin:[REDACTED]@internal.example.com/db"));
    }

    @Test
    void redactsWellKnownProviderKeyFormats() {
        String out = SecretRedactor.redact(
                "keys: AKIAIOSFODNN7EXAMPLE sk-abcdefghijklmnopqrstuvwx "
                        + "AIzaSyA1234567890abcdefghijklmnopqrs ghp_abcdefghijklmnopqrst");

        assertFalse(out.contains("AKIAIOSFODNN7EXAMPLE"));
        assertFalse(out.contains("sk-abcdefghijklmnopqrstuvwx"));
        assertFalse(out.contains("AIzaSyA1234567890abcdefghijklmnopqrs"));
        assertFalse(out.contains("ghp_abcdefghijklmnopqrst"));
    }

    @Test
    void redactsPemPrivateKeyBlock() {
        String out = SecretRedactor.redact(
                "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAsecretmaterial\nmore==\n-----END RSA PRIVATE KEY-----");

        assertFalse(out.contains("MIIEowIBAAKCAQEAsecretmaterial"));
        assertTrue(out.contains("[REDACTED]"));
    }

    @Test
    void leavesOrdinaryTextAlone() {
        // Identifiers that merely contain a keyword as a substring must survive, or
        // routine logs become unreadable.
        String benign = "Scan finished: 412 requests, totalTokensUsed=1830, "
                + "keyspace=4096, 3 findings, tokenizer=default";
        assertEquals(benign, SecretRedactor.redact(benign));
        assertFalse(SecretRedactor.containsSecret(benign));
    }

    @Test
    void containsSecretDetectsAndNullsArePassedThrough() {
        assertTrue(SecretRedactor.containsSecret("Authorization: Bearer abcdefgh12345678"));
        assertFalse(SecretRedactor.containsSecret(""));
        assertFalse(SecretRedactor.containsSecret(null));
        assertNull(SecretRedactor.redact(null));
        assertEquals("", SecretRedactor.redact(""));
    }

    @Test
    void redactionIsIdempotent() {
        String once = SecretRedactor.redact("Authorization: Bearer abcdefgh12345678&password=hunter2");
        assertEquals(once, SecretRedactor.redact(once));
    }
}

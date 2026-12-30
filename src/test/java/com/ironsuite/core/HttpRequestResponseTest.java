package com.ironsuite.core;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link HttpRequestResponse} — the primary DTO.
 *
 * <p>Covers construction defaults, raw-message parsing, round-trip
 * reconstruction, deep-copy independence, and identity semantics.
 */
class HttpRequestResponseTest {

    @Test
    void defaultConstructor_setsSaneDefaults() {
        HttpRequestResponse rr = new HttpRequestResponse();
        assertEquals("GET", rr.getMethod());
        assertEquals("/", rr.getPath());
        assertEquals("HTTP/1.1", rr.getProtocol());
        assertEquals(80, rr.getPort());
        assertNotNull(rr.getRequestHeaders());
        assertNotNull(rr.getResponseHeaders());
        assertNotNull(rr.getTimestamp());
        assertEquals(0, rr.getRequestBody().length);
        assertEquals(0, rr.getResponseBody().length);
    }

    @Test
    void rawRequestConstructor_parsesMethodPathHostPortAndBody() {
        byte[] raw = ("POST /login HTTP/1.1\r\n"
                + "Host: example.com:8080\r\n"
                + "Content-Type: application/x-www-form-urlencoded\r\n"
                + "\r\n"
                + "user=admin").getBytes(StandardCharsets.UTF_8);

        HttpRequestResponse rr = new HttpRequestResponse(raw);

        assertEquals("POST", rr.getMethod());
        assertEquals("/login", rr.getPath());
        assertEquals("example.com", rr.getHost());
        assertEquals(8080, rr.getPort());
        assertEquals("http://example.com:8080/login", rr.getUrl());
        assertEquals("user=admin", new String(rr.getRequestBody(), StandardCharsets.UTF_8));
    }

    @Test
    void getRawRequest_roundTripsFieldValues() {
        HttpRequestResponse rr = new HttpRequestResponse();
        rr.setMethod("GET");
        rr.setPath("/index.html");
        rr.setProtocol("HTTP/1.1");
        Map<String, List<String>> headers = new LinkedHashMap<>();
        headers.put("Host", List.of("example.com"));
        rr.setRequestHeaders(headers);

        String text = rr.getRequestAsString();
        assertTrue(text.startsWith("GET /index.html HTTP/1.1\r\n"));
        assertTrue(text.contains("Host: example.com\r\n"));
        assertTrue(text.endsWith("\r\n\r\n"));
    }

    @Test
    void getRawResponse_usesDefaultReasonPhraseWhenAbsent() {
        HttpRequestResponse rr = new HttpRequestResponse();
        rr.setStatusCode(404);
        String text = rr.getResponseAsString();
        assertTrue(text.startsWith("HTTP/1.1 404 Not Found"));
    }

    @Test
    void copy_isDeepAndIndependentWithNewId() {
        HttpRequestResponse orig = new HttpRequestResponse();
        orig.setMethod("POST");
        orig.setUrl("http://example.com/");
        orig.setRequestBody("data".getBytes(StandardCharsets.UTF_8));
        Map<String, List<String>> headers = new LinkedHashMap<>();
        headers.put("X-Test", new ArrayList<>(List.of("v1")));
        orig.setRequestHeaders(headers);

        HttpRequestResponse copy = orig.copy();

        // New identity, same values.
        assertNotEquals(orig.getId(), copy.getId());
        assertEquals("POST", copy.getMethod());
        assertEquals("http://example.com/", copy.getUrl());

        // Body array is independent.
        copy.getRequestBody()[0] = (byte) 'X';
        assertEquals("data", new String(orig.getRequestBody(), StandardCharsets.UTF_8));

        // Header collections are independent.
        assertNotSame(orig.getRequestHeaders(), copy.getRequestHeaders());
        copy.getRequestHeaders().get("X-Test").add("v2");
        assertEquals(1, orig.getRequestHeaders().get("X-Test").size());
    }

    @Test
    void getHeaderCaseInsensitive_matchesRegardlessOfCase() {
        Map<String, List<String>> headers = new LinkedHashMap<>();
        headers.put("Content-Type", List.of("text/html"));

        assertEquals("text/html",
                HttpRequestResponse.getHeaderCaseInsensitive(headers, "content-type").get(0));
        assertTrue(HttpRequestResponse.getHeaderCaseInsensitive(headers, "X-Missing").isEmpty());
        assertTrue(HttpRequestResponse.getHeaderCaseInsensitive(null, "anything").isEmpty());
    }

    @Test
    void equalsAndHashCode_areIdentityBased() {
        HttpRequestResponse a = new HttpRequestResponse();
        HttpRequestResponse b = new HttpRequestResponse();

        assertEquals(a, a);
        assertNotEquals(a, b); // distinct auto-generated ids

        HttpRequestResponse copy = a.copy(); // copy() mints a new id
        assertNotEquals(a, copy);
        assertEquals(a.hashCode(), Long.hashCode(a.getId()));
    }

    @Test
    void rawRequestConstructor_extractsBodyWithMultiByteHeaderValues() {
        // A header value with multi-byte UTF-8 chars (0xC3 0xA9 = 'e-acute') must not
        // shift the body: the offset is computed in bytes, not chars. The raw bytes are
        // assembled here (not a source literal) so the test is independent of the
        // source file's encoding.
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        bos.writeBytes("POST /submit HTTP/1.1\r\nHost: example.com\r\nX-Note: "
                .getBytes(StandardCharsets.US_ASCII));
        for (int i = 0; i < 5; i++) bos.writeBytes(new byte[] {(byte) 0xC3, (byte) 0xA9});
        bos.writeBytes("\r\nContent-Type: text/plain\r\n\r\nBODY-OK"
                .getBytes(StandardCharsets.US_ASCII));

        HttpRequestResponse rr = new HttpRequestResponse(bos.toByteArray());

        assertEquals("POST", rr.getMethod());
        assertEquals("BODY-OK", new String(rr.getRequestBody(), StandardCharsets.UTF_8));
    }

    @Test
    void rawResponseConstructor_extractsBodyWithMultiByteHeaderValues() {
        byte[] req = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes(StandardCharsets.UTF_8);
        java.io.ByteArrayOutputStream bos = new java.io.ByteArrayOutputStream();
        bos.writeBytes("HTTP/1.1 200 OK\r\nX-Note: ".getBytes(StandardCharsets.US_ASCII));
        for (int i = 0; i < 3; i++) bos.writeBytes(new byte[] {(byte) 0xC3, (byte) 0xA9});
        bos.writeBytes("\r\nContent-Type: text/plain\r\n\r\nRESPONSE-BODY"
                .getBytes(StandardCharsets.US_ASCII));

        HttpRequestResponse rr = new HttpRequestResponse(req, bos.toByteArray());

        assertEquals(200, rr.getStatusCode());
        assertEquals("RESPONSE-BODY", new String(rr.getResponseBody(), StandardCharsets.UTF_8));
    }

    @Test
    void byteArraysAndHeadersAreDefensiveAtEveryBoundary() {
        HttpRequestResponse rr = new HttpRequestResponse();
        byte[] requestBody = {1, 2, 3};
        Map<String, List<String>> requestHeaders = new LinkedHashMap<>();
        List<String> values = new ArrayList<>(List.of("one"));
        requestHeaders.put("X-Test", values);

        rr.setRequestBody(requestBody);
        rr.setRequestHeaders(requestHeaders);
        requestBody[0] = 9;
        values.set(0, "changed");
        requestHeaders.put("Injected", List.of("yes"));

        assertArrayEquals(new byte[]{1, 2, 3}, rr.getRequestBody());
        assertEquals(List.of("one"), rr.getRequestHeaders().get("X-Test"));
        assertFalse(rr.getRequestHeaders().containsKey("Injected"));

        byte[] returnedBody = rr.getRequestBody();
        returnedBody[1] = 8;
        Map<String, List<String>> returnedHeaders = rr.getRequestHeaders();
        returnedHeaders.get("X-Test").set(0, "returned-change");
        returnedHeaders.put("Returned", List.of("yes"));

        assertArrayEquals(new byte[]{1, 2, 3}, rr.getRequestBody());
        assertEquals(List.of("one"), rr.getRequestHeaders().get("X-Test"));
        assertFalse(rr.getRequestHeaders().containsKey("Returned"));
    }
}

package com.ironsuite.core;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for {@link HttpParser}.
 *
 * <p>These tests exercise the stable, pure-logic parsing/building utilities and
 * assert the parser's <em>current</em> correct behavior. They form part of the
 * green baseline established before any engine behavior is changed.
 */
class HttpParserTest {

    // ---------- parseRequest ----------

    @Test
    void parseRequest_nullOrEmpty_returnsDefaultObject() {
        HttpRequestResponse fromNull = HttpParser.parseRequest(null);
        HttpRequestResponse fromEmpty = HttpParser.parseRequest(new byte[0]);

        assertNotNull(fromNull);
        assertNotNull(fromEmpty);
        // Default object carries the model defaults.
        assertEquals("GET", fromNull.getMethod());
        assertEquals("/", fromNull.getPath());
    }

    @Test
    void parseRequest_parsesLineHeadersAndUrl() {
        byte[] raw = ("GET /search?q=test HTTP/1.1\r\n"
                + "Host: example.com\r\n"
                + "User-Agent: IronSuite\r\n"
                + "\r\n").getBytes(StandardCharsets.UTF_8);

        HttpRequestResponse rr = HttpParser.parseRequest(raw);

        assertEquals("GET", rr.getMethod());
        assertEquals("/search?q=test", rr.getPath());
        assertEquals("HTTP/1.1", rr.getProtocol());
        assertEquals("example.com", rr.getHost());
        assertEquals(80, rr.getPort());
        assertEquals("http://example.com/search?q=test", rr.getUrl());
        assertEquals("IronSuite",
                HttpRequestResponse.getHeaderCaseInsensitive(rr.getRequestHeaders(), "User-Agent").get(0));
    }

    // ---------- parseResponse ----------

    @Test
    void parseResponse_populatesStatusHeadersMimeAndBody() {
        HttpRequestResponse rr = new HttpRequestResponse();
        byte[] resp = ("HTTP/1.1 200 OK\r\n"
                + "Content-Type: text/html; charset=utf-8\r\n"
                + "Content-Length: 5\r\n"
                + "\r\n"
                + "hello").getBytes(StandardCharsets.UTF_8);

        HttpParser.parseResponse(resp, rr);

        assertEquals(200, rr.getStatusCode());
        assertEquals("OK", rr.getStatusReason());
        assertEquals("text/html", rr.getMimeType());
        assertEquals(5, rr.getContentLength());
        assertEquals("hello", new String(rr.getResponseBody(), StandardCharsets.UTF_8));
    }

    @Test
    void parseResponse_nullInputsAreNoOps() {
        HttpRequestResponse rr = new HttpRequestResponse();
        assertDoesNotThrow(() -> HttpParser.parseResponse(null, rr));
        assertDoesNotThrow(() -> HttpParser.parseResponse(new byte[0], rr));
        assertDoesNotThrow(() -> HttpParser.parseResponse("HTTP/1.1 200 OK\r\n\r\n".getBytes(StandardCharsets.UTF_8), null));
    }

    // ---------- extractParameters ----------

    @Test
    void extractParameters_basicSingleValues() {
        Map<String, List<String>> params = HttpParser.extractParameters("http://x/path?a=1&b=2");
        assertEquals("1", params.get("a").get(0));
        assertEquals("2", params.get("b").get(0));
        assertEquals(2, params.size());
    }

    @Test
    void extractParameters_noQueryReturnsEmpty() {
        assertTrue(HttpParser.extractParameters("http://x/path").isEmpty());
        assertTrue(HttpParser.extractParameters("").isEmpty());
        assertTrue(HttpParser.extractParameters(null).isEmpty());
    }

    @Test
    void extractParameters_urlDecodesValues() {
        Map<String, List<String>> params = HttpParser.extractParameters("http://x/?q=hello%20world");
        assertEquals("hello world", params.get("q").get(0));
    }

    @Test
    void extractParameters_multiValueAndFlag() {
        Map<String, List<String>> multi = HttpParser.extractParameters("http://x/?a=1&a=2");
        assertEquals(List.of("1", "2"), multi.get("a"));

        Map<String, List<String>> flag = HttpParser.extractParameters("http://x/?flag");
        assertEquals(List.of(""), flag.get("flag"));
    }

    @Test
    void extractParameters_stripsFragment() {
        Map<String, List<String>> params = HttpParser.extractParameters("http://x/?a=1#section");
        assertEquals("1", params.get("a").get(0));
        assertFalse(params.containsKey("section"));
    }

    // ---------- extractCookies ----------

    @Test
    void extractCookies_parsesNameValuePairs() {
        Map<String, String> cookies = HttpParser.extractCookies("sid=abc123; theme=dark");
        assertEquals("abc123", cookies.get("sid"));
        assertEquals("dark", cookies.get("theme"));
    }

    @Test
    void extractCookies_emptyReturnsEmpty() {
        assertTrue(HttpParser.extractCookies("").isEmpty());
        assertTrue(HttpParser.extractCookies(null).isEmpty());
    }

    // ---------- normalizeUrl ----------

    @Test
    void normalizeUrl_lowercasesSchemeHostDropsDefaultPortSortsQuery() {
        String normalized = HttpParser.normalizeUrl("HTTP://Example.COM:80/Path?b=2&a=1");
        assertEquals("http://example.com/Path?a=1&b=2", normalized);
    }

    @Test
    void normalizeUrl_dropsHttpsDefaultPort() {
        assertEquals("https://example.com/", HttpParser.normalizeUrl("https://example.com:443/"));
    }

    @Test
    void normalizeUrl_nullReturnedAsIs() {
        assertNull(HttpParser.normalizeUrl(null));
    }

    // ---------- extractHost / extractPort / extractPath / extractProtocol ----------

    @Test
    void extractHost_returnsHostname() {
        assertEquals("example.com", HttpParser.extractHost("https://example.com:8443/path"));
        assertEquals("", HttpParser.extractHost(""));
    }

    @Test
    void extractPort_defaultsAndExplicit() {
        assertEquals(443, HttpParser.extractPort("https://example.com/"));
        assertEquals(80, HttpParser.extractPort("http://example.com/"));
        assertEquals(8080, HttpParser.extractPort("http://example.com:8080/"));
    }

    @Test
    void extractPath_withAndWithoutQuery() {
        assertEquals("/a/b?x=1", HttpParser.extractPath("http://example.com/a/b?x=1"));
        assertEquals("/", HttpParser.extractPath("http://example.com"));
    }

    @Test
    void extractProtocol_httpAndHttps() {
        assertEquals("https", HttpParser.extractProtocol("https://x/"));
        assertEquals("http", HttpParser.extractProtocol("http://x/"));
    }

    // ---------- parseHeaders ----------

    @Test
    void parseHeaders_basicPairs() {
        Map<String, List<String>> headers = HttpParser.parseHeaders("Host: example.com\r\nAccept: text/html");
        assertEquals("example.com", headers.get("Host").get(0));
        assertEquals("text/html", headers.get("Accept").get(0));
    }

    @Test
    void parseHeaders_foldsContinuationLines() {
        Map<String, List<String>> headers = HttpParser.parseHeaders("X-Test: value\r\n continued");
        assertEquals("value continued", headers.get("X-Test").get(0));
    }

    @Test
    void parseHeaders_emptyReturnsEmpty() {
        assertTrue(HttpParser.parseHeaders("").isEmpty());
        assertTrue(HttpParser.parseHeaders(null).isEmpty());
    }

    // ---------- buildRawRequest / buildRawResponse ----------

    @Test
    void buildRawRequest_roundTripsThroughParser() {
        Map<String, List<String>> headers = new LinkedHashMap<>();
        headers.put("Host", List.of("example.com"));
        byte[] raw = HttpParser.buildRawRequest("GET", "/search?q=1", "HTTP/1.1", headers, null);

        HttpRequestResponse rr = HttpParser.parseRequest(raw);
        assertEquals("GET", rr.getMethod());
        assertEquals("/search?q=1", rr.getPath());
        assertEquals("example.com", rr.getHost());
        assertEquals("http://example.com/search?q=1", rr.getUrl());
    }

    @Test
    void buildRawRequest_includesBody() {
        Map<String, List<String>> headers = new LinkedHashMap<>();
        headers.put("Content-Type", List.of("application/x-www-form-urlencoded"));
        byte[] body = "user=admin".getBytes(StandardCharsets.UTF_8);
        byte[] raw = HttpParser.buildRawRequest("POST", "/login", "HTTP/1.1", headers, body);

        String text = new String(raw, StandardCharsets.UTF_8);
        assertTrue(text.startsWith("POST /login HTTP/1.1\r\n"));
        assertTrue(text.endsWith("\r\n\r\nuser=admin"));
    }

    @Test
    void buildRawResponse_hasStatusLine() {
        byte[] raw = HttpParser.buildRawResponse(404, "Not Found", "HTTP/1.1", null, null);
        String text = new String(raw, StandardCharsets.UTF_8);
        assertTrue(text.startsWith("HTTP/1.1 404 Not Found\r\n"));
    }

    // ---------- extractBodyParameters ----------

    @Test
    void extractBodyParameters_parsesFormEncoded() {
        Map<String, List<String>> params = HttpParser.extractBodyParameters("user=admin&pass=secret");
        assertEquals("admin", params.get("user").get(0));
        assertEquals("secret", params.get("pass").get(0));
    }

    @Test
    void extractBodyParameters_emptyReturnsEmpty() {
        assertTrue(HttpParser.extractBodyParameters("").isEmpty());
        assertTrue(HttpParser.extractBodyParameters(null).isEmpty());
    }

    // ---------- content-type predicates ----------

    @Test
    void contentTypePredicates() {
        assertTrue(HttpParser.isFormUrlEncoded("application/x-www-form-urlencoded"));
        assertFalse(HttpParser.isFormUrlEncoded("application/json"));

        assertTrue(HttpParser.isJson("application/json; charset=utf-8"));
        assertFalse(HttpParser.isJson("text/html"));

        assertTrue(HttpParser.isXml("application/xml"));
        assertTrue(HttpParser.isXml("text/xml"));
        assertFalse(HttpParser.isXml("application/json"));
        assertFalse(HttpParser.isXml(null));
    }
}

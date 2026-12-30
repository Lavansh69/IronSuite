package com.ironsuite.core.net;

import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.SSLContextManager;

import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import java.io.BufferedInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * A single, shared, synchronous HTTP/1.1 client that writes exact request bytes to a
 * raw socket and reads the raw response back.
 *
 * <p><b>Why a raw socket rather than {@link java.net.http.HttpClient} or
 * {@link java.net.HttpURLConnection}?</b> IronSuite is a security testing tool.
 * Intruder, Repeater and the request-smuggling checks must be able to put deliberately
 * malformed bytes on the wire (bad request lines, duplicated {@code Content-Length},
 * ambiguous framing, invalid header casing). The JDK clients normalise and validate the
 * request before sending, which silently defeats exactly the behaviour those features
 * exist to exercise. A raw socket gives byte-for-byte control.
 *
 * <p><b>TLS</b> follows the Track&nbsp;A upstream policy: connections use the
 * JVM-validating context from {@link SSLContextManager#createUpstreamClientSSLContext()},
 * and the target certificate's hostname is verified (endpoint identification algorithm
 * {@code "HTTPS"}) unless the operator has explicitly enabled insecure upstream TLS via
 * {@link SSLContextManager#isAllowInsecureUpstreamTls()}.
 *
 * <p>Instances are immutable after construction and therefore thread-safe; a single
 * instance can back concurrent Intruder threads or scan workers.
 */
public final class IronHttpClient {

    /** Upper bound on a buffered response body, so a hostile/looping server can't OOM us. */
    private static final int MAX_RESPONSE_BYTES = 25 * 1024 * 1024;

    private final int connectTimeoutMs;
    private final int readTimeoutMs;

    /** Client with sensible defaults (10s connect, 30s read). */
    public IronHttpClient() {
        this(10_000, 30_000);
    }

    public IronHttpClient(int connectTimeoutMs, int readTimeoutMs) {
        this.connectTimeoutMs = Math.max(1, connectTimeoutMs);
        this.readTimeoutMs = Math.max(1, readTimeoutMs);
    }

    public int getConnectTimeoutMs() { return connectTimeoutMs; }
    public int getReadTimeoutMs() { return readTimeoutMs; }

    // ────────────────────────────── Structured send ──────────────────────────────

    /**
     * Sends a structured request and returns the exchange with the response populated.
     *
     * <p>The wire request is rebuilt from the request's <em>current</em> {@link
     * HttpRequestResponse#getUrl() URL}. This is deliberate: scan checks inject payloads
     * by rewriting the URL (not the parsed {@code path}), so building the request line
     * from anything other than the current URL would silently drop the payload — which
     * is precisely the bug that made the old active scanner send nothing useful.
     *
     * <p>Never returns {@code null}. A transport failure comes back as a synthetic
     * status-0 response whose reason phrase carries the error, so callers can record a
     * result per attempt without special-casing exceptions. The returned object's
     * {@code duration} is the measured round-trip in milliseconds.
     */
    public HttpRequestResponse send(HttpRequestResponse request) {
        if (request == null) {
            HttpRequestResponse err = new HttpRequestResponse();
            err.setStatusCode(0);
            err.setStatusReason("No request");
            return err;
        }

        String urlStr = request.getUrl();
        Target target = parseTarget(urlStr, request);
        if (target == null || target.host() == null || target.host().isEmpty()) {
            HttpRequestResponse err = new HttpRequestResponse();
            err.setUrl(urlStr);
            err.setStatusCode(0);
            err.setStatusReason("Transport error: no host in request");
            return err;
        }

        byte[] wire = buildWireRequest(request, target);
        HttpRequestResponse result = sendRaw(wire, target.host(), target.port(), target.https());
        // Preserve the caller's absolute URL so downstream code (issue records, site map)
        // sees the full target rather than the reconstructed one.
        if (urlStr != null && !urlStr.isEmpty()) {
            result.setUrl(urlStr);
        }
        return result;
    }

    /** Connection target plus the exact request-target (path?query) to put on the wire. */
    private record Target(String host, int port, boolean https, String requestTarget) {}

    /**
     * Leniently parses the request's URL into a connection target and an on-wire
     * request-target. Deliberately does NOT use {@link java.net.URI}, which throws on the
     * raw spaces and quotes that scan payloads routinely contain — throwing there would
     * make us silently fall back to the un-injected path and drop the payload (exactly the
     * failure this client exists to prevent). Instead the path/query is taken verbatim and
     * only the octets that would break request-line framing are percent-encoded (see
     * {@link #encodeTargetForWire}), so an injected payload reaches the application intact
     * while already-encoded payloads are left alone.
     */
    private static Target parseTarget(String urlStr, HttpRequestResponse req) {
        String url = urlStr == null ? "" : urlStr.trim();
        String lower = url.toLowerCase(Locale.ROOT);
        boolean https;
        String rest;
        if (lower.startsWith("https://")) {
            https = true;
            rest = url.substring("https://".length());
        } else if (lower.startsWith("http://")) {
            https = false;
            rest = url.substring("http://".length());
        } else {
            // Relative or non-absolute URL: fall back to the request's parsed fields.
            String host = req.getHost();
            int port = req.getPort() > 0 ? req.getPort() : 80;
            boolean tls = port == 443;
            String tgt;
            if (url.startsWith("/")) {
                tgt = url;
            } else if (req.getPath() != null && !req.getPath().isEmpty()) {
                tgt = req.getPath();
            } else {
                tgt = "/";
            }
            return new Target(host, port, tls, encodeTargetForWire(tgt));
        }

        // Split the authority from the request-target at the first '/', '?' or '#'.
        int cut = rest.length();
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c == '/' || c == '?' || c == '#') { cut = i; break; }
        }
        String authority = rest.substring(0, cut);
        String remainder = rest.substring(cut);
        String requestTarget;
        if (remainder.isEmpty()) {
            requestTarget = "/";
        } else if (remainder.charAt(0) == '/') {
            requestTarget = remainder;
        } else {
            // Query or fragment with no path component — root the path.
            requestTarget = "/" + remainder;
        }

        // Strip optional userinfo (user:pass@).
        int at = authority.lastIndexOf('@');
        if (at >= 0) authority = authority.substring(at + 1);

        String host;
        int port = -1;
        if (authority.startsWith("[")) {
            // IPv6 literal: [addr] optionally followed by :port
            int close = authority.indexOf(']');
            if (close > 0) {
                host = authority.substring(1, close);
                int colon = authority.indexOf(':', close);
                if (colon > 0) port = parsePort(authority.substring(colon + 1));
            } else {
                host = authority; // malformed; use as-is
            }
        } else {
            int colon = authority.lastIndexOf(':');
            if (colon >= 0) {
                host = authority.substring(0, colon);
                port = parsePort(authority.substring(colon + 1));
            } else {
                host = authority;
            }
        }
        if (port <= 0) port = https ? 443 : 80;

        return new Target(host, port, https, encodeTargetForWire(requestTarget));
    }

    private static int parsePort(String s) {
        try {
            int p = Integer.parseInt(s.trim());
            return (p > 0 && p <= 65535) ? p : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    private static final char[] HEX = "0123456789ABCDEF".toCharArray();

    /**
     * Percent-encodes only the octets that would otherwise break the request line or be
     * misread by the server: SP, control characters, {@code '#'} (so it reaches the app as
     * data rather than being treated as a fragment delimiter — MySQL uses it as a comment)
     * and any non-ASCII byte (encoded as UTF-8). {@code '%'} is intentionally left untouched
     * so an already-encoded payload is not double-encoded.
     */
    private static String encodeTargetForWire(String target) {
        byte[] bytes = target.getBytes(StandardCharsets.UTF_8);
        StringBuilder sb = new StringBuilder(bytes.length + 16);
        for (byte bb : bytes) {
            int c = bb & 0xFF;
            if (c <= 0x20 || c == 0x23 || c == 0x7F || c >= 0x80) {
                sb.append('%').append(HEX[(c >> 4) & 0xF]).append(HEX[c & 0xF]);
            } else {
                sb.append((char) c);
            }
        }
        return sb.toString();
    }

    /**
     * Reconstructs the on-wire request bytes for a structured send: request line from the
     * (encoded) request-target, the caller's headers with {@code Host}, {@code
     * Content-Length}, {@code Accept-Encoding} and {@code Connection} normalised so the
     * response is unambiguous and readable (no upstream gzip, connection closed after one
     * exchange).
     */
    private static byte[] buildWireRequest(HttpRequestResponse request, Target target) {
        String method = request.getMethod() != null ? request.getMethod() : "GET";
        String protocol = request.getProtocol() != null ? request.getProtocol() : "HTTP/1.1";
        byte[] body = request.getRequestBody() != null ? request.getRequestBody() : new byte[0];
        boolean bodyAllowed = !"GET".equalsIgnoreCase(method)
                && !"HEAD".equalsIgnoreCase(method)
                && body.length > 0;

        boolean defaultPort = (!target.https() && target.port() == 80)
                || (target.https() && target.port() == 443);
        // Bracket IPv6 literals in the Host header.
        String hostForHeader = target.host().contains(":") ? "[" + target.host() + "]" : target.host();
        String hostHeader = defaultPort ? hostForHeader : hostForHeader + ":" + target.port();

        StringBuilder sb = new StringBuilder(256);
        sb.append(method).append(' ').append(target.requestTarget()).append(' ').append(protocol).append("\r\n");
        sb.append("Host: ").append(hostHeader).append("\r\n");

        Map<String, List<String>> headers = request.getRequestHeaders();
        if (headers != null) {
            for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                String name = e.getKey();
                if (name == null) continue;
                String lower = name.toLowerCase(Locale.ROOT);
                // These are managed by us below (or by framing rules); skip the caller's copy.
                if (lower.equals("host") || lower.equals("content-length")
                        || lower.equals("accept-encoding") || lower.equals("connection")
                        || lower.equals("transfer-encoding")) {
                    continue;
                }
                for (String v : e.getValue()) {
                    if (v == null) continue;
                    sb.append(name).append(": ").append(v).append("\r\n");
                }
            }
        }

        // Ask for an unencoded response so body pattern-matching is reliable, and close the
        // connection after one exchange so our reader never blocks on a kept-alive socket.
        sb.append("Accept-Encoding: identity\r\n");
        sb.append("Connection: close\r\n");
        if (bodyAllowed) {
            sb.append("Content-Length: ").append(body.length).append("\r\n");
        }
        sb.append("\r\n");

        byte[] headerBytes = sb.toString().getBytes(StandardCharsets.UTF_8);
        if (!bodyAllowed) {
            return headerBytes;
        }
        byte[] wire = new byte[headerBytes.length + body.length];
        System.arraycopy(headerBytes, 0, wire, 0, headerBytes.length);
        System.arraycopy(body, 0, wire, headerBytes.length, body.length);
        return wire;
    }

    // ────────────────────────────── Raw send ──────────────────────────────

    /**
     * Sends {@code rawRequest} verbatim to {@code host:port} and returns the parsed
     * exchange. Bytes are written exactly as given — no normalisation — which is what
     * Intruder, Repeater and the smuggling checks require.
     *
     * <p>Never returns {@code null}; transport failures produce a status-0 response.
     */
    public HttpRequestResponse sendRaw(byte[] rawRequest, String host, int port, boolean https) {
        long start = System.currentTimeMillis();
        Socket socket = null;
        try {
            socket = openSocket(host, port, https);

            OutputStream out = socket.getOutputStream();
            out.write(rawRequest);
            out.flush();

            boolean headRequest = isHeadRequest(rawRequest);
            byte[] rawResponse = readResponse(new BufferedInputStream(socket.getInputStream()), headRequest);
            long elapsed = System.currentTimeMillis() - start;

            HttpRequestResponse rr = new HttpRequestResponse(rawRequest, rawResponse);
            rr.setHost(host);
            rr.setPort(port);
            rr.setDuration(elapsed);
            return rr;
        } catch (IOException | RuntimeException e) {
            long elapsed = System.currentTimeMillis() - start;
            HttpRequestResponse rr = new HttpRequestResponse(rawRequest);
            rr.setHost(host);
            rr.setPort(port);
            rr.setDuration(elapsed);
            rr.setStatusCode(0);
            rr.setStatusReason("Transport error: " + e.getMessage());
            return rr;
        } finally {
            closeQuietly(socket);
        }
    }

    private Socket openPlainSocket(String host, int port) throws IOException {
        Socket socket = new Socket();
        socket.connect(new InetSocketAddress(host, port), connectTimeoutMs);
        return socket;
    }

    /**
     * Opens a connected socket to {@code host:port} using this client's timeouts and
     * upstream TLS policy, for callers that need byte-level control across multiple writes
     * on one connection (e.g. the race-condition engine's last-byte synchronisation), which
     * {@link #sendRaw} cannot express because it writes a single buffer and reads to close.
     * Centralising socket creation here keeps the validate-by-default TLS policy in one
     * place so it cannot drift back to trust-all in a second copy.
     */
    public Socket openSocket(String host, int port, boolean https) throws IOException {
        Socket socket = https ? openTlsSocket(host, port) : openPlainSocket(host, port);
        socket.setSoTimeout(readTimeoutMs);
        return socket;
    }

    /**
     * Opens a validated TLS socket. The plain socket is connected first (so we get a real
     * connect timeout, which {@code SSLSocketFactory.createSocket(host,port)} does not
     * offer), then layered with TLS. Hostname verification is enabled via the endpoint
     * identification algorithm unless insecure upstream TLS is explicitly allowed —
     * without this a raw {@code SSLSocket} does <em>not</em> verify the hostname.
     */
    private Socket openTlsSocket(String host, int port) throws IOException {
        SSLContextManager mgr = SSLContextManager.getInstance();
        SSLContext ctx = mgr.createUpstreamClientSSLContext();

        Socket plain = new Socket();
        try {
            plain.connect(new InetSocketAddress(host, port), connectTimeoutMs);
            SSLSocket ssl = (SSLSocket) ctx.getSocketFactory()
                    .createSocket(plain, host, port, /* autoClose */ true);
            SSLParameters params = ssl.getSSLParameters();
            // SNI: only valid for DNS names, not IP literals.
            try {
                params.setServerNames(List.of(new SNIHostName(host)));
            } catch (IllegalArgumentException ignoreIpLiteral) {
                // host is an IP address — SNI does not apply.
            }
            if (!mgr.isAllowInsecureUpstreamTls()) {
                params.setEndpointIdentificationAlgorithm("HTTPS");
            }
            ssl.setSSLParameters(params);
            ssl.startHandshake();
            return ssl;
        } catch (IOException | RuntimeException e) {
            closeQuietly(plain);
            throw e;
        }
    }

    // ────────────────────────────── Response framing ──────────────────────────────

    /**
     * Reads a complete HTTP/1.1 response: the header block, then the body framed by
     * (in priority order) chunked transfer-encoding, {@code Content-Length}, the
     * no-body rule for 1xx/204/304 and HEAD, or read-until-close. Chunked bodies are
     * de-chunked so downstream consumers see the actual content. Returns the header
     * block (including its terminating blank line) followed by the decoded body.
     */
    private byte[] readResponse(InputStream in, boolean headRequest) throws IOException {
        byte[] headerBytes = readHeaderBlock(in);
        if (headerBytes.length == 0) {
            throw new IOException("empty response (connection closed before any data)");
        }

        String headerStr = new String(headerBytes, StandardCharsets.ISO_8859_1);
        int statusCode = parseStatusCode(headerStr);
        boolean chunked = isChunked(headerStr);
        long contentLength = chunked ? -1 : parseContentLength(headerStr);
        boolean noBody = headRequest
                || (statusCode >= 100 && statusCode < 200)
                || statusCode == 204 || statusCode == 304;

        byte[] body;
        if (noBody) {
            body = new byte[0];
        } else if (chunked) {
            body = readChunkedBody(in);
        } else if (contentLength >= 0) {
            body = readFixedBody(in, contentLength);
        } else {
            body = readUntilEof(in);
        }

        ByteArrayOutputStream full = new ByteArrayOutputStream(headerBytes.length + body.length);
        full.write(headerBytes, 0, headerBytes.length);
        full.write(body, 0, body.length);
        return full.toByteArray();
    }

    /** Reads through the end of the header block ({@code \r\n\r\n} or {@code \n\n}). */
    private byte[] readHeaderBlock(InputStream in) throws IOException {
        ByteArrayOutputStream buf = new ByteArrayOutputStream(512);
        int consecutiveLf = 0;
        int b;
        while ((b = in.read()) != -1) {
            buf.write(b);
            if (b == '\r') {
                // transparent to the blank-line detector
            } else if (b == '\n') {
                if (++consecutiveLf >= 2) break;
            } else {
                consecutiveLf = 0;
            }
            if (buf.size() > MAX_RESPONSE_BYTES) {
                throw new IOException("response headers exceed " + MAX_RESPONSE_BYTES + " bytes");
            }
        }
        return buf.toByteArray();
    }

    private byte[] readFixedBody(InputStream in, long length) throws IOException {
        if (length <= 0) return new byte[0];
        if (length > MAX_RESPONSE_BYTES) {
            throw new IOException("Content-Length " + length + " exceeds cap " + MAX_RESPONSE_BYTES);
        }
        int n = (int) length;
        byte[] buf = new byte[n];
        int off = 0;
        while (off < n) {
            int r = in.read(buf, off, n - off);
            if (r == -1) break; // truncated by early close
            off += r;
        }
        return off == n ? buf : Arrays.copyOf(buf, off);
    }

    private byte[] readUntilEof(InputStream in) throws IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream(4096);
        byte[] chunk = new byte[8192];
        int r;
        while ((r = in.read(chunk)) != -1) {
            body.write(chunk, 0, r);
            if (body.size() > MAX_RESPONSE_BYTES) {
                throw new IOException("response body exceeds " + MAX_RESPONSE_BYTES + " bytes");
            }
        }
        return body.toByteArray();
    }

    private byte[] readChunkedBody(InputStream in) throws IOException {
        ByteArrayOutputStream body = new ByteArrayOutputStream(4096);
        while (true) {
            String sizeLine = readLine(in);
            if (sizeLine == null) break; // unexpected EOF
            sizeLine = sizeLine.trim();
            if (sizeLine.isEmpty()) continue;
            int semi = sizeLine.indexOf(';'); // strip chunk extensions
            String hex = (semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim();
            int size;
            try {
                size = Integer.parseInt(hex, 16);
            } catch (NumberFormatException e) {
                break; // malformed chunk header — stop rather than loop forever
            }
            if (size <= 0) {
                // Last chunk: consume optional trailer headers up to the blank line.
                String trailer;
                while ((trailer = readLine(in)) != null && !trailer.isEmpty()) {
                    // discard trailers
                }
                break;
            }
            byte[] chunk = readFixedBody(in, size);
            body.write(chunk, 0, chunk.length);
            if (body.size() > MAX_RESPONSE_BYTES) {
                throw new IOException("chunked response exceeds " + MAX_RESPONSE_BYTES + " bytes");
            }
            readLine(in); // consume the CRLF that terminates the chunk data
        }
        return body.toByteArray();
    }

    /** Reads one line terminated by LF, dropping a trailing CR. Returns null at immediate EOF. */
    private String readLine(InputStream in) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream(64);
        int b;
        boolean sawAny = false;
        while ((b = in.read()) != -1) {
            sawAny = true;
            if (b == '\n') break;
            line.write(b);
            if (line.size() > MAX_RESPONSE_BYTES) {
                throw new IOException("chunk header line too long");
            }
        }
        if (!sawAny && line.size() == 0) return null;
        String s = new String(line.toByteArray(), StandardCharsets.ISO_8859_1);
        if (s.endsWith("\r")) s = s.substring(0, s.length() - 1);
        return s;
    }

    // ────────────────────────────── Header parsing helpers ──────────────────────────────

    private static int parseStatusCode(String headerStr) {
        int lineEnd = headerStr.indexOf('\n');
        String statusLine = (lineEnd == -1 ? headerStr : headerStr.substring(0, lineEnd)).trim();
        String[] parts = statusLine.split("\\s+");
        if (parts.length >= 2) {
            try {
                return Integer.parseInt(parts[1]);
            } catch (NumberFormatException ignore) {
                return 0;
            }
        }
        return 0;
    }

    private static boolean isChunked(String headerStr) {
        for (String value : headerValues(headerStr, "transfer-encoding")) {
            if (value.toLowerCase(Locale.ROOT).contains("chunked")) return true;
        }
        return false;
    }

    /**
     * Returns the {@code Content-Length}, or -1 if absent/invalid. If multiple differing
     * values are present (a request-smuggling signal) we treat the framing as unknown and
     * fall back to read-until-close rather than trusting one of them.
     */
    private static long parseContentLength(String headerStr) {
        List<String> values = headerValues(headerStr, "content-length");
        if (values.isEmpty()) return -1;
        Long agreed = null;
        for (String v : values) {
            try {
                long parsed = Long.parseLong(v.trim());
                if (parsed < 0) return -1;
                if (agreed == null) agreed = parsed;
                else if (agreed != parsed) return -1; // conflicting lengths
            } catch (NumberFormatException e) {
                return -1;
            }
        }
        return agreed == null ? -1 : agreed;
    }

    private static List<String> headerValues(String headerStr, String lowerName) {
        List<String> out = new ArrayList<>();
        String[] lines = headerStr.split("\r\n|\n");
        for (int i = 1; i < lines.length; i++) { // skip status line
            String line = lines[i];
            int colon = line.indexOf(':');
            if (colon <= 0) continue;
            if (line.substring(0, colon).trim().toLowerCase(Locale.ROOT).equals(lowerName)) {
                out.add(line.substring(colon + 1).trim());
            }
        }
        return out;
    }

    private static boolean isHeadRequest(byte[] rawRequest) {
        // Only need the first token; read at most a few bytes.
        int limit = Math.min(rawRequest.length, 8);
        StringBuilder sb = new StringBuilder(limit);
        for (int i = 0; i < limit; i++) {
            char c = (char) (rawRequest[i] & 0xFF);
            if (c == ' ' || c == '\r' || c == '\n') break;
            sb.append(c);
        }
        return sb.toString().equalsIgnoreCase("HEAD");
    }

    private static void closeQuietly(Socket socket) {
        if (socket != null) {
            try {
                socket.close();
            } catch (IOException ignore) {
                // best-effort close
            }
        }
    }
}

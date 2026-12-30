package com.ironsuite.core.graphql;

import com.ironsuite.core.net.IronHttpClient;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for {@link GraphQLAnalyzer}.
 *
 * <p>Two things are pinned here. First, transport now goes through the shared
 * {@link IronHttpClient} (validate-by-default TLS, lenient URL handling) instead of a raw
 * {@code java.net.http.HttpClient} — the send/header tests hit a loopback
 * {@link HttpServer} and assert the POST body and custom headers actually arrive. Second,
 * the introspection type resolver unwraps the full NON_NULL/LIST wrapper chain: a
 * {@code [User!]!} field must resolve to {@code User}, not the "Unknown" the old
 * single-level unwrap produced for that very common shape.
 */
class GraphQLAnalyzerTest {

    // A minimal schema whose "users" field is [User!]! (NON_NULL→LIST→NON_NULL→User): the
    // wrapper depth that the previous one-level unwrap could not resolve.
    private static final String INTROSPECTION_RESPONSE = """
            {
              "data": {
                "__schema": {
                  "queryType": {"name": "Query"},
                  "mutationType": {"name": "Mutation"},
                  "types": [
                    {
                      "name": "Query", "kind": "OBJECT",
                      "fields": [
                        {"name": "users",
                         "type": {"kind": "NON_NULL", "name": null,
                           "ofType": {"kind": "LIST", "name": null,
                             "ofType": {"kind": "NON_NULL", "name": null,
                               "ofType": {"kind": "OBJECT", "name": "User"}}}},
                         "args": []},
                        {"name": "user",
                         "type": {"kind": "OBJECT", "name": "User"},
                         "args": [
                           {"name": "id",
                            "type": {"kind": "NON_NULL", "name": null,
                              "ofType": {"kind": "SCALAR", "name": "ID"}}}]}
                      ]
                    },
                    {
                      "name": "Mutation", "kind": "OBJECT",
                      "fields": [
                        {"name": "createUser",
                         "type": {"kind": "OBJECT", "name": "User"},
                         "args": [
                           {"name": "name", "type": {"kind": "SCALAR", "name": "String"}}]}
                      ]
                    },
                    {
                      "name": "User", "kind": "OBJECT",
                      "fields": [
                        {"name": "id", "type": {"kind": "SCALAR", "name": "ID"}, "args": []},
                        {"name": "name", "type": {"kind": "SCALAR", "name": "String"}, "args": []}
                      ]
                    },
                    {"name": "__Directive", "kind": "OBJECT", "fields": []}
                  ]
                }
              }
            }
            """;

    private HttpServer server;
    private String endpoint;
    private final AtomicReference<String> lastBody = new AtomicReference<>();
    private final AtomicReference<String> lastContentType = new AtomicReference<>();
    private final AtomicReference<String> lastAuth = new AtomicReference<>();

    @BeforeEach
    void setUp() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newCachedThreadPool());

        // Captures what the analyzer actually put on the wire, then replies with a fixed schema.
        server.createContext("/graphql", exchange -> {
            lastBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            lastContentType.set(exchange.getRequestHeaders().getFirst("Content-Type"));
            lastAuth.set(exchange.getRequestHeaders().getFirst("Authorization"));
            byte[] out = INTROSPECTION_RESPONSE.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(out);
            }
        });

        server.start();
        endpoint = "http://127.0.0.1:" + server.getAddress().getPort() + "/graphql";
    }

    @AfterEach
    void tearDown() {
        if (server != null) {
            server.stop(0);
        }
    }

    // ── Transport through the shared client ────────────────────────────

    @Test
    void sendQueryPostsJsonBodyAndCustomHeadersThroughTheSharedClient() throws Exception {
        GraphQLAnalyzer analyzer = new GraphQLAnalyzer(endpoint, Map.of("Authorization", "Bearer xyz"));

        String response = analyzer.sendQuery("query { me }");

        // Response body is returned verbatim (not the whole HTTP response).
        assertTrue(response.contains("__schema"));
        // The request the server received proves a real POST with our framing and headers.
        assertEquals("application/json", lastContentType.get());
        assertEquals("Bearer xyz", lastAuth.get());
        assertTrue(lastBody.get().contains("\"query\""), "body must be a GraphQL JSON envelope");
        assertTrue(lastBody.get().contains("query { me }"), "body must carry the query text");
    }

    @Test
    void transportFailureSurfacesAsIOExceptionRatherThanASilentEmptyResult() throws IOException {
        int deadPort;
        try (ServerSocket probe = new ServerSocket(0, 0, InetAddress.getByName("127.0.0.1"))) {
            deadPort = probe.getLocalPort();
        }
        GraphQLAnalyzer analyzer = new GraphQLAnalyzer(
                "http://127.0.0.1:" + deadPort + "/graphql", null, new IronHttpClient(1000, 1000));

        assertThrows(IOException.class, () -> analyzer.sendQuery("query { me }"));
        assertThrows(IOException.class, analyzer::introspect);
    }

    // ── Introspection + recursive type resolution ──────────────────────

    @Test
    void introspectParsesSchemaAndResolvesWrappedTypeNames() throws Exception {
        GraphQLAnalyzer analyzer = new GraphQLAnalyzer(endpoint, null);

        GraphQLAnalyzer.GraphQLSchema schema = analyzer.introspect();

        assertEquals(List.of("users", "user"), schema.queryFields());
        assertEquals(List.of("createUser"), schema.mutationFields());

        // Introspection meta-types (__-prefixed) are excluded.
        assertTrue(schema.types().stream().noneMatch(t -> t.name().startsWith("__")));

        // The headline fix: [User!]! must resolve to "User" (NON_NULL→LIST→NON_NULL→User),
        // and the outer NON_NULL wrapper must be reported as non-null.
        GraphQLAnalyzer.GraphQLField users = findField(schema, "Query", "users");
        assertEquals("User", users.typeName());
        assertTrue(users.isNonNull());

        // A non-null scalar argument (ID!) resolves through one wrapper level too.
        GraphQLAnalyzer.GraphQLField user = findField(schema, "Query", "user");
        assertEquals(1, user.args().size());
        assertEquals("ID", user.args().get(0).typeName());
    }

    @Test
    void enumerateFieldsFlattensTypeAndFieldNames() throws Exception {
        GraphQLAnalyzer analyzer = new GraphQLAnalyzer(endpoint, null);
        GraphQLAnalyzer.GraphQLSchema schema = analyzer.introspect();

        List<String> flat = analyzer.enumerateFields(schema);

        assertTrue(flat.contains("User.id"));
        assertTrue(flat.contains("User.name"));
        assertTrue(flat.contains("Query.users"));
    }

    // ── Fuzz query generation (pure) ───────────────────────────────────

    @Test
    void schemaAwareFuzzQueryUsesTypedValuesAndTheRightOperation() {
        GraphQLAnalyzer analyzer = new GraphQLAnalyzer("http://example.test/graphql", null);
        GraphQLAnalyzer.GraphQLField createUser = new GraphQLAnalyzer.GraphQLField(
                "createUser", "User", false, List.of(
                        new GraphQLAnalyzer.GraphQLArg("name", "String"),
                        new GraphQLAnalyzer.GraphQLArg("age", "Int"),
                        new GraphQLAnalyzer.GraphQLArg("active", "Boolean"),
                        new GraphQLAnalyzer.GraphQLArg("id", "ID")));
        GraphQLAnalyzer.GraphQLType mutation = new GraphQLAnalyzer.GraphQLType(
                "Mutation", "OBJECT", List.of(createUser));
        GraphQLAnalyzer.GraphQLSchema schema = new GraphQLAnalyzer.GraphQLSchema(
                List.of(mutation), List.of(), List.of("createUser"));

        String query = analyzer.generateFuzzQuery(schema, "Mutation", "createUser");

        assertTrue(query.startsWith("mutation FuzzQuery"), "createUser is a mutation field");
        assertTrue(query.contains("age: 999999"), "Int fuzz value");
        assertTrue(query.contains("active: true"), "Boolean fuzz value");
        assertTrue(query.contains("id: \"' OR 1=1 --\""), "ID fuzz value");
        assertTrue(query.contains("name: \"<script>alert(1)</script>\""), "String fuzz value");
    }

    @Test
    void genericFuzzQueryFallsBackToCommonArgumentNames() {
        GraphQLAnalyzer analyzer = new GraphQLAnalyzer("http://example.test/graphql", null);

        String query = analyzer.generateFuzzQuery("Query", "search");

        assertTrue(query.startsWith("query FuzzQuery"));
        assertTrue(query.contains("search"));
        assertTrue(query.contains("input: \"' OR 1=1 --\""));
        assertTrue(query.contains("limit: 999999"));
    }

    // ── Depth analysis (pure) ──────────────────────────────────────────

    @Test
    void analyzeDepthCountsMaximumBraceNesting() {
        GraphQLAnalyzer analyzer = new GraphQLAnalyzer("http://example.test/graphql", null);

        assertEquals(3, analyzer.analyzeDepth("query { a { b { c } } }"));
        assertEquals(1, analyzer.analyzeDepth("{ field }"));
        assertEquals(0, analyzer.analyzeDepth("no braces here"));
        assertEquals(0, analyzer.analyzeDepth(""));
        assertEquals(0, analyzer.analyzeDepth(null));
        // Stray closing braces must not drive the counter negative and mask real depth.
        assertEquals(2, analyzer.analyzeDepth("} } { { } }"));
    }

    // ── Construction ───────────────────────────────────────────────────

    @Test
    void nullOrBlankEndpointIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> new GraphQLAnalyzer(null, null));
        assertThrows(IllegalArgumentException.class, () -> new GraphQLAnalyzer("   ", null));
    }

    private static GraphQLAnalyzer.GraphQLField findField(
            GraphQLAnalyzer.GraphQLSchema schema, String typeName, String fieldName) {
        return schema.types().stream()
                .filter(t -> typeName.equals(t.name()))
                .flatMap(t -> t.fields().stream())
                .filter(f -> fieldName.equals(f.name()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("field not found: " + typeName + "." + fieldName));
    }
}

package com.ironsuite.core.graphql;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.net.IronHttpClient;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * GraphQL endpoint analysis engine.
 * <p>
 * Performs schema introspection, field enumeration, fuzz query generation,
 * and depth analysis for GraphQL APIs.
 * </p>
 */
public final class GraphQLAnalyzer {

    // ── Schema records ─────────────────────────────────────────────────

    /**
     * A GraphQL argument.
     */
    public record GraphQLArg(String name, String typeName) {}

    /**
     * A GraphQL field with its type and arguments.
     */
    public record GraphQLField(String name, String typeName, boolean isNonNull, List<GraphQLArg> args) {}

    /**
     * A GraphQL type with its fields.
     */
    public record GraphQLType(String name, String kind, List<GraphQLField> fields) {}

    /**
     * The introspected GraphQL schema.
     */
    public record GraphQLSchema(List<GraphQLType> types, List<String> queryFields, List<String> mutationFields) {}

    // ── Constants ──────────────────────────────────────────────────────

    private static final String INTROSPECTION_QUERY = """
            query IntrospectionQuery {
              __schema {
                queryType { name }
                mutationType { name }
                types {
                  name
                  kind
                  fields {
                    name
                    type {
                      kind
                      name
                      ofType { kind name
                        ofType { kind name
                          ofType { kind name
                            ofType { kind name
                              ofType { kind name
                                ofType { kind name } } } } } }
                    }
                    args {
                      name
                      type {
                        kind
                        name
                        ofType { kind name
                          ofType { kind name
                            ofType { kind name
                              ofType { kind name
                                ofType { kind name
                                  ofType { kind name } } } } } }
                      }
                    }
                  }
                }
              }
            }
            """;

    // ── State ──────────────────────────────────────────────────────────
    private final String endpointUrl;
    private final Map<String, String> headers;
    private final IronHttpClient client;
    private final Gson gson;

    /**
     * Create a new GraphQL analyzer using the shared HTTP client.
     *
     * @param endpointUrl the GraphQL endpoint URL
     * @param headers     HTTP headers to include in requests (e.g. Authorization)
     */
    public GraphQLAnalyzer(String endpointUrl, Map<String, String> headers) {
        this(endpointUrl, headers, new IronHttpClient());
    }

    /**
     * Create a new GraphQL analyzer with an injected client.
     *
     * @param endpointUrl the GraphQL endpoint URL
     * @param headers     HTTP headers to include in requests (e.g. Authorization)
     * @param client      transport whose TLS policy/timeouts are used; {@code null} → default
     * @throws IllegalArgumentException if {@code endpointUrl} is null or blank
     */
    public GraphQLAnalyzer(String endpointUrl, Map<String, String> headers, IronHttpClient client) {
        if (endpointUrl == null || endpointUrl.isBlank()) {
            throw new IllegalArgumentException("endpointUrl must not be null or blank");
        }
        this.endpointUrl = endpointUrl;
        this.headers = headers != null ? headers : Collections.emptyMap();
        this.client = client != null ? client : new IronHttpClient();
        this.gson = new GsonBuilder().setPrettyPrinting().create();
    }

    // ── Introspection ──────────────────────────────────────────────────

    /**
     * Perform a schema introspection query against the GraphQL endpoint.
     *
     * @return the parsed GraphQL schema
     * @throws Exception if the HTTP request or parsing fails
     */
    public GraphQLSchema introspect() throws Exception {
        String responseBody = sendQuery(INTROSPECTION_QUERY);
        JsonObject root = JsonParser.parseString(responseBody).getAsJsonObject();

        if (!root.has("data")) {
            throw new RuntimeException("Introspection response missing 'data' field: " + responseBody);
        }

        JsonObject data = root.getAsJsonObject("data");
        JsonObject schema = data.getAsJsonObject("__schema");

        // Parse query type name
        String queryTypeName = null;
        if (schema.has("queryType") && !schema.get("queryType").isJsonNull()) {
            queryTypeName = schema.getAsJsonObject("queryType").get("name").getAsString();
        }

        // Parse mutation type name
        String mutationTypeName = null;
        if (schema.has("mutationType") && !schema.get("mutationType").isJsonNull()) {
            mutationTypeName = schema.getAsJsonObject("mutationType").get("name").getAsString();
        }

        // Parse types
        List<GraphQLType> types = new ArrayList<>();
        List<String> queryFields = new ArrayList<>();
        List<String> mutationFields = new ArrayList<>();

        if (schema.has("types")) {
            JsonArray typesArray = schema.getAsJsonArray("types");
            for (JsonElement typeElement : typesArray) {
                JsonObject typeObj = typeElement.getAsJsonObject();
                String typeName = getStringOrNull(typeObj, "name");
                String typeKind = getStringOrNull(typeObj, "kind");

                // Skip introspection types
                if (typeName != null && typeName.startsWith("__")) {
                    continue;
                }

                List<GraphQLField> fields = parseFields(typeObj);
                types.add(new GraphQLType(typeName, typeKind, fields));

                // Collect query/mutation field names
                if (typeName != null && typeName.equals(queryTypeName)) {
                    for (GraphQLField f : fields) {
                        queryFields.add(f.name());
                    }
                }
                if (typeName != null && typeName.equals(mutationTypeName)) {
                    for (GraphQLField f : fields) {
                        mutationFields.add(f.name());
                    }
                }
            }
        }

        return new GraphQLSchema(types, queryFields, mutationFields);
    }

    private List<GraphQLField> parseFields(JsonObject typeObj) {
        List<GraphQLField> fields = new ArrayList<>();
        if (!typeObj.has("fields") || typeObj.get("fields").isJsonNull()) {
            return fields;
        }

        JsonArray fieldsArray = typeObj.getAsJsonArray("fields");
        for (JsonElement fieldElement : fieldsArray) {
            JsonObject fieldObj = fieldElement.getAsJsonObject();
            String fieldName = getStringOrNull(fieldObj, "name");

            // Parse field type: unwrap NON_NULL/LIST wrappers down to the named type.
            String fieldTypeName = "Unknown";
            boolean isNonNull = false;
            if (fieldObj.has("type") && !fieldObj.get("type").isJsonNull()) {
                JsonObject fieldType = fieldObj.getAsJsonObject("type");
                isNonNull = "NON_NULL".equals(getStringOrNull(fieldType, "kind"));
                String resolved = resolveTypeName(fieldType);
                if (resolved != null) {
                    fieldTypeName = resolved;
                }
            }

            // Parse args
            List<GraphQLArg> args = new ArrayList<>();
            if (fieldObj.has("args") && !fieldObj.get("args").isJsonNull()) {
                JsonArray argsArray = fieldObj.getAsJsonArray("args");
                for (JsonElement argElement : argsArray) {
                    JsonObject argObj = argElement.getAsJsonObject();
                    String argName = getStringOrNull(argObj, "name");
                    String argTypeName = "Unknown";
                    if (argObj.has("type") && !argObj.get("type").isJsonNull()) {
                        String resolved = resolveTypeName(argObj.getAsJsonObject("type"));
                        if (resolved != null) {
                            argTypeName = resolved;
                        }
                    }
                    args.add(new GraphQLArg(argName, argTypeName));
                }
            }

            fields.add(new GraphQLField(fieldName, fieldTypeName, isNonNull, args));
        }
        return fields;
    }

    // ── Field enumeration ──────────────────────────────────────────────

    /**
     * Enumerate all fields in the schema as a flat list of "TypeName.fieldName" entries.
     *
     * @param schema the introspected schema
     * @return flat list of type.field entries
     */
    public List<String> enumerateFields(GraphQLSchema schema) {
        List<String> result = new ArrayList<>();
        for (GraphQLType type : schema.types()) {
            if (type.fields() != null) {
                for (GraphQLField field : type.fields()) {
                    result.add(type.name() + "." + field.name());
                }
            }
        }
        return result;
    }

    // ── Fuzz query generation ──────────────────────────────────────────

    /**
     * Generate a GraphQL fuzz query for a given type and field.
     * <p>
     * If the field is found as a query field, generates a {@code query}; if found
     * as a mutation field, generates a {@code mutation}. Arguments are filled with
     * fuzz values based on their type.
     * </p>
     *
     * @param typeName  the parent type name
     * @param fieldName the field name to query
     * @return a GraphQL query string
     */
    public String generateFuzzQuery(String typeName, String fieldName) {
        // No schema available here, so emit a generic fuzz query with common arg names.
        String operationType = "query";

        StringBuilder query = new StringBuilder();
        query.append(operationType).append(" FuzzQuery {\n");
        query.append("  ").append(fieldName);

        // Add generic fuzz arguments
        query.append("(\n");
        query.append("    id: 999999\n");
        query.append("    name: \"<script>alert(1)</script>\"\n");
        query.append("    input: \"' OR 1=1 --\"\n");
        query.append("    filter: \"{{7*7}}\"\n");
        query.append("    search: \"${7*7}\"\n");
        query.append("    limit: 999999\n");
        query.append("    offset: -1\n");
        query.append("    debug: true\n");
        query.append("  ) {\n");
        query.append("    __typename\n");
        query.append("  }\n");
        query.append("}\n");

        return query.toString();
    }

    /**
     * Generate a fuzz query with known field definition and args.
     *
     * @param schema    the introspected schema
     * @param typeName  the parent type name
     * @param fieldName the field name to query
     * @return a GraphQL query string with typed fuzz arguments
     */
    public String generateFuzzQuery(GraphQLSchema schema, String typeName, String fieldName) {
        // Determine if it's a query or mutation
        String operationType = schema.mutationFields().contains(fieldName) ? "mutation" : "query";

        // Find the field
        GraphQLField targetField = null;
        for (GraphQLType type : schema.types()) {
            if (type.name().equals(typeName) && type.fields() != null) {
                for (GraphQLField field : type.fields()) {
                    if (field.name().equals(fieldName)) {
                        targetField = field;
                        break;
                    }
                }
            }
        }

        StringBuilder query = new StringBuilder();
        query.append(operationType).append(" FuzzQuery {\n");
        query.append("  ").append(fieldName);

        if (targetField != null && targetField.args() != null && !targetField.args().isEmpty()) {
            query.append("(");
            List<GraphQLArg> args = targetField.args();
            for (int i = 0; i < args.size(); i++) {
                if (i > 0) query.append(", ");
                GraphQLArg arg = args.get(i);
                query.append(arg.name()).append(": ").append(fuzzValueForType(arg.typeName()));
            }
            query.append(")");
        }

        query.append(" {\n");
        query.append("    __typename\n");
        query.append("  }\n");
        query.append("}\n");

        return query.toString();
    }

    private String fuzzValueForType(String typeName) {
        if (typeName == null) return "\"<script>alert(1)</script>\"";
        return switch (typeName) {
            case "Int", "Float" -> "999999";
            case "Boolean" -> "true";
            case "ID" -> "\"' OR 1=1 --\"";
            default -> "\"<script>alert(1)</script>\""; // String and others
        };
    }

    // ── Depth analysis ─────────────────────────────────────────────────

    /**
     * Analyze the nesting depth of a GraphQL query.
     * <p>
     * Counts the maximum depth of nested curly braces.
     * </p>
     *
     * @param query the GraphQL query string
     * @return maximum nesting depth
     */
    public int analyzeDepth(String query) {
        if (query == null || query.isEmpty()) return 0;

        int maxDepth = 0;
        int currentDepth = 0;

        for (char c : query.toCharArray()) {
            if (c == '{') {
                currentDepth++;
                maxDepth = Math.max(maxDepth, currentDepth);
            } else if (c == '}') {
                currentDepth = Math.max(0, currentDepth - 1);
            }
        }

        return maxDepth;
    }

    // ── Query execution ────────────────────────────────────────────────

    /**
     * Send a GraphQL query to the endpoint and return the raw JSON response body.
     *
     * <p>Routes through the shared {@link IronHttpClient} so the upstream TLS policy
     * (validate by default) is enforced. Blocking; never call on the Swing EDT.
     *
     * @param query the GraphQL query string
     * @return raw JSON response body
     * @throws IOException if the request could not be sent or the endpoint did not respond
     */
    public String sendQuery(String query) throws IOException {
        if (query == null) {
            throw new IllegalArgumentException("query must not be null");
        }

        // Build JSON request body: {"query": "..."}
        JsonObject requestBody = new JsonObject();
        requestBody.addProperty("query", query);
        byte[] jsonBody = gson.toJson(requestBody).getBytes(StandardCharsets.UTF_8);

        HttpRequestResponse req = new HttpRequestResponse();
        req.setMethod("POST");
        req.setUrl(endpointUrl);
        req.setRequestBody(jsonBody);

        // Content-Type/Accept first; caller headers (e.g. Authorization) layered on top but
        // never allowed to override the two we depend on for a JSON round-trip.
        Map<String, List<String>> requestHeaders = new LinkedHashMap<>();
        requestHeaders.put("Content-Type", List.of("application/json"));
        requestHeaders.put("Accept", List.of("application/json"));
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            String key = entry.getKey();
            if (key == null || key.equalsIgnoreCase("Content-Type") || key.equalsIgnoreCase("Accept")) {
                continue;
            }
            if (entry.getValue() != null) {
                requestHeaders.put(key, List.of(entry.getValue()));
            }
        }
        req.setRequestHeaders(requestHeaders);

        HttpRequestResponse response = client.send(req);
        if (response.getStatusCode() == 0) {
            throw new IOException("GraphQL request to " + endpointUrl + " failed: "
                    + response.getStatusReason());
        }
        byte[] body = response.getResponseBody();
        return body != null ? new String(body, StandardCharsets.UTF_8) : "";
    }

    // ── Helpers ─────────────────────────────────────────────────────────

    private static String getStringOrNull(JsonObject obj, String key) {
        if (obj.has(key) && !obj.get(key).isJsonNull()) {
            return obj.get(key).getAsString();
        }
        return null;
    }

    /**
     * Walks the introspection type-ref wrapper chain (NON_NULL / LIST) down to the underlying
     * named type. GraphQL wraps a base type in {@code ofType} for each modifier — e.g.
     * {@code [User!]!} is NON_NULL→LIST→NON_NULL→User — so a single-level unwrap reports
     * "Unknown" for the very common non-null-list case. The loop is bounded to guard against a
     * malformed self-referential chain.
     *
     * @return the leaf type name, or {@code null} if none is present
     */
    private static String resolveTypeName(JsonObject type) {
        JsonObject current = type;
        for (int depth = 0; depth < 16 && current != null; depth++) {
            String name = getStringOrNull(current, "name");
            if (name != null) {
                return name;
            }
            if (current.has("ofType") && !current.get("ofType").isJsonNull()) {
                current = current.getAsJsonObject("ofType");
            } else {
                return null;
            }
        }
        return null;
    }
}

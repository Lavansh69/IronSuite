package com.ironsuite.core.api;

import com.google.gson.*;
import com.ironsuite.core.HttpRequestResponse;

import java.io.*;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.*;

/**
 * API specification importer supporting OpenAPI/Swagger and Postman Collection formats.
 * <p>
 * Accepts both JSON and YAML for OpenAPI and Swagger (the YAML is converted to a JSON tree by
 * the bundled {@link OpenApiYamlParser} — IronSuite ships no YAML dependency, so the subset used
 * by real specs is implemented in-tree), resolves internal {@code $ref} pointers, and generates
 * concrete {@link HttpRequestResponse} templates an operator can send, fuzz, or scan.
 */
public class ApiImporter {

    public enum SpecFormat { OPENAPI_JSON, OPENAPI_YAML, POSTMAN_V2 }

    public record ApiEndpoint(
            String method, String path, String summary, String description,
            List<ApiParameter> parameters, String requestBodySchema,
            Map<String, String> headers, List<String> tags
    ) {}

    public record ApiParameter(String name, String in, boolean required, String type, String example) {}

    public record ApiSpec(
            String title, String version, String baseUrl,
            List<ApiEndpoint> endpoints, Map<String, Object> securitySchemes
    ) {}

    /**
     * Credentials for a spec whose operations are protected. Whatever the operator fills in is
     * applied verbatim to the generated request; nothing is stored beyond this object.
     */
    public record AuthConfig(String type, String token, String headerName,
                             String username, String password) {

        public static AuthConfig none() {
            return new AuthConfig("None", "", "Authorization", "", "");
        }

        public boolean isEnabled() {
            if (type == null || "None".equalsIgnoreCase(type.trim())) {
                return false;
            }
            return !isBlank(token) || !isBlank(username)
                    || "Basic Auth".equalsIgnoreCase(type.trim());
        }

        private static boolean isBlank(String s) {
            return s == null || s.isBlank();
        }
    }

    private static final Set<String> HTTP_METHODS =
            Set.of("GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD");
    private static final int MAX_REF_DEPTH = 32;

    private final Gson gson = new GsonBuilder().setPrettyPrinting().create();

    // ──────────────────────────────── OpenAPI / Swagger ────────────────────────────────

    /** Reads a spec file, detecting JSON versus YAML from its content rather than its name. */
    public ApiSpec importOpenApi(File file) throws IOException {
        String content = Files.readString(file.toPath(), StandardCharsets.UTF_8);
        return importOpenApi(content);
    }

    /** Imports a spec whose format is not known in advance: JSON or YAML, OpenAPI or Swagger. */
    public ApiSpec importOpenApi(String content) {
        if (content == null) {
            return emptySpec();
        }
        return looksLikeJson(content)
                ? importOpenApiJson(content)
                : importOpenApiYaml(content);
    }

    public ApiSpec importOpenApiJson(File file) throws IOException {
        String content = Files.readString(file.toPath(), StandardCharsets.UTF_8);
        return importOpenApiJson(content);
    }

    public ApiSpec importOpenApiJson(String json) {
        JsonObject root = parseRoot(json);
        return buildSpecFromOpenApi(root);
    }

    public ApiSpec importOpenApiYaml(File file) throws IOException {
        String content = Files.readString(file.toPath(), StandardCharsets.UTF_8);
        return importOpenApiYaml(content);
    }

    public ApiSpec importOpenApiYaml(String yaml) {
        JsonObject root = OpenApiYamlParser.parse(yaml);
        return buildSpecFromOpenApi(root);
    }

    /**
     * Shared path for both serialisations: the document is already a JSON tree, so every
     * downstream operation — {@code $ref} resolution included — works identically for JSON and
     * YAML specs.
     */
    private ApiSpec buildSpecFromOpenApi(JsonObject root) {
        if (root == null) {
            return emptySpec();
        }
        root = resolveRefs(root);

        String title = "", version = "", baseUrl = "";

        if (root.has("info")) {
            JsonObject info = root.getAsJsonObject("info");
            title = str(info, "title");
            version = str(info, "version");
        }

        if (root.has("servers") && root.getAsJsonArray("servers").size() > 0) {
            JsonElement first = root.getAsJsonArray("servers").get(0);
            if (first.isJsonObject()) {
                baseUrl = str(first.getAsJsonObject(), "url");
            }
        }
        if (baseUrl.isEmpty() && root.has("host")) {
            // Swagger 2.0 expresses the base URL as host + basePath + schemes.
            String scheme = "https";
            if (root.has("schemes") && root.getAsJsonArray("schemes").size() > 0) {
                JsonElement firstScheme = root.getAsJsonArray("schemes").get(0);
                if (firstScheme.isJsonPrimitive()) {
                    String parsed = firstScheme.getAsString();
                    if (!parsed.isEmpty()) {
                        scheme = parsed;
                    }
                }
            }
            baseUrl = scheme + "://" + str(root, "host");
            String basePath = str(root, "basePath");
            if (!basePath.isEmpty()) {
                baseUrl += basePath;
            }
        }

        Map<String, Object> securitySchemes = new LinkedHashMap<>();
        // OpenAPI 3 nests them under components; Swagger 2.0 keeps them at the root. Look in
        // both places so an operator's auth tab is populated whichever generation the spec is.
        if (root.has("components") && root.getAsJsonObject("components").has("securitySchemes")) {
            securitySchemes = flatten(root.getAsJsonObject("components").getAsJsonObject("securitySchemes"));
        } else if (root.has("securitySchemes")) {
            securitySchemes = flatten(root.getAsJsonObject("securitySchemes"));
        } else if (root.has("securityDefinitions")) {
            securitySchemes = flatten(root.getAsJsonObject("securityDefinitions"));
        }

        List<ApiEndpoint> endpoints = new ArrayList<>();
        if (root.has("paths")) {
            for (Map.Entry<String, JsonElement> pathEntry : root.getAsJsonObject("paths").entrySet()) {
                String path = pathEntry.getKey();
                if (!pathEntry.getValue().isJsonObject()) {
                    continue;
                }
                JsonObject methods = pathEntry.getValue().getAsJsonObject();

                // Path-level parameters apply to every operation under that path.
                List<ApiParameter> pathLevelParams = parseParameters(methods);

                for (Map.Entry<String, JsonElement> methodEntry : methods.entrySet()) {
                    String method = methodEntry.getKey().toUpperCase(Locale.ROOT);
                    if (!HTTP_METHODS.contains(method)) {
                        continue;
                    }
                    JsonObject operation = methodEntry.getValue().getAsJsonObject();

                    List<ApiParameter> params = new ArrayList<>(pathLevelParams);
                    params.addAll(parseParameters(operation));

                    // Refs are already resolved, so the body is now real schema data rather than
                    // a pointer the operator can do nothing with.
                    String bodySchema = operation.has("requestBody")
                            ? gson.toJson(operation.getAsJsonObject("requestBody")) : "";

                    Map<String, String> headers = new LinkedHashMap<>();
                    if (operation.has("security")) {
                        // Record which schemes an operation requires, for the operator's auth tab.
                        for (JsonElement sec : operation.getAsJsonArray("security")) {
                            if (!sec.isJsonObject()) {
                                continue;
                            }
                            for (String schemeName : sec.getAsJsonObject().keySet()) {
                                headers.put("x-security-scheme", schemeName);
                            }
                        }
                    }

                    List<String> tags = new ArrayList<>();
                    if (operation.has("tags")) {
                        for (JsonElement t : operation.getAsJsonArray("tags")) {
                            tags.add(t.getAsString());
                        }
                    }

                    endpoints.add(new ApiEndpoint(method, path,
                            str(operation, "summary"), str(operation, "description"),
                            params, bodySchema, headers, tags));
                }
            }
        }

        return new ApiSpec(title, version, baseUrl, endpoints, securitySchemes);
    }

    private List<ApiParameter> parseParameters(JsonObject owner) {
        List<ApiParameter> params = new ArrayList<>();
        if (!owner.has("parameters")) {
            return params;
        }
        for (JsonElement paramElem : owner.getAsJsonArray("parameters")) {
            if (!paramElem.isJsonObject()) {
                continue;
            }
            JsonObject p = paramElem.getAsJsonObject();
            String example = p.has("example") && !p.get("example").isJsonNull()
                    ? gson.toJson(p.get("example")) : "";
            // Swagger 2.0 keeps the schema inline; OpenAPI 3 points at a schema object.
            String type = str(p, "type");
            if (type.isEmpty() && p.has("schema") && p.get("schema").isJsonObject()) {
                type = str(p.getAsJsonObject("schema"), "type");
            }
            params.add(new ApiParameter(
                    str(p, "name"),
                    p.has("in") ? str(p, "in") : "query",
                    p.has("required") && p.get("required").getAsBoolean(),
                    type.isEmpty() ? "string" : type,
                    example));
        }
        return params;
    }

    // ──────────────────────────────── GraphQL ───────────────────────────────────────────

    /**
     * Builds a spec from a GraphQL introspection result, one endpoint entry per root
     * query/mutation field. The path is the GraphQL endpoint the operator is testing, and each
     * entry's request body is a ready-to-send JSON document for that field.
     *
     * @param introspection the raw introspection JSON response
     * @param endpointUrl   the GraphQL endpoint these operations are issued against
     */
    public ApiSpec importGraphQLIntrospection(String introspection, String endpointUrl) {
        if (introspection == null) {
            return emptySpec();
        }
        JsonObject root;
        try {
            root = parseRoot(introspection);
        } catch (JsonSyntaxException e) {
            // The input here is whatever a live endpoint returned, not a file the operator chose,
            // so an unparseable body is reported as "no operations found" rather than propagated.
            return new ApiSpec("GraphQL API", "", endpointUrl, List.of(), Map.of());
        }
        JsonObject schema = root.has("data") && root.getAsJsonObject("data").has("__schema")
                ? root.getAsJsonObject("data").getAsJsonObject("__schema") : null;
        if (schema == null) {
            return new ApiSpec("GraphQL API", "", endpointUrl, List.of(), Map.of());
        }

        // Index the object types by name so a query's sub-selection can be filled in.
        Map<String, JsonObject> objects = new LinkedHashMap<>();
        if (schema.has("types")) {
            for (JsonElement t : schema.getAsJsonArray("types")) {
                if (!t.isJsonObject()) {
                    continue;
                }
                JsonObject type = t.getAsJsonObject();
                if ("OBJECT".equals(str(type, "kind")) && type.has("fields")) {
                    objects.put(str(type, "name"), type);
                }
            }
        }

        List<ApiEndpoint> endpoints = new ArrayList<>();
        for (String operationType : List.of("queryType", "mutationType")) {
            if (!schema.has(operationType) || schema.get(operationType).isJsonNull()) {
                continue;
            }
            JsonObject rootTypeRef = schema.getAsJsonObject(operationType);
            String rootTypeName = str(rootTypeRef, "name");
            JsonObject rootType = objects.get(rootTypeName);
            if (rootType == null) {
                continue;
            }
            String operationWord = "queryType".equals(operationType) ? "query" : "mutation";

            for (JsonElement f : rootType.getAsJsonArray("fields")) {
                JsonObject field = f.getAsJsonObject();
                String fieldName = str(field, "name");
                String returnTypeName = unwrapTypeName(field.getAsJsonObject("type"));
                JsonObject returnType = objects.get(returnTypeName);

                // A shallow selection of the type's own scalar fields keeps the query valid
                // without the deep recursion that would turn one import into a traversal of
                // the entire schema.
                List<String> selection = new ArrayList<>();
                selection.add("__typename");
                if (returnType != null) {
                    for (JsonElement sf : returnType.getAsJsonArray("fields")) {
                        JsonObject subField = sf.getAsJsonObject();
                        String subKind = unwrapTypeKind(subField.getAsJsonObject("type"));
                        if ("SCALAR".equals(subKind) || "ENUM".equals(subKind)) {
                            selection.add(str(subField, "name"));
                            if (selection.size() >= 8) {
                                break;
                            }
                        }
                    }
                }

                StringBuilder args = new StringBuilder();
                if (field.has("args") && field.getAsJsonArray("args").size() > 0) {
                    args.append("(");
                    List<String> parts = new ArrayList<>();
                    for (JsonElement a : field.getAsJsonArray("args")) {
                        JsonObject arg = a.getAsJsonObject();
                        parts.add(str(arg, "name") + ": " + graphqlValue(arg.getAsJsonObject("type")));
                    }
                    args.append(String.join(", ", parts)).append(")");
                }

                StringBuilder query = new StringBuilder();
                query.append(operationWord).append(" {\n");
                query.append("  ").append(fieldName).append(args).append(" {\n");
                for (String s : selection) {
                    query.append("    ").append(s).append("\n");
                }
                query.append("  }\n");
                query.append("}\n");

                JsonObject body = new JsonObject();
                body.addProperty("query", query.toString());
                String label = "queryType".equals(operationType) ? "Query" : "Mutation";

                endpoints.add(new ApiEndpoint("POST", endpointUrl,
                        label + ": " + fieldName, "",
                        List.of(), gson.toJson(body),
                        Map.of("Content-Type", "application/json"),
                        List.of(label)));
            }
        }

        return new ApiSpec("GraphQL API (" + rootTypeName(schema) + ")",
                "", endpointUrl, endpoints, Map.of());
    }

    private static String rootTypeName(JsonObject schema) {
        if (schema.has("queryType") && !schema.get("queryType").isJsonNull()) {
            return str(schema.getAsJsonObject("queryType"), "name");
        }
        return "Schema";
    }

    private static String graphqlValue(JsonObject typeRef) {
        String kind = unwrapTypeKind(typeRef);
        String name = unwrapTypeName(typeRef);
        return switch (name) {
            case "Int", "Float" -> "0";
            case "Boolean" -> "false";
            default -> "\"\"";
        };
    }

    /** Unwraps a GraphQL type reference ({@code NON_NULL}/{@code LIST} wrappers) to its name. */
    private static String unwrapTypeName(JsonObject typeRef) {
        JsonObject current = typeRef;
        for (int depth = 0; depth < 16 && current != null; depth++) {
            String name = str(current, "name");
            if (!name.isEmpty()) {
                return name;
            }
            current = current.has("ofType") && current.get("ofType").isJsonObject()
                    ? current.getAsJsonObject("ofType") : null;
        }
        return "";
    }

    private static String unwrapTypeKind(JsonObject typeRef) {
        JsonObject current = typeRef;
        for (int depth = 0; depth < 16 && current != null; depth++) {
            String name = str(current, "name");
            if (!name.isEmpty()) {
                return str(current, "kind");
            }
            current = current.has("ofType") && current.get("ofType").isJsonObject()
                    ? current.getAsJsonObject("ofType") : null;
        }
        return "";
    }

    // ──────────────────────────────── Postman ───────────────────────────────────────────

    public ApiSpec importPostmanCollection(File file) throws IOException {
        String content = Files.readString(file.toPath(), StandardCharsets.UTF_8);
        return importPostmanCollection(content);
    }

    public ApiSpec importPostmanCollection(String json) {
        JsonObject root = parseRoot(json);
        String title = "", version = "";

        if (root.has("info")) {
            JsonObject info = root.getAsJsonObject("info");
            title = str(info, "name");
            version = str(info, "version");
            if (version.isEmpty()) {
                version = "1.0";
            }
        }

        List<ApiEndpoint> endpoints = new ArrayList<>();
        if (root.has("item")) {
            parsePostmanItems(root.getAsJsonArray("item"), endpoints, "");
        }

        return new ApiSpec(title, version, "", endpoints, Map.of());
    }

    private void parsePostmanItems(JsonArray items, List<ApiEndpoint> endpoints, String prefix) {
        for (JsonElement elem : items) {
            if (!elem.isJsonObject()) {
                continue;
            }
            JsonObject item = elem.getAsJsonObject();
            String name = str(item, "name");

            if (item.has("item")) { // Folder
                parsePostmanItems(item.getAsJsonArray("item"), endpoints, prefix + name + "/");
            } else if (item.has("request")) { // Request
                JsonObject req = item.getAsJsonObject("request");
                String method = str(req, "method");
                if (method.isEmpty()) {
                    method = "GET";
                }
                String url = "";
                if (req.has("url")) {
                    JsonElement urlElem = req.get("url");
                    if (urlElem.isJsonObject()) {
                        url = str(urlElem.getAsJsonObject(), "raw");
                    } else {
                        url = urlElem.getAsString();
                    }
                }

                List<ApiParameter> params = new ArrayList<>();
                Map<String, String> headers = new LinkedHashMap<>();
                if (req.has("header")) {
                    for (JsonElement h : req.getAsJsonArray("header")) {
                        JsonObject hdr = h.getAsJsonObject();
                        headers.put(str(hdr, "key"), str(hdr, "value"));
                    }
                }

                String bodySchema = "";
                if (req.has("body")) {
                    bodySchema = gson.toJson(req.getAsJsonObject("body"));
                }

                endpoints.add(new ApiEndpoint(method.toUpperCase(Locale.ROOT), url,
                        prefix + name, "", params, bodySchema, headers, List.of()));
            }
        }
    }

    // ──────────────────────────────── Request generation ────────────────────────────────

    /**
     * Builds a sendable request for one endpoint: path and query parameters filled with example
     * values (or placeholders), a JSON body synthesised from the request-body schema, and auth
     * applied on top of whatever headers the spec already supplied.
     */
    public HttpRequestResponse generateRequest(ApiSpec spec, ApiEndpoint endpoint, AuthConfig auth) {
        if (endpoint == null) {
            HttpRequestResponse empty = new HttpRequestResponse();
            empty.setStatusCode(0);
            empty.setStatusReason("No endpoint selected");
            return empty;
        }

        String base = spec != null ? spec.baseUrl() : "";
        // Postman entries already carry a full URL; OpenAPI paths are relative to a server.
        String url = endpoint.path().startsWith("http://") || endpoint.path().startsWith("https://")
                ? endpoint.path() : joinUrl(base, endpoint.path());

        Map<String, String> exampleOverrides = new LinkedHashMap<>();
        for (ApiParameter p : endpoint.parameters()) {
            String value = p.example();
            if (value == null || value.isEmpty()) {
                value = exampleForType(p.type(), p.name());
            } else {
                exampleOverrides.put(p.name(), value);
                value = unquoteJson(value);
            }
            if ("path".equalsIgnoreCase(p.in())) {
                url = url.replace("{" + p.name() + "}", urlEncode(value));
            } else if ("query".equalsIgnoreCase(p.in())) {
                url = appendQuery(url, p.name(), value);
            } else if ("header".equalsIgnoreCase(p.in()) && !value.isEmpty()) {
                // headers map below
            }
        }

        Map<String, List<String>> headers = new LinkedHashMap<>();
        headers.put("Accept", List.of("application/json"));
        endpoint.headers().forEach((k, v) -> {
            if (!k.equalsIgnoreCase("Content-Type")) {
                headers.put(k, List.of(v));
            }
        });
        for (ApiParameter p : endpoint.parameters()) {
            if ("header".equalsIgnoreCase(p.in())) {
                String value = exampleOverrides.getOrDefault(p.name(),
                        exampleForType(p.type(), p.name()));
                if (!value.isEmpty()) {
                    headers.put(p.name(), List.of(value));
                }
            }
        }
        applyAuth(headers, auth);

        HttpRequestResponse request = new HttpRequestResponse();
        request.setMethod(endpoint.method().isBlank() ? "GET" : endpoint.method().toUpperCase(Locale.ROOT));
        request.setUrl(url);
        // So the rendered raw request shows the request-target the URL names, not "/".
        request.refreshTargetFromUrl();
        request.setRequestHeaders(headers);

        byte[] body = generateBody(endpoint);
        if (body.length > 0 && isBodyAllowed(request.getMethod())) {
            request.setRequestBody(body);
            // Recompute so the operator sees exactly what will be sent.
            if (HttpRequestResponse.getHeaderCaseInsensitive(request.getRequestHeaders(), "Content-Type").isEmpty()) {
                Map<String, List<String>> updatedHeaders = request.getRequestHeaders();
                updatedHeaders.put("Content-Type", List.of("application/json"));
                request.setRequestHeaders(updatedHeaders);
            }
        }
        return request;
    }

    private byte[] generateBody(ApiEndpoint endpoint) {
        String schema = endpoint.requestBodySchema();
        if (schema == null || schema.isEmpty()) {
            return new byte[0];
        }
        try {
            JsonObject body = JsonParser.parseString(schema).getAsJsonObject();
            String mediaType = firstMediaType(body);
            if (mediaType == null) {
                return new byte[0];
            }
            JsonObject content = body.getAsJsonObject("content").getAsJsonObject(mediaType);
            JsonElement example = content.has("example") ? content.get("example") : null;
            if (example != null && !example.isJsonNull()) {
                return gson.toJson(example).getBytes(StandardCharsets.UTF_8);
            }
            if (!content.has("schema")) {
                return new byte[0];
            }
            JsonElement synthesised = exampleFromSchema(content.get("schema"), new HashSet<>());
            String contentType = mediaType.toLowerCase(Locale.ROOT);
            if (contentType.contains("form-urlencoded") || contentType.contains("multipart")) {
                return urlEncodeFields(synthesised).getBytes(StandardCharsets.UTF_8);
            }
            if (contentType.contains("plain") || contentType.contains("octet-stream")) {
                return synthesised.toString().getBytes(StandardCharsets.UTF_8);
            }
            return gson.toJson(synthesised).getBytes(StandardCharsets.UTF_8);
        } catch (JsonSyntaxException e) {
            // An unreadable body is better dropped than turned into garbage bytes on the wire.
            return new byte[0];
        }
    }

    private static String firstMediaType(JsonObject body) {
        if (!body.has("content") || !body.get("content").isJsonObject()) {
            return null;
        }
        JsonObject content = body.getAsJsonObject("content");
        // Prefer JSON when the spec offers several media types — it is the common case and the
        // one we can synthesise most usefully.
        for (String preferred : List.of("application/json", "application/json; charset=utf-8")) {
            for (String key : content.keySet()) {
                if (key.equalsIgnoreCase(preferred)) {
                    return key;
                }
            }
        }
        return content.keySet().stream().findFirst().orElse(null);
    }

    /**
     * Turns a resolved JSON schema into a document an operator can actually post. Uses
     * {@code example}/{@code default}/{@code enum} when the spec provides them, and otherwise
     * derives a value from the type — including a nested object built from its properties.
     */
    private JsonElement exampleFromSchema(JsonElement schemaEl, Set<String> stack) {
        if (!(schemaEl instanceof JsonObject schema)) {
            return new JsonObject();
        }
        if (schema.has("example") && !schema.get("example").isJsonNull()) {
            return schema.get("example");
        }
        if (schema.has("default") && !schema.get("default").isJsonNull()) {
            return schema.get("default");
        }
        if (schema.has("enum") && schema.get("enum").isJsonArray()
                && !schema.get("enum").getAsJsonArray().isEmpty()) {
            return schema.get("enum").getAsJsonArray().get(0);
        }

        // allOf is how real specs compose a base schema with extras; merge every member's
        // properties so the generated body carries all of them.
        if (schema.has("allOf") && schema.get("allOf").isJsonArray()) {
            JsonObject merged = new JsonObject();
            for (JsonElement member : schema.getAsJsonArray("allOf")) {
                JsonElement child = exampleFromSchema(member, stack);
                if (child.isJsonObject()) {
                    for (Map.Entry<String, JsonElement> e : child.getAsJsonObject().entrySet()) {
                        merged.add(e.getKey(), e.getValue());
                    }
                }
            }
            if (!merged.isEmpty()) {
                return merged;
            }
        }

        String type = str(schema, "type");
        if (schema.has("properties") && schema.get("properties").isJsonObject()) {
            return objectExample(schema.getAsJsonObject("properties"), stack);
        }
        if ("array".equals(type)) {
            if (schema.has("items")) {
                JsonArray arr = new JsonArray();
                arr.add(exampleFromSchema(schema.get("items"), stack));
                return arr;
            }
            return new JsonArray();
        }
        return switch (type) {
            case "string" -> new JsonPrimitive("");
            case "integer" -> new JsonPrimitive(0);
            case "number" -> new JsonPrimitive(0);
            case "boolean" -> new JsonPrimitive(false);
            default -> new JsonObject();
        };
    }

    private JsonElement objectExample(JsonObject properties, Set<String> stack) {
        JsonObject obj = new JsonObject();
        for (Map.Entry<String, JsonElement> prop : properties.entrySet()) {
            // A self-referential schema (Pet contains a Pet) would otherwise recurse until the
            // stack overflowed; the guard makes the cycle terminate with a shallower example.
            String fingerprint = prop.getKey() + "@" + System.identityHashCode(properties);
            if (!stack.add(fingerprint)) {
                continue;
            }
            obj.add(prop.getKey(), exampleFromSchema(prop.getValue(), stack));
            stack.remove(fingerprint);
        }
        return obj;
    }

    private static String urlEncodeFields(JsonElement value) {
        if (!value.isJsonObject()) {
            return value.toString();
        }
        StringBuilder sb = new StringBuilder();
        boolean first = true;
        for (Map.Entry<String, JsonElement> e : value.getAsJsonObject().entrySet()) {
            if (!first) {
                sb.append('&');
            }
            first = false;
            sb.append(urlEncode(e.getKey())).append('=').append(urlEncode(e.getValue().toString()));
        }
        return sb.toString();
    }

    private static boolean isBodyAllowed(String method) {
        return !"GET".equalsIgnoreCase(method) && !"HEAD".equalsIgnoreCase(method);
    }

    /** Applies the operator's chosen credentials to a request's headers. */
    public void applyAuth(Map<String, List<String>> headers, AuthConfig auth) {
        if (auth == null || !auth.isEnabled() || headers == null) {
            return;
        }
        String name = auth.headerName();
        if (name == null || name.isBlank()) {
            name = "Authorization";
        }
        switch (auth.type().trim().toLowerCase(Locale.ROOT)) {
            case "bearer token" -> headers.put(name, List.of("Bearer " + auth.token()));
            case "api key" -> headers.put(name, List.of(auth.token()));
            case "basic auth" -> {
                String user = auth.username() == null ? "" : auth.username();
                String pass = auth.password() == null ? "" : auth.password();
                String credentials = user + ":" + pass;
                String encoded = Base64.getEncoder()
                        .encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
                headers.put(name, List.of("Basic " + encoded));
            }
            case "oauth 2.0" -> headers.put(name, List.of("Bearer " + auth.token()));
            default -> { // "None" and anything unrecognised: leave the request alone
            }
        }
    }

    // ──────────────────────────────── Fuzzing helpers ────────────────────────────────────

    /**
     * Produces one request per supplied endpoint with each parameter carrying a probe payload.
     * The probes are the same markers the scanner's checks hunt for, so an operator can see
     * which parameters reflect or echo before committing to a full scan.
     */
    public List<HttpRequestResponse> generateProbeRequests(ApiSpec spec, AuthConfig auth,
                                                           Iterable<String> payloads) {
        List<HttpRequestResponse> out = new ArrayList<>();
        if (spec == null || payloads == null) {
            return out;
        }
        for (ApiEndpoint endpoint : spec.endpoints()) {
            for (String payload : payloads) {
                HttpRequestResponse base = generateRequest(spec, endpoint, auth);
                String url = injectPayload(base.getUrl(), endpoint, payload);
                base.setUrl(url);
                byte[] body = injectPayloadIntoBody(base.getRequestBody(), payload);
                if (body != null) {
                    base.setRequestBody(body);
                }
                out.add(base);
            }
        }
        return out;
    }

    private static String injectPayload(String url, ApiEndpoint endpoint, String payload) {
        String result = url;
        for (ApiParameter p : endpoint.parameters()) {
            if ("query".equalsIgnoreCase(p.in())) {
                result = replaceOrAppend(result, p.name(), payload);
            } else if ("path".equalsIgnoreCase(p.in())) {
                // The example value substituted earlier is not known here, so replace the
                // template if it survived, otherwise append the parameter as a query entry.
                result = result.replace("{" + p.name() + "}", urlEncode(payload));
            }
        }
        return result;
    }

    private static String replaceOrAppend(String url, String name, String value) {
        String encoded = urlEncode(value);
        String pair = urlEncode(name) + "=" + encoded;
        // Replace every existing occurrence so a parameter is probed, not duplicated.
        String result = url.replaceAll("(?i)([?&]" + java.util.regex.Pattern.quote(urlEncode(name))
                + ")=([^&]*)", "$1=" + java.util.regex.Matcher.quoteReplacement(encoded));
        if (!result.equals(url)) {
            return result;
        }
        return url + (url.contains("?") ? "&" : "?") + pair;
    }

    private static byte[] injectPayloadIntoBody(byte[] body, String payload) {
        if (body == null || body.length == 0) {
            return null;
        }
        String text = new String(body, StandardCharsets.UTF_8);
        // Only rewrite string leaves; structure is preserved so the body stays parseable.
        String injected = text.replace("\"\"", "\"" + payload.replace("\"", "\\\"") + "\"");
        return injected.equals(text) ? null : injected.getBytes(StandardCharsets.UTF_8);
    }

    // ──────────────────────────────── Summary ───────────────────────────────────────────

    public String summarize(ApiSpec spec) {
        StringBuilder sb = new StringBuilder();
        sb.append("API: ").append(spec.title()).append(" v").append(spec.version()).append("\n");
        sb.append("Base URL: ").append(spec.baseUrl()).append("\n");
        sb.append("Endpoints: ").append(spec.endpoints().size()).append("\n\n");

        Map<String, Integer> methodCounts = new LinkedHashMap<>();
        for (ApiEndpoint ep : spec.endpoints()) {
            methodCounts.merge(ep.method(), 1, Integer::sum);
            sb.append(String.format("  %-7s %s  — %s\n", ep.method(), ep.path(), ep.summary()));
        }
        sb.append("\nMethod Distribution: ").append(methodCounts).append("\n");
        return sb.toString();
    }

    // ──────────────────────────────── $ref resolution ────────────────────────────────────

    /**
     * Rewrites every internal {@code #/...} pointer to the object it names. A spec that leaves
     * references dangling produces request bodies full of {@code "$ref": "#/components/..."}
     * strings, which is why this happens before the endpoints are read rather than on demand.
     * Cycles break by leaving the pointer in place; unresolvable pointers are left untouched so
     * the operator can see the spec named something it does not contain.
     */
    JsonObject resolveRefs(JsonObject root) {
        if (root == null) {
            return new JsonObject();
        }
        return resolve(root.deepCopy(), root, new LinkedHashSet<>(), 0).getAsJsonObject();
    }

    private JsonElement resolve(JsonElement el, JsonObject root, Set<String> chain, int depth) {
        if (depth > MAX_REF_DEPTH || el == null || el.isJsonNull() || el.isJsonPrimitive()) {
            return el;
        }
        if (el.isJsonArray()) {
            JsonArray out = new JsonArray();
            for (JsonElement child : el.getAsJsonArray()) {
                out.add(resolve(child, root, chain, depth + 1));
            }
            return out;
        }
        JsonObject obj = el.getAsJsonObject();
        if (!obj.has("$ref")) {
            JsonObject out = new JsonObject();
            for (Map.Entry<String, JsonElement> e : obj.entrySet()) {
                out.add(e.getKey(), resolve(e.getValue(), root, chain, depth + 1));
            }
            return out;
        }

        String ref = obj.get("$ref").getAsString();
        JsonObject target = lookupPointer(root, ref);
        if (target == null || chain.contains(ref)) {
            return obj;
        }
        chain.add(ref);
        JsonElement resolved = resolve(target.deepCopy(), root, chain, depth + 1);
        chain.remove(ref);

        if (obj.size() <= 1) {
            return resolved;
        }
        // OpenAPI 3.1 lets siblings sit beside a $ref and take effect; merge them on.
        JsonObject merged = resolved.isJsonObject() ? resolved.getAsJsonObject() : new JsonObject();
        for (Map.Entry<String, JsonElement> e : obj.entrySet()) {
            if (!"$ref".equals(e.getKey())) {
                merged.add(e.getKey(), e.getValue());
            }
        }
        return merged;
    }

    /** Resolves a JSON pointer of the form {@code #/components/schemas/Pet} against the root. */
    private JsonObject lookupPointer(JsonObject root, String ref) {
        if (ref == null || !ref.startsWith("#")) {
            return null;
        }
        String pointer = ref.substring(1);
        if (pointer.isEmpty()) {
            return root;
        }
        JsonElement current = root;
        for (String rawPart : pointer.split("/")) {
            if (rawPart.isEmpty()) {
                continue;
            }
            if (current == null || !current.isJsonObject()) {
                return null;
            }
            String key = unescapePointer(rawPart);
            current = current.getAsJsonObject().get(key);
        }
        return current != null && current.isJsonObject() ? current.getAsJsonObject() : null;
    }

    private static String unescapePointer(String part) {
        return part.replace("~1", "/").replace("~0", "~");
    }

    // ──────────────────────────────── Shared helpers ─────────────────────────────────────

    private static JsonObject parseRoot(String text) {
        if (text == null) {
            return new JsonObject();
        }
        JsonElement parsed = JsonParser.parseString(text);
        return parsed.isJsonObject() ? parsed.getAsJsonObject() : new JsonObject();
    }

    private static boolean looksLikeJson(String content) {
        for (int i = 0; i < content.length(); i++) {
            char ch = content.charAt(i);
            if (ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r') {
                continue;
            }
            return ch == '{' || ch == '[';
        }
        return false;
    }

    private static ApiSpec emptySpec() {
        return new ApiSpec("", "", "", List.of(), Map.of());
    }

    private static String str(JsonObject obj, String key) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
            return "";
        }
        JsonElement el = obj.get(key);
        return el.isJsonPrimitive() ? el.getAsString() : el.toString();
    }

    private static Map<String, Object> flatten(JsonObject obj) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (obj == null) {
            return out;
        }
        for (Map.Entry<String, JsonElement> e : obj.entrySet()) {
            out.put(e.getKey(), gsonSafe(e.getValue()));
        }
        return out;
    }

    private static Object gsonSafe(JsonElement el) {
        if (el == null || el.isJsonNull()) {
            return null;
        }
        if (el.isJsonPrimitive()) {
            JsonPrimitive p = el.getAsJsonPrimitive();
            if (p.isBoolean()) {
                return p.getAsBoolean();
            }
            if (p.isNumber()) {
                return p.getAsNumber();
            }
            return p.getAsString();
        }
        if (el.isJsonArray()) {
            List<Object> list = new ArrayList<>();
            for (JsonElement c : el.getAsJsonArray()) {
                list.add(gsonSafe(c));
            }
            return list;
        }
        Map<String, Object> map = new LinkedHashMap<>();
        for (Map.Entry<String, JsonElement> e : el.getAsJsonObject().entrySet()) {
            map.put(e.getKey(), gsonSafe(e.getValue()));
        }
        return map;
    }

    private static String joinUrl(String base, String path) {
        if (base.isEmpty()) {
            return path;
        }
        if (path.isEmpty()) {
            return base;
        }
        if (base.endsWith("/") && path.startsWith("/")) {
            return base + path.substring(1);
        }
        if (!base.endsWith("/") && !path.startsWith("/")) {
            return base + "/" + path;
        }
        return base + path;
    }

    private static String appendQuery(String url, String name, String value) {
        if (value.isEmpty()) {
            return url;
        }
        return url + (url.contains("?") ? "&" : "?") + urlEncode(name) + "=" + urlEncode(value);
    }

    private static String exampleForType(String type, String name) {
        if (name != null) {
            String lower = name.toLowerCase(Locale.ROOT);
            if (lower.contains("id") || lower.contains("uuid")) {
                return "1";
            }
            if (lower.contains("email")) {
                return "user@example.com";
            }
            if (lower.contains("url") || lower.contains("uri")) {
                return "https://example.com";
            }
        }
        if (type == null) {
            return "";
        }
        return switch (type.toLowerCase(Locale.ROOT)) {
            case "integer", "number", "long", "int", "float", "double" -> "1";
            case "boolean" -> "true";
            case "array" -> "";
            default -> "string";
        };
    }

    /** A JSON example arrives quoted; strip the quotes so it goes on the wire as data. */
    private static String unquoteJson(String value) {
        if (value == null || value.length() < 2) {
            return value;
        }
        if ((value.startsWith("\"") && value.endsWith("\""))) {
            try {
                return JsonParser.parseString(value).getAsString();
            } catch (JsonSyntaxException e) {
                return value.substring(1, value.length() - 1);
            }
        }
        return value;
    }

    private static String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }
}

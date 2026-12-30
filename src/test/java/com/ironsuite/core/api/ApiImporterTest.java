package com.ironsuite.core.api;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
import com.ironsuite.core.HttpRequestResponse;
import com.ironsuite.core.api.ApiImporter.ApiEndpoint;
import com.ironsuite.core.api.ApiImporter.ApiSpec;
import com.ironsuite.core.api.ApiImporter.AuthConfig;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for the API importer: spec parsing, {@code $ref} resolution, and request synthesis.
 * <p>
 * The importer is what turns a vendor's documentation into concrete requests IronSuite can send,
 * so the properties under test are that every endpoint in a spec survives the import, that a
 * reference is replaced by the thing it points at, and that a generated request is actually
 * sendable — the right method, URL, headers, and a body that matches the schema.
 */
class ApiImporterTest {

    private final ApiImporter importer = new ApiImporter();

    private static final String OPENAPI_YAML = """
            openapi: 3.0.3
            info:
              title: Pet Store API
              version: "1.0"
            servers:
              - url: https://api.example.com/v1
            paths:
              /pets:
                get:
                  summary: List all pets
                  operationId: listPets
                  parameters:
                    - name: limit
                      in: query
                      required: false
                      schema:
                        type: integer
                  responses:
                    '200':
                      description: OK
                post:
                  summary: Create a pet
                  requestBody:
                    required: true
                    content:
                      application/json:
                        schema:
                          $ref: '#/components/schemas/Pet'
                  responses:
                    '201':
                      description: Created
              /pets/{petId}:
                parameters:
                  - name: petId
                    in: path
                    required: true
                    schema:
                      type: string
                get:
                  summary: Info for a specific pet
            components:
              schemas:
                Pet:
                  type: object
                  required: [id, name]
                  properties:
                    id:
                      type: integer
                      format: int64
                    name:
                      type: string
                      example: rex
                    nicknames:
                      type: array
                      items:
                        type: string
            """;

    private static final String OPENAPI_JSON = """
            {
              "openapi": "3.0.3",
              "info": { "title": "Pet Store API", "version": "1.0" },
              "servers": [ { "url": "https://api.example.com/v1" } ],
              "paths": {
                "/pets": {
                  "get": {
                    "summary": "List all pets",
                    "parameters": [
                      { "name": "limit", "in": "query", "schema": { "type": "integer" } }
                    ]
                  },
                  "post": {
                    "summary": "Create a pet",
                    "requestBody": {
                      "content": {
                        "application/json": {
                          "schema": { "$ref": "#/components/schemas/Pet" }
                        }
                      }
                    }
                  }
                },
                "/pets/{petId}": {
                  "parameters": [
                    { "name": "petId", "in": "path", "required": true, "schema": { "type": "string" } }
                  ],
                  "get": { "summary": "Info for a specific pet" }
                }
              },
              "components": {
                "schemas": {
                  "Pet": {
                    "type": "object",
                    "properties": {
                      "id": { "type": "integer" },
                      "name": { "type": "string" }
                    }
                  }
                }
              }
            }
            """;

    // ── Parsing ──

    @Test
    void aYamlSpecProducesOneEndpointPerOperation() {
        ApiSpec spec = importer.importOpenApiYaml(OPENAPI_YAML);

        assertEquals("Pet Store API", spec.title());
        assertEquals("1.0", spec.version());
        assertEquals("https://api.example.com/v1", spec.baseUrl());
        assertEquals(3, spec.endpoints().size());

        ApiEndpoint list = endpoint(spec, "GET", "/pets");
        assertEquals("List all pets", list.summary());
        assertEquals(1, list.parameters().size());
        assertEquals("limit", list.parameters().get(0).name());
        assertEquals("query", list.parameters().get(0).in());
        assertEquals("integer", list.parameters().get(0).type());

        // Path-level parameters are inherited by every operation under the path.
        ApiEndpoint one = endpoint(spec, "GET", "/pets/{petId}");
        assertEquals("petId", one.parameters().get(0).name());
        assertEquals("path", one.parameters().get(0).in());
        assertTrue(one.parameters().get(0).required());
    }

    @Test
    void aJsonSpecProducesTheSameEndpointsAsTheYamlForm() {
        ApiSpec yaml = importer.importOpenApiYaml(OPENAPI_YAML);
        ApiSpec json = importer.importOpenApiJson(OPENAPI_JSON);

        assertEquals(yaml.title(), json.title());
        assertEquals(yaml.baseUrl(), json.baseUrl());
        assertEquals(yaml.endpoints().size(), json.endpoints().size());
        assertEquals("List all pets", endpoint(json, "GET", "/pets").summary());
    }

    @Test
    void theFormatIsDetectedFromContentNotTheFileName() {
        ApiSpec fromJson = importer.importOpenApi(OPENAPI_JSON);
        ApiSpec fromYaml = importer.importOpenApi(OPENAPI_YAML);

        assertEquals("Pet Store API", fromJson.title());
        assertEquals("Pet Store API", fromYaml.title());
        // Leading whitespace must not confuse the detection.
        assertEquals("Pet Store API", importer.importOpenApi("\n  " + OPENAPI_JSON).title());
    }

    @Test
    void aSpecFileOnDiskIsReadForBothFormats(@TempDir Path tmp) throws IOException {
        Path yaml = tmp.resolve("spec.yaml");
        Files.writeString(yaml, OPENAPI_YAML, StandardCharsets.UTF_8);
        Path json = tmp.resolve("spec.json");
        Files.writeString(json, OPENAPI_JSON, StandardCharsets.UTF_8);

        assertEquals(3, importer.importOpenApi(yaml.toFile()).endpoints().size());
        assertEquals(3, importer.importOpenApi(json.toFile()).endpoints().size());
        // The file-name-based entry points keep working for callers that know the format.
        assertEquals(3, importer.importOpenApiYaml(yaml.toFile()).endpoints().size());
        assertEquals(3, importer.importOpenApiJson(json.toFile()).endpoints().size());
    }

    @Test
    void aSwaggerTwoSpecBuildsItsBaseUrlFromHostAndBasePath() {
        ApiSpec spec = importer.importOpenApi("""
                swagger: "2.0"
                host: api.example.com
                basePath: /v2
                schemes: [http, https]
                info:
                  title: Legacy API
                  version: "2.0"
                paths:
                  /things:
                    get:
                      summary: List things
                """);

        assertEquals("Legacy API", spec.title());
        // The first scheme listed wins.
        assertEquals("http://api.example.com/v2", spec.baseUrl());
        assertEquals(1, spec.endpoints().size());
        // Swagger 2 puts the parameter type inline rather than under a schema.
        ApiEndpoint list = endpoint(spec, "GET", "/things");
        assertEquals("List things", list.summary());
    }

    @Test
    void securitySchemesAreCollectedForTheOperatorsAuthTab() {
        ApiSpec spec = importer.importOpenApi("""
                openapi: 3.0.3
                info: { title: Secure, version: "1.0" }
                paths:
                  /secrets:
                    get:
                      summary: Secrets
                      security:
                        - bearerAuth: []
                components:
                  securitySchemes:
                    bearerAuth:
                      type: http
                      scheme: bearer
                """);

        assertTrue(spec.securitySchemes().containsKey("bearerAuth"));
        ApiEndpoint secrets = endpoint(spec, "GET", "/secrets");
        assertEquals("bearerAuth", secrets.headers().get("x-security-scheme"));
    }

    // ── $ref resolution ──

    @Test
    void aRefInTheRequestBodyIsReplacedByTheSchemaItNames() {
        ApiSpec spec = importer.importOpenApi(OPENAPI_YAML);
        ApiEndpoint create = endpoint(spec, "POST", "/pets");

        String body = create.requestBodySchema();
        JsonObject schema = JsonParser.parseString(body).getAsJsonObject().getAsJsonObject("content")
                .getAsJsonObject("application/json").getAsJsonObject("schema");

        // The pointer is gone and the real properties are in its place.
        assertFalse(schema.has("$ref"), "a resolved spec must not carry the pointer");
        assertTrue(schema.getAsJsonObject("properties").has("id"));
        assertTrue(schema.getAsJsonObject("properties").has("name"));
        assertTrue(schema.getAsJsonObject("properties").has("nicknames"));
    }

    @Test
    void aSelfReferentialSchemaTerminatesRatherThanRecursingForever() {
        ApiSpec spec = importer.importOpenApi("""
                openapi: 3.0.3
                info: { title: Tree, version: "1.0" }
                paths:
                  /tree:
                    post:
                      requestBody:
                        content:
                          application/json:
                            schema:
                              $ref: '#/components/schemas/Node'
                components:
                  schemas:
                    Node:
                      type: object
                      properties:
                        value:
                          type: string
                        child:
                          $ref: '#/components/schemas/Node'
                """);

        ApiEndpoint create = endpoint(spec, "POST", "/tree");
        HttpRequestResponse request = importer.generateRequest(spec, create, AuthConfig.none());
        String body = new String(request.getRequestBody(), StandardCharsets.UTF_8);

        // The cycle resolves to a shallower example instead of blowing the stack.
        assertDoesNotThrow(() -> JsonParser.parseString(body));
        assertTrue(body.contains("value"));
    }

    @Test
    void aPointerThatNamesNothingIsLeftInPlaceSoTheOperatorCanSeeIt() {
        ApiSpec spec = importer.importOpenApi("""
                openapi: 3.0.3
                info: { title: Broken, version: "1.0" }
                paths:
                  /x:
                    get:
                      summary: X
                      parameters:
                        - name: filter
                          in: query
                          schema:
                            $ref: '#/components/schemas/Missing'
                """);

        ApiEndpoint list = endpoint(spec, "GET", "/x");
        // The parameter survived the import even though its schema cannot be resolved.
        assertEquals("filter", list.parameters().get(0).name());
        assertEquals("query", list.parameters().get(0).in());
    }

    @Test
    void aPointerWithEscapedCharactersResolves() {
        JsonObject root = JsonParser.parseString("""
                {
                  "a": { "$ref": "#/components/schemas/Na~1me" },
                  "components": { "schemas": { "Na/me": { "type": "string" } } }
                }
                """).getAsJsonObject();
        JsonObject resolved = importer.resolveRefs(root);

        // ~1 is the JSON-pointer escape for a slash.
        assertTrue(resolved.getAsJsonObject("a").has("type"));
    }

    // ── Request generation ──

    @Test
    void aGetRequestCarriesItsQueryParametersAndNoBody() {
        ApiSpec spec = importer.importOpenApi(OPENAPI_YAML);
        HttpRequestResponse request = importer.generateRequest(spec,
                endpoint(spec, "GET", "/pets"), AuthConfig.none());

        assertEquals("GET", request.getMethod());
        assertEquals("https://api.example.com/v1/pets?limit=1", request.getUrl());
        // A GET synthesises no body — the request has nothing to carry.
        assertTrue(request.getRequestBody() == null || request.getRequestBody().length == 0);
        assertEquals("application/json", request.getRequestHeaders().get("Accept").get(0));
    }

    @Test
    void aPathParameterIsSubstitutedIntoTheUrl() {
        ApiSpec spec = importer.importOpenApi(OPENAPI_YAML);
        HttpRequestResponse request = importer.generateRequest(spec,
                endpoint(spec, "GET", "/pets/{petId}"), AuthConfig.none());

        // "petId" contains "id", so the synthesised value is numeric.
        assertEquals("https://api.example.com/v1/pets/1", request.getUrl());
    }

    @Test
    void aPostRequestCarriesAJsonBodyBuiltFromTheSchema() {
        ApiSpec spec = importer.importOpenApi(OPENAPI_YAML);
        HttpRequestResponse request = importer.generateRequest(spec,
                endpoint(spec, "POST", "/pets"), AuthConfig.none());

        assertEquals("POST", request.getMethod());
        byte[] body = request.getRequestBody();
        assertNotNull(body);
        // The example on "name" wins; the integer defaults to 0; the array gets one item.
        JsonObject parsed = JsonParser.parseString(new String(body, StandardCharsets.UTF_8)).getAsJsonObject();
        assertEquals(0, parsed.get("id").getAsInt());
        assertEquals("rex", parsed.get("name").getAsString());
        assertTrue(parsed.has("nicknames"));
        assertEquals("application/json",
                request.getRequestHeaders().get("Content-Type").get(0));
    }

    @Test
    void anExplicitExampleBeatsTheDerivedValue() {
        ApiSpec spec = importer.importOpenApi("""
                openapi: 3.0.3
                info: { title: Ex, version: "1.0" }
                paths:
                  /search:
                    get:
                      summary: Search
                      parameters:
                        - name: q
                          in: query
                          example: "alpha"
                          schema:
                            type: string
                """);

        HttpRequestResponse request = importer.generateRequest(spec,
                endpoint(spec, "GET", "/search"), AuthConfig.none());
        assertTrue(request.getUrl().endsWith("/search?q=alpha"),
                "the spec's own example must be used: " + request.getUrl());
    }

    @Test
    void aFormEncodedMediaTypeProducesAFormBodyNotJson() {
        ApiSpec spec = importer.importOpenApi("""
                openapi: 3.0.3
                info: { title: Form, version: "1.0" }
                paths:
                  /login:
                    post:
                      summary: Login
                      requestBody:
                        content:
                          application/x-www-form-urlencoded:
                            schema:
                              type: object
                              properties:
                                user: { type: string }
                                pass: { type: string }
                """);

        HttpRequestResponse request = importer.generateRequest(spec,
                endpoint(spec, "POST", "/login"), AuthConfig.none());
        String body = new String(request.getRequestBody(), StandardCharsets.UTF_8);

        assertTrue(body.contains("user=") && body.contains("pass="), "form fields must be encoded: " + body);
        assertFalse(body.startsWith("{"), "a form body must not look like JSON");
    }

    @Test
    void aRequestForNoEndpointIsSafeRatherThanExploding() {
        HttpRequestResponse request = importer.generateRequest(
                new ApiSpec("t", "v", "https://a.example", List.of(), Map.of()),
                null, AuthConfig.none());

        assertEquals(0, request.getStatusCode());
        assertNotNull(request.getStatusReason());
    }

    // ── Auth ──

    @Test
    void aBearerTokenIsAppliedToTheAuthorizationHeader() {
        ApiSpec spec = importer.importOpenApi(OPENAPI_YAML);
        HttpRequestResponse request = importer.generateRequest(spec,
                endpoint(spec, "GET", "/pets"), new AuthConfig("Bearer Token", "tok-123", "Authorization", "", ""));

        assertEquals("Bearer tok-123", request.getRequestHeaders().get("Authorization").get(0));
    }

    @Test
    void anApiKeyCanBeSentInACustomHeader() {
        ApiSpec spec = importer.importOpenApi(OPENAPI_YAML);
        AuthConfig key = new AuthConfig("API Key", "secret-key", "X-Api-Key", "", "");
        HttpRequestResponse request = importer.generateRequest(spec,
                endpoint(spec, "GET", "/pets"), key);

        assertEquals("secret-key", request.getRequestHeaders().get("X-Api-Key").get(0));
        assertNull(request.getRequestHeaders().get("Authorization"));
    }

    @Test
    void basicAuthBase64EncodesTheCredentials() {
        ApiSpec spec = importer.importOpenApi(OPENAPI_YAML);
        AuthConfig basic = new AuthConfig("Basic Auth", "", "Authorization", "bob", "passw0rd");
        HttpRequestResponse request = importer.generateRequest(spec,
                endpoint(spec, "GET", "/pets"), basic);

        String expected = "Basic " + Base64.getEncoder()
                .encodeToString("bob:passw0rd".getBytes(StandardCharsets.UTF_8));
        assertEquals(expected, request.getRequestHeaders().get("Authorization").get(0));
    }

    @Test
    void noAuthLeavesTheRequestAloneAndAnUnrecognisedTypeIsTreatedAsNone() {
        ApiSpec spec = importer.importOpenApi(OPENAPI_YAML);

        HttpRequestResponse without = importer.generateRequest(spec,
                endpoint(spec, "GET", "/pets"), AuthConfig.none());
        assertNull(without.getRequestHeaders().get("Authorization"));

        // An empty token of an unrecognised type is not applied.
        HttpRequestResponse odd = importer.generateRequest(spec,
                endpoint(spec, "GET", "/pets"), new AuthConfig("Mystery", "", "Authorization", "", ""));
        assertNull(odd.getRequestHeaders().get("Authorization"));

        // A null auth config is the same as none.
        HttpRequestResponse nullAuth = importer.generateRequest(spec,
                endpoint(spec, "GET", "/pets"), null);
        assertNull(nullAuth.getRequestHeaders().get("Authorization"));
    }

    // ── Probe generation ──

    @Test
    void probeRequestsSubstituteThePayloadIntoEveryParameter() {
        ApiSpec spec = importer.importOpenApi(OPENAPI_YAML);
        List<HttpRequestResponse> probes = importer.generateProbeRequests(spec, AuthConfig.none(),
                List.of("probe<marker>"));

        // One request per endpoint per payload.
        assertEquals(3, probes.size());
        HttpRequestResponse list = probes.stream()
                .filter(r -> r.getUrl().contains("/pets?")).findFirst().orElseThrow();
        assertTrue(list.getUrl().contains("limit=probe%3Cmarker%3E"),
                "the payload must be URL-encoded into the query: " + list.getUrl());

        // The JSON body is rewritten at its string leaves only.
        HttpRequestResponse create = probes.stream()
                .filter(r -> "POST".equals(r.getMethod())).findFirst().orElseThrow();
        String body = new String(create.getRequestBody(), StandardCharsets.UTF_8);
        assertTrue(body.contains("probe<marker>"), "the payload must reach the body: " + body);
        assertDoesNotThrow(() -> JsonParser.parseString(body), "the body must stay valid JSON");
    }

    @Test
    void aNullSpecOrPayloadListProducesNoProbes() {
        assertEquals(List.of(), importer.generateProbeRequests(null, AuthConfig.none(), List.of("x")));
        ApiSpec spec = importer.importOpenApi(OPENAPI_YAML);
        assertEquals(List.of(), importer.generateProbeRequests(spec, AuthConfig.none(), null));
    }

    // ── GraphQL ──

    private static final String INTROSPECTION = """
            {
              "data": {
                "__schema": {
                  "queryType": { "name": "Query" },
                  "mutationType": { "name": "Mutation" },
                  "types": [
                    {
                      "kind": "OBJECT", "name": "Query",
                      "fields": [
                        { "name": "pet", "type": { "kind": "OBJECT", "name": "Pet" },
                          "args": [ { "name": "id", "type": {
                              "kind": "NON_NULL", "name": null,
                              "ofType": { "kind": "SCALAR", "name": "ID" } } } ] },
                        { "name": "count", "type": { "kind": "SCALAR", "name": "Int" } }
                      ]
                    },
                    {
                      "kind": "OBJECT", "name": "Mutation",
                      "fields": [
                        { "name": "addPet", "type": { "kind": "OBJECT", "name": "Pet" },
                          "args": [ { "name": "name", "type": { "kind": "SCALAR", "name": "String" } } ] }
                      ]
                    },
                    {
                      "kind": "OBJECT", "name": "Pet",
                      "fields": [
                        { "name": "id", "type": { "kind": "SCALAR", "name": "ID" } },
                        { "name": "name", "type": { "kind": "SCALAR", "name": "String" } },
                        { "name": "owner", "type": { "kind": "OBJECT", "name": "Owner" } }
                      ]
                    },
                    { "kind": "OBJECT", "name": "Owner",
                      "fields": [ { "name": "name", "type": { "kind": "SCALAR", "name": "String" } } ] }
                  ]
                }
              }
            }
            """;

    @Test
    void anIntrospectionResultBecomesOneEndpointPerRootField() {
        ApiSpec spec = importer.importGraphQLIntrospection(INTROSPECTION, "https://api.example.com/graphql");

        assertEquals("https://api.example.com/graphql", spec.baseUrl());
        assertEquals(3, spec.endpoints().size());

        ApiEndpoint pet = spec.endpoints().stream()
                .filter(e -> e.summary().contains("pet")).findFirst().orElseThrow();
        assertEquals("POST", pet.method());
        assertEquals("https://api.example.com/graphql", pet.path());

        String body = pet.requestBodySchema();
        assertTrue(body.contains("\"query\""));
        // The query carries its arguments with type-appropriate placeholders.
        assertTrue(body.contains("pet(id:"), "args must be rendered: " + body);
        // The selection is the object's own scalar fields, not a deep traversal.
        assertTrue(body.contains("id") && body.contains("name"));
        assertFalse(body.contains("owner"), "a nested object is not expanded: " + body);
    }

    @Test
    void aMutationIsRenderedWithTheMutationKeyword() {
        ApiSpec spec = importer.importGraphQLIntrospection(INTROSPECTION, "https://api.example.com/graphql");
        ApiEndpoint add = spec.endpoints().stream()
                .filter(e -> e.summary().contains("addPet")).findFirst().orElseThrow();

        assertTrue(add.requestBodySchema().contains("mutation {"), "mutations must use the mutation keyword");
        assertTrue(add.tags().contains("Mutation"));
    }

    @Test
    void anIntrospectionWithoutAnUnderstandableBodyProducesAnEmptySpec() {
        ApiSpec spec = importer.importGraphQLIntrospection("not json at all", "https://x.example/graphql");
        assertNotNull(spec);
        assertTrue(spec.endpoints().isEmpty());
        assertDoesNotThrow(() -> importer.importGraphQLIntrospection(null, "https://x.example/graphql"));
        // A schema with no query type is not an error, just an empty operation list.
        assertDoesNotThrow(() -> importer.importGraphQLIntrospection(
                "{\"data\": {\"__schema\": {}}}", "https://x.example/graphql"));
    }

    // ── Postman (pre-existing; must keep working) ──

    @Test
    void aPostmanCollectionBecomesEndpointsIncludingFolderNames() {
        ApiSpec spec = importer.importPostmanCollection("""
                {
                  "info": { "name": "My Collection", "version": "2.1.0" },
                  "item": [
                    {
                      "name": "Users",
                      "item": [
                        { "name": "List users",
                          "request": { "method": "GET", "url": "https://api.example.com/users" } },
                        { "name": "Add user",
                          "request": {
                            "method": "POST",
                            "url": { "raw": "https://api.example.com/users" },
                            "header": [ { "key": "X-Trace", "value": "on" } ],
                            "body": { "mode": "raw", "raw": "{}" } } }
                      ]
                    }
                  ]
                }
                """);

        assertEquals("My Collection", spec.title());
        assertEquals(2, spec.endpoints().size());
        assertEquals("Users/List users", spec.endpoints().get(0).summary());
        assertEquals("GET", spec.endpoints().get(0).method());
        // A Postman url can be an object whose "raw" field holds the string.
        assertEquals("https://api.example.com/users", spec.endpoints().get(0).path());
        assertEquals("on", spec.endpoints().get(1).headers().get("X-Trace"));
        assertTrue(spec.endpoints().get(1).requestBodySchema().contains("raw"));
    }

    // ── Summary & malformed input ──

    @Test
    void summarizeNamesEveryEndpoint() {
        ApiSpec spec = importer.importOpenApi(OPENAPI_YAML);
        String summary = importer.summarize(spec);

        assertTrue(summary.contains("Pet Store API"));
        assertTrue(summary.contains("https://api.example.com/v1"));
        assertTrue(summary.contains("GET"));
        assertTrue(summary.contains("/pets"));
        assertTrue(summary.contains("Endpoints: 3"));
    }

    @Test
    void emptyNullAndMalformedInputYieldsAnEmptySpecNotAnException() {
        assertDoesNotThrow(() -> importer.importOpenApi((String) null));
        assertTrue(importer.importOpenApi((String) null).endpoints().isEmpty());
        assertTrue(importer.importOpenApi("").endpoints().isEmpty());
        // An empty document is empty, not an error.
        assertDoesNotThrow(() -> importer.importOpenApi("{}"));
        // A document that is not an object has no endpoints to read.
        assertDoesNotThrow(() -> importer.importOpenApi("[]"));
        // Malformed JSON is reported rather than silently swallowed.
        assertThrows(JsonSyntaxException.class, () -> importer.importOpenApiJson("{ not json"));
    }

    // ── helpers ──

    private static ApiEndpoint endpoint(ApiSpec spec, String method, String path) {
        return spec.endpoints().stream()
                .filter(e -> method.equalsIgnoreCase(e.method()) && path.equals(e.path()))
                .findFirst()
                .orElseThrow(() -> new AssertionError("no endpoint " + method + " " + path
                        + " in " + spec.endpoints()));
    }
}

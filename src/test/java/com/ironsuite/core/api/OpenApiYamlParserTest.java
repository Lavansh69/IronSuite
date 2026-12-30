package com.ironsuite.core.api;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParseException;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Tests for the hand-written OpenAPI-subset YAML parser.
 * <p>
 * SnakeYAML and jackson-dataformat-yaml are not resolvable from the offline repository, so the
 * importer depends on this in-tree parser instead. The properties under test are the subset of YAML
 * that real OpenAPI and Swagger documents actually use, plus the malformed-input cases that a
 * hand-rolled parser most often gets wrong.
 */
class OpenApiYamlParserTest {

    // A compact but representative OpenAPI 3 document covering every construct the importer reads.
    private static final String PETSTORE = """
            openapi: 3.0.3
            info:
              title: Pet Store API
              version: "1.0"
              description: |
                A sample API.
                Wrapped onto several lines.
              license:
                name: MIT
                url: https://opensource.example/licenses/MIT
            servers:
              - url: https://api.example.com/v1
                description: Production
              - url: https://staging.example.com/v1
            tags:
              - name: pets
                description: Everything about pets
              - name: store
            paths:
              /pets:
                get:
                  summary: List all pets
                  operationId: listPets
                  deprecated: false
                  tags:
                    - pets
                    - animals
                  parameters:
                    - name: limit
                      in: query
                      required: false
                      schema:
                        type: integer
                        minimum: 1
                    - name: Accept-Encoding
                      in: header
                      schema:
                        type: string
                  responses:
                    '200':
                      description: OK
                      content:
                        application/json:
                          schema:
                            type: array
                            items:
                              $ref: '#/components/schemas/Pet'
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
                  responses:
                    '200':
                      description: A pet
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
                Error:
                  type: object
                  properties:
                    code:
                      type: integer
                    message:
                      type: string
            """;

    @Test
    void parsesEveryLevelOfAnOpenApiDocument() {
        JsonObject root = OpenApiYamlParser.parse(PETSTORE);

        assertEquals("3.0.3", root.get("openapi").getAsString());
        assertEquals("Pet Store API", root.getAsJsonObject("info").get("title").getAsString());
        // A quoted scalar keeps its quotes out of the value.
        assertEquals("1.0", root.getAsJsonObject("info").get("version").getAsString());
        // The license url contains a colon, which must not be mistaken for a key/value split.
        assertEquals("https://opensource.example/licenses/MIT",
                root.getAsJsonObject("info").getAsJsonObject("license").get("url").getAsString());
    }

    @Test
    void parsesSequenceOfMappingsWhichIsTheCommonShapeInRealSpecs() {
        JsonObject root = OpenApiYamlParser.parse(PETSTORE);

        assertEquals(2, root.getAsJsonArray("servers").size());
        JsonObject server = root.getAsJsonArray("servers").get(0).getAsJsonObject();
        assertEquals("https://api.example.com/v1", server.get("url").getAsString());
        assertEquals("Production", server.get("description").getAsString());
        assertEquals("https://staging.example.com/v1",
                root.getAsJsonArray("servers").get(1).getAsJsonObject().get("url").getAsString());
    }

    @Test
    void parsesPathsOperationsAndNestedSchemas() {
        JsonObject root = OpenApiYamlParser.parse(PETSTORE);
        JsonObject paths = root.getAsJsonObject("paths");

        assertTrue(paths.has("/pets"));
        assertTrue(paths.has("/pets/{petId}"));

        JsonObject listPets = paths.getAsJsonObject("/pets").getAsJsonObject("get");
        assertEquals("List all pets", listPets.get("summary").getAsString());
        assertEquals(2, listPets.getAsJsonArray("tags").size());
        assertEquals("pets", listPets.getAsJsonArray("tags").get(0).getAsString());

        JsonObject limit = listPets.getAsJsonArray("parameters").get(0).getAsJsonObject();
        assertEquals("limit", limit.get("name").getAsString());
        assertEquals("query", limit.get("in").getAsString());
        assertEquals("integer", limit.getAsJsonObject("schema").get("type").getAsString());

        // An operation-level parameter in the header position reaches the importer too.
        JsonObject accept = listPets.getAsJsonArray("parameters").get(1).getAsJsonObject();
        assertEquals("Accept-Encoding", accept.get("name").getAsString());
    }

    @Test
    void parsesComponentsAndFlowStyleSequences() {
        JsonObject root = OpenApiYamlParser.parse(PETSTORE);
        JsonObject pet = root.getAsJsonObject("components").getAsJsonObject("schemas").getAsJsonObject("Pet");

        assertEquals("object", pet.get("type").getAsString());
        // Flow style: "required: [id, name]" must become a real array, not a string.
        assertTrue(pet.getAsJsonArray("required").isJsonArray());
        assertEquals(2, pet.getAsJsonArray("required").size());
        assertEquals("id", pet.getAsJsonArray("required").get(0).getAsString());
        assertEquals("rex", pet.getAsJsonObject("properties").getAsJsonObject("name").get("example").getAsString());
    }

    @Test
    void aNumericStatusCodeKeyIsAStringNotAnumber() {
        JsonObject root = OpenApiYamlParser.parse(PETSTORE);
        JsonObject responses = root.getAsJsonObject("paths").getAsJsonObject("/pets")
                .getAsJsonObject("get").getAsJsonObject("responses");

        // YAML lets '200' be an unquoted bare scalar; the key must stay the literal string "200".
        assertTrue(responses.has("200"));
        assertEquals("OK", responses.getAsJsonObject("200").get("description").getAsString());
    }

    @Test
    void aBlockScalarKeepsItsInteriorLines() {
        JsonObject root = OpenApiYamlParser.parse(PETSTORE);
        String description = root.getAsJsonObject("info").get("description").getAsString();

        assertTrue(description.contains("A sample API."));
        assertTrue(description.contains("Wrapped onto several lines."),
                "a literal block scalar must preserve every line");
    }

    @Test
    void aRefStringSurvivesParsingSoTheImporterCanResolveIt() {
        JsonObject root = OpenApiYamlParser.parse(PETSTORE);
        JsonObject schema = root.getAsJsonObject("paths").getAsJsonObject("/pets").getAsJsonObject("post")
                .getAsJsonObject("requestBody").getAsJsonObject("content")
                .getAsJsonObject("application/json").getAsJsonObject("schema");

        assertEquals("#/components/schemas/Pet", schema.get("$ref").getAsString());
    }

    @Test
    void commentsAreStrippedButHashesInsideQuotesAreNot() {
        JsonObject root = OpenApiYamlParser.parse("""
                title: API # the trailing comment goes away
                description: 'a # inside quotes stays'
                url: https://x.example/a#b
                nested:
                  key: value # comment
                """);

        assertEquals("API", root.get("title").getAsString());
        assertEquals("a # inside quotes stays", root.get("description").getAsString());
        // A # immediately after a non-space character is part of the scalar, not a comment.
        assertEquals("https://x.example/a#b", root.get("url").getAsString());
        assertEquals("value", root.getAsJsonObject("nested").get("key").getAsString());
    }

    @Test
    void emptyAndBlankDocumentsProduceAnEmptyObjectNotAnException() {
        assertDoesNotThrow(() -> OpenApiYamlParser.parse(""));
        assertTrue(OpenApiYamlParser.parse("").isEmpty());
        assertTrue(OpenApiYamlParser.parse("   \n\n  \n").isEmpty());
        // A document of only markers and comments is empty for parsing purposes.
        assertTrue(OpenApiYamlParser.parse("---\n# just a comment\n...\n").isEmpty());
    }

    @Test
    void aNullInputIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> OpenApiYamlParser.parse(null));
    }

    @Test
    void tabsUsedForIndentationAreRejected() {
        JsonParseException ex = assertThrows(JsonParseException.class,
                () -> OpenApiYamlParser.parse("ok: true\n\tbad: yes\n"));
        assertTrue(ex.getMessage().contains("tab"), "message should name the cause: " + ex.getMessage());
    }

    @Test
    void aTrailingColonReadsAsAnEmptyScalarAndAScalarRootReadsAsEmpty() {
        JsonObject withEmpty = OpenApiYamlParser.parse("a:\nb: 1\n");
        assertTrue(withEmpty.has("a"));
        // An empty value is an empty string, not a JsonNull: consumers that call getAsString()
        // on it must not blow up on a spec with a blank field.
        assertTrue(withEmpty.get("a").isJsonPrimitive());
        assertEquals("", withEmpty.get("a").getAsString());
        assertEquals(1, withEmpty.get("b").getAsInt());

        // A document whose root is not a mapping has no keys the importer can read.
        assertTrue(OpenApiYamlParser.parse("- just\n- a\n- list\n").isEmpty());
    }

    @Test
    void aUtf8BomIsStrippedBeforeParsing() {
        JsonObject root = OpenApiYamlParser.parse("﻿openapi: 3.0.3\n");
        assertEquals("3.0.3", root.get("openapi").getAsString());
    }

    @Test
    void quotedAndTypedScalarsAreDecodedToTheirJsonType() {
        JsonObject root = OpenApiYamlParser.parse("""
                count: 42
                ratio: 1.5
                flag: true
                off: false
                nothing: null
                literal: 'a: b'
                doubled: "line\\nbreak"
                spaced:   so much whitespace
                """);

        assertEquals(42, root.get("count").getAsInt());
        assertEquals(1.5, root.get("ratio").getAsDouble());
        assertTrue(root.get("flag").getAsBoolean());
        assertFalse(root.get("off").getAsBoolean());
        assertTrue(root.get("nothing").isJsonNull());
        assertEquals("a: b", root.get("literal").getAsString());
        assertEquals("line\nbreak", root.get("doubled").getAsString());
        assertEquals("so much whitespace", root.get("spaced").getAsString());
    }

    @Test
    void nestedFlowCollectionsBecomeObjectsAndArrays() {
        JsonObject root = OpenApiYamlParser.parse("""
                matrix: [[1, 2], [3, 4]]
                inline: {a: 1, b: {c: 2}}
                mixed: [{name: one, n: 1}, {name: two}]
                """);

        JsonElement matrix = root.get("matrix");
        assertTrue(matrix.isJsonArray());
        assertEquals(2, matrix.getAsJsonArray().size());
        assertEquals(1, matrix.getAsJsonArray().get(0).getAsJsonArray().get(0).getAsInt());

        assertEquals(2, root.getAsJsonObject("inline").getAsJsonObject("b").get("c").getAsInt());
        assertEquals("one", root.getAsJsonArray("mixed").get(0).getAsJsonObject().get("name").getAsString());
    }

    @Test
    void aSwaggerTwoStyleDocumentAlsoParses() {
        JsonObject root = OpenApiYamlParser.parse("""
                swagger: "2.0"
                basePath: /v1
                schemes:
                  - https
                  - http
                paths:
                  /things:
                    get:
                      produces:
                        - application/json
                      parameters:
                        - in: query
                          name: q
                          type: string
                          required: true
                definitions:
                  Thing:
                    type: object
                    properties:
                      id:
                        type: integer
                """);

        assertEquals("2.0", root.get("swagger").getAsString());
        assertEquals("/v1", root.get("basePath").getAsString());
        assertEquals("https", root.getAsJsonArray("schemes").get(0).getAsString());
        assertEquals(2, root.getAsJsonArray("schemes").size());
        JsonObject thing = root.getAsJsonObject("definitions").getAsJsonObject("Thing");
        assertEquals("object", thing.get("type").getAsString());
        assertEquals("integer", thing.getAsJsonObject("properties").getAsJsonObject("id").get("type").getAsString());
        JsonObject param = root.getAsJsonObject("paths").getAsJsonObject("/things").getAsJsonObject("get")
                .getAsJsonArray("parameters").get(0).getAsJsonObject();
        // Swagger 2 puts the schema fields inline in the parameter, unlike OpenAPI 3.
        assertEquals("string", param.get("type").getAsString());
    }

    @Test
    void aFoldedBlockScalarCollapsesItsLines() {
        JsonObject root = OpenApiYamlParser.parse("text: >\n  one two\n  three\n  four\n");
        String value = root.get("text").getAsString();

        assertNotNull(value);
        // Folded scalars join consecutive non-blank lines with spaces.
        assertTrue(value.startsWith("one two three"));
        assertTrue(value.trim().endsWith("four"));
    }

    @Test
    void deeplyNestedMappingsDoNotBlowTheStackOnRealisticSpecs() {
        // Four levels of nesting is the practical maximum in an operation: paths > path > method >
        // responses > code > content > media type > schema. This must round-trip.
        JsonObject root = OpenApiYamlParser.parse("""
                paths:
                  /a:
                    get:
                      responses:
                        '200':
                          content:
                            application/json:
                              schema:
                                type: object
                                properties:
                                  deep:
                                    type: string
                """);

        JsonObject schema = root.getAsJsonObject("paths").getAsJsonObject("/a").getAsJsonObject("get")
                .getAsJsonObject("responses").getAsJsonObject("200").getAsJsonObject("content")
                .getAsJsonObject("application/json").getAsJsonObject("schema");
        assertEquals("string", schema.getAsJsonObject("properties").getAsJsonObject("deep").get("type").getAsString());
    }
}

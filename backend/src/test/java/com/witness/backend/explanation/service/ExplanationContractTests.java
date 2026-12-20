package com.witness.backend.explanation.service;

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.function.Consumer;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;
import tools.jackson.databind.node.ArrayNode;

class ExplanationContractTests {
    private final ExplanationJson json = new ExplanationJson();
    private final ExplanationResponseValidator validator = new ExplanationResponseValidator(json);
    static byte[] fixtureBytes(String name) throws Exception { return Files.readAllBytes(Path.of("../docs/api/xai/v1/fixtures/" + name + ".json")); }
    JsonNode fixture(String name) throws Exception { return json.parse(fixtureBytes(name)); }

    @Test void sharedSyntheticCasesMatchSpringContract() throws Exception {
        JsonNode cases = json.parse(Files.readAllBytes(Path.of("../docs/api/xai/v1/contract-test-cases.json"))).get("cases");
        for (JsonNode testCase : cases) {
            String name = testCase.get("name").asText();
            JsonNode sample = fixture(testCase.get("fixture").asText().replace(".json", ""));
            if (testCase.has("path")) {
                JsonNode path = testCase.get("path");
                JsonNode parent = sample;
                for (int i = 0; i < path.size() - 1; i++) {
                    JsonNode key = path.get(i);
                    parent = key.isNumber() ? parent.get(key.asInt()) : parent.get(key.asText());
                }
                JsonNode key = path.get(path.size() - 1);
                if (parent instanceof ObjectNode object) {
                    if (testCase.path("remove").asBoolean()) object.remove(key.asText());
                    else object.set(key.asText(), testCase.get("value"));
                } else if (parent instanceof ArrayNode array) {
                    if (testCase.path("remove").asBoolean()) array.remove(key.asInt());
                    else array.set(key.asInt(), testCase.get("value"));
                } else fail("Unsupported path in " + name);
            }
            String definition = testCase.get("schema").asText();
            if (testCase.get("valid").asBoolean()) {
                assertDoesNotThrow(() -> json.require(definition, sample, ExplanationFailure.Code.ENGINE_INVALID_RESPONSE), name);
            } else {
                assertThrows(ExplanationFailure.class,
                        () -> json.require(definition, sample, ExplanationFailure.Code.ENGINE_INVALID_RESPONSE), name);
            }
        }
    }

    @Test void validatesSharedShapAndLimeWithoutTreatingLimeAsAdditive() throws Exception {
        JsonNode request = fixture("internal-request"); validator.request(request);
        JsonNode refs = json.mapper.createArrayNode().add(fixture("shap-success").path("calculation").get("referenceData"));
        validator.response(request, fixture("shap-success"), refs);
        ObjectNode limeRequest = (ObjectNode)request.deepCopy(); limeRequest.put("method", "LIME");
        ObjectNode lime = (ObjectNode)fixture("lime-success");
        ((ObjectNode)lime.get("lime")).put("surrogateOutput", -2).put("localFidelityR2", -3);
        validator.response(limeRequest, lime, refs);
    }

    @Test void rejectsIdentityFeatureProvenanceAndScientificTampering() throws Exception {
        JsonNode request = fixture("internal-request"), valid = fixture("shap-success");
        JsonNode refs = json.mapper.createArrayNode().add(valid.path("calculation").get("referenceData"));
        List<Consumer<ObjectNode>> mutations = List.of(
            n -> ((ObjectNode)n.get("identity")).put("predictionId", "43"),
            n -> ((ObjectNode)n.get("identity")).put("analysisId", "33333333-3333-4333-8333-333333333333"),
            n -> ((ObjectNode)n.get("identity")).put("observationId", "flow-000001"),
            n -> ((ObjectNode)n.get("identity")).put("modelVersion", "incompatible-model"),
            n -> ((ObjectNode)n.get("identity")).put("featureSchemaVersion", "incompatible-schema"),
            n -> ((ObjectNode)n.get("identity")).put("targetClass", "BENIGN"),
            n -> n.put("method", "LIME"),
            n -> n.put("outputSpace", "PROBABILITY"),
            n -> ((ObjectNode)n.get("identity")).put("targetClassIndex", 1),
            n -> ((ObjectNode)n.get("provenance")).put("artifactSha256", "a".repeat(64)),
            n -> ((ObjectNode)n.get("features").get(0)).put("unit", "second"),
            n -> ((ObjectNode)n.get("features").get(0)).put("value", 1001),
            n -> ((ObjectNode)n.get("features").get(0)).put("value", Double.POSITIVE_INFINITY),
            n -> n.remove("calculation"),
            n -> ((ObjectNode)n.get("shap")).put("baseline", 1),
            n -> ((ObjectNode)n.get("shap")).put("additivityResidual", 0.01),
            n -> ((ObjectNode)n.get("shap")).put("absoluteTolerance", 1),
            n -> ((ObjectNode)n.get("shap")).put("additivityValidated", false),
            n -> ((ObjectNode)n.get("shap")).put("modelOutput", Double.NaN),
            n -> ((ObjectNode)n.get("calculation")).put("computedAt", "not-a-date"),
            n -> n.put("untrusted", true));
        for (Consumer<ObjectNode> mutation : mutations) {
            ObjectNode response = (ObjectNode)valid.deepCopy(); mutation.accept(response);
            assertEquals(ExplanationFailure.Code.ENGINE_INVALID_RESPONSE,
                    assertThrows(ExplanationFailure.class, () -> validator.response(request, response, refs)).code());
        }
        assertThrows(ExplanationFailure.class, () -> validator.response(request, fixture("inconsistent-engine-payload"), refs));
        assertThrows(ExplanationFailure.class, () -> validator.response(request, valid, json.mapper.createArrayNode()));
    }

    @Test void rejectsDuplicateJsonTrailingTokensAndNumericOverflow() {
        for (String input : List.of("{\"a\":1,\"a\":2}", "{}{}", "{\"x\":NaN}")) {
            assertThrows(RuntimeException.class, () -> json.parse(input.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        }
        assertThrows(ExplanationFailure.class, () -> json.require("Feature",
                json.parse("{\"name\":\"f\",\"unit\":\"byte\",\"value\":1e999}".getBytes()), ExplanationFailure.Code.ENGINE_INVALID_RESPONSE));
    }

    @Test void multiclassTargetProbabilityIsNotAggregatedPersistedConfidence() throws Exception {
        ObjectNode request = (ObjectNode)fixture("internal-request"); request.put("method", "LIME");
        ObjectNode response = (ObjectNode)fixture("lime-success");
        ((ObjectNode)response.get("lime")).put("modelOutput", 0.2);
        JsonNode refs = json.mapper.createArrayNode().add(response.path("calculation").get("referenceData"));
        validator.response(request, response, refs, null);
        assertThrows(ExplanationFailure.class, () -> validator.response(request, response, refs, 0.6224593312018546));
    }

    @Test void rejectsDuplicateFeaturesAndOutOfRangeBigint() throws Exception {
        ObjectNode request = (ObjectNode)fixture("internal-request");
        ((ObjectNode)request.get("identity")).put("predictionId", "9223372036854775808");
        assertThrows(ExplanationFailure.class, () -> validator.request(request));
        ((ObjectNode)request.get("identity")).put("predictionId", "42");
        ((ObjectNode)request.get("features").get(1)).put("name", "Flow Duration");
        assertThrows(ExplanationFailure.class, () -> validator.request(request));
    }
}

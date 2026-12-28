package com.witness.backend.explanation.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.witness.backend.analysis.PredictionExplanationSource;
import com.witness.backend.modelregistry.ExplanationModelLookup;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

class ExplanationInputResolverTests {
    @TempDir Path directory;
    final ExplanationJson json = new ExplanationJson();
    final ExplanationModelLookup models = mock(ExplanationModelLookup.class);
    final ExplanationResponseValidator validator = new ExplanationResponseValidator(json);
    JsonNode request;
    ObjectNode profile;
    byte[] saved;
    ExplanationModelLookup.Model model;

    static String sha(byte[] bytes) throws Exception { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)); }
    private PredictionExplanationSource.Snapshot setup() throws Exception {
        request = json.parse(ExplanationContractTests.fixtureBytes("internal-request"));
        JsonNode identity = request.get("identity");
        profile = json.mapper.createObjectNode();
        for (String f : List.of("modelVersionId", "modelVersion", "featureSchemaVersion")) profile.set(f, identity.get(f));
        profile.set("provenance", request.get("provenance"));
        var features = json.mapper.createArrayNode();
        for (JsonNode f : request.get("features")) features.add(json.mapper.createObjectNode().set("name", f.get("name")).set("unit", f.get("unit")));
        profile.set("features", features); profile.set("classes", json.mapper.createArrayNode().add("ATTACK").add("BENIGN"));
        profile.set("references", json.mapper.createArrayNode());
        model = new ExplanationModelLookup.Model(UUID.fromString(identity.get("modelVersionId").asText()),
                identity.get("modelVersion").asText(), "1".repeat(64), "synthetic-identity-v1", null,
                "synthetic-fixture", "1", Map.of("feature_schema_version", "synthetic-two-feature-v1"),
                Map.of("fields", List.of("Flow Duration", "Total Fwd Packet"), "label_mapping", Map.of(), "benign_labels", List.of("BENIGN")), 0.54);
        profile.set("extractorConfig", json.mapper.valueToTree(model.extractorConfig()));
        profile.put("decisionThreshold", model.decisionThreshold());
        when(models.find(model.id())).thenReturn(Optional.of(model));
        saved = json.bytes(json.mapper.createObjectNode().put("contractVersion", "1.0.0")
                .set("observations", json.mapper.createArrayNode().add(request)));
        Files.write(directory.resolve("features.json"), saved);
        return new PredictionExplanationSource.Snapshot(UUID.fromString(identity.get("analysisId").asText()), model.id(), 2, 1, 42,
                "flow-000000", 0, "ATTACK", "MALICIOUS", 0.6224593312018546, 0.6224593312018546,
                List.of(new PredictionExplanationSource.FeatureArtifact("features.json", saved.length, sha(saved))));
    }
    private ExplanationInputResolver resolver() throws Exception {
        byte[] bytes = json.bytes(json.mapper.createObjectNode().set("models", json.mapper.createArrayNode().add(profile)));
        Files.write(directory.resolve("profiles.json"), bytes);
        return new ExplanationInputResolver(models, json, validator, directory.toString(), directory.resolve("profiles.json").toString(), sha(bytes));
    }
    @Test void readsOnlyHashVerifiedFeaturesWithExactOrderUnitsAndHistoricalIdentity() throws Exception {
        var snapshot = setup();
        var input = resolver().resolve(snapshot, "LIME");
        assertEquals("LIME", input.request().path("method").asText());
        assertEquals(request.get("features"), input.request().get("features"));
        assertEquals(10000, input.request().path("timeoutMs").asInt());
    }
    @Test void refusesChangedBytesUnpinnedProfilesAndMissingHistoricalModels() throws Exception {
        var snapshot = setup(); var resolver = resolver();
        Files.writeString(directory.resolve("features.json"), "{}");
        assertEquals(ExplanationFailure.Code.FEATURES_UNAVAILABLE, assertThrows(ExplanationFailure.class, () -> resolver.resolve(snapshot, "SHAP")).code());
        Files.write(directory.resolve("features.json"), saved);
        assertEquals(ExplanationFailure.Code.FEATURE_SCHEMA_INCOMPATIBLE,
                assertThrows(ExplanationFailure.class, () -> new ExplanationInputResolver(models, json, validator, directory.toString(), "", "").resolve(snapshot, "SHAP")).code());
        when(models.find(model.id())).thenReturn(Optional.empty());
        assertEquals(ExplanationFailure.Code.HISTORICAL_MODEL_UNAVAILABLE, assertThrows(ExplanationFailure.class, () -> resolver.resolve(snapshot, "SHAP")).code());
    }
    @Test void rejectsNullVsNoneCalibrationMismatchAndAcceptsExactMatch() throws Exception {
        var snapshot = setup();
        var registryConfig = new java.util.LinkedHashMap<String, Object>();
        registryConfig.put("feature_schema_version", "synthetic-two-feature-v1");
        registryConfig.put("timing_units", "microseconds");
        registryConfig.put("calibration_method", "none");
        model = new ExplanationModelLookup.Model(model.id(), model.version(), model.artifactSha256(),
                model.preprocessingVersion(), model.preprocessingSha256(), model.extractorName(), model.extractorVersion(),
                registryConfig, model.featureSchema(), model.decisionThreshold());
        when(models.find(model.id())).thenReturn(Optional.of(model));

        // Mismatched profile with null calibration_method must still fail closed.
        ObjectNode nullProfileConfig = json.mapper.createObjectNode()
                .put("feature_schema_version", "synthetic-two-feature-v1")
                .put("timing_units", "microseconds");
        nullProfileConfig.putNull("calibration_method");
        profile.set("extractorConfig", nullProfileConfig);
        var mismatchedResolver = resolver();
        assertEquals(ExplanationFailure.Code.FEATURE_SCHEMA_INCOMPATIBLE,
                assertThrows(ExplanationFailure.class, () -> mismatchedResolver.resolve(snapshot, "SHAP")).code());

        // Different timing_units must still fail closed.
        ObjectNode wrongTimingConfig = json.mapper.createObjectNode()
                .put("feature_schema_version", "synthetic-two-feature-v1")
                .put("timing_units", "seconds")
                .put("calibration_method", "none");
        profile.set("extractorConfig", wrongTimingConfig);
        var wrongTimingResolver = resolver();
        assertEquals(ExplanationFailure.Code.FEATURE_SCHEMA_INCOMPATIBLE,
                assertThrows(ExplanationFailure.class, () -> wrongTimingResolver.resolve(snapshot, "SHAP")).code());

        // Exact match with calibration_method="none" succeeds for both SHAP and LIME.
        profile.set("extractorConfig", json.mapper.valueToTree(registryConfig));
        var matchingResolver = resolver();
        assertEquals("SHAP", matchingResolver.resolve(snapshot, "SHAP").request().path("method").asText());
        assertEquals("LIME", matchingResolver.resolve(snapshot, "LIME").request().path("method").asText());
    }

    @Test void refusesWrongUnitsVersionAndClassMapping() throws Exception {
        var snapshot = setup(); ((ObjectNode)profile.get("features").get(0)).put("unit", "second");
        var wrongUnits = resolver();
        assertEquals(ExplanationFailure.Code.FEATURE_SCHEMA_INCOMPATIBLE, assertThrows(ExplanationFailure.class, () -> wrongUnits.resolve(snapshot, "SHAP")).code());
        profile.put("modelVersion", "substituted-active-model"); var wrongModel = resolver();
        assertEquals(ExplanationFailure.Code.MODEL_VERSION_MISMATCH, assertThrows(ExplanationFailure.class, () -> wrongModel.resolve(snapshot, "SHAP")).code());
    }
    @Test void legacyNullSchemaVersionFallsBackToTheOriginalModelVersion() throws Exception {
        var original = setup();
        var legacy = new java.util.LinkedHashMap<String, Object>(); legacy.put("feature_schema_version", null);
        model = new ExplanationModelLookup.Model(model.id(), model.version(), model.artifactSha256(),
                model.preprocessingVersion(), model.preprocessingSha256(), model.extractorName(), model.extractorVersion(),
                legacy, model.featureSchema(), model.decisionThreshold());
        when(models.find(model.id())).thenReturn(Optional.of(model));
        profile.set("extractorConfig", json.mapper.valueToTree(legacy));
        profile.put("featureSchemaVersion", model.version());
        ((ObjectNode)request.get("identity")).put("featureSchemaVersion", model.version());
        byte[] bytes = json.bytes(json.mapper.createObjectNode().put("contractVersion", "1.0.0")
                .set("observations", json.mapper.createArrayNode().add(request)));
        Files.write(directory.resolve("features.json"), bytes);
        var snapshot = new PredictionExplanationSource.Snapshot(original.analysisId(), model.id(), 2, 1, 42,
                "flow-000000", 0, "ATTACK", "MALICIOUS", original.maliciousProbability(), original.confidence(),
                List.of(new PredictionExplanationSource.FeatureArtifact("features.json", bytes.length, sha(bytes))));
        assertEquals(model.version(), resolver().resolve(snapshot, "SHAP").request().path("identity").path("featureSchemaVersion").asText());
    }

    @Test void refusesTraversalOutsideTheResultsRoot() throws Exception {
        var snapshot = setup(); var resolver = resolver();
        var escaped = new PredictionExplanationSource.Snapshot(snapshot.analysisId(), snapshot.modelVersionId(), 2, 1, 42,
                snapshot.observationId(), 0, "ATTACK", "MALICIOUS", snapshot.maliciousProbability(), snapshot.confidence(),
                List.of(new PredictionExplanationSource.FeatureArtifact("../features.json", saved.length, sha(saved))));
        assertThrows(ExplanationFailure.class, () -> resolver.resolve(escaped, "SHAP"));
    }
    @Test void refusesSymlinkInResultsRoot() throws Exception {
        var snapshot = setup(); var resolver = resolver();
        Path link = directory.resolve("linked.json");
        try {
            Files.createSymbolicLink(link, directory.resolve("features.json"));
        } catch (FileSystemException e) {
            if (!System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("windows")) throw e;
            Assumptions.assumeTrue(false, "Windows account cannot create symbolic links: " + e.getReason());
        }
        var linked = new PredictionExplanationSource.Snapshot(snapshot.analysisId(), snapshot.modelVersionId(), 2, 1, 42,
                snapshot.observationId(), 0, "ATTACK", "MALICIOUS", snapshot.maliciousProbability(), snapshot.confidence(),
                List.of(new PredictionExplanationSource.FeatureArtifact("linked.json", saved.length, sha(saved))));
        assertThrows(ExplanationFailure.class, () -> resolver.resolve(linked, "SHAP"));
    }
}

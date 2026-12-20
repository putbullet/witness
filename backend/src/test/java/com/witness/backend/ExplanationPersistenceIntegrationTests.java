package com.witness.backend;

import static org.junit.jupiter.api.Assertions.*;
import com.witness.backend.analysis.PredictionExplanationSource;
import com.witness.backend.analysis.PredictionExplanationSource.Snapshot;
import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.analysis.model.*;
import com.witness.backend.analysis.repository.*;
import com.witness.backend.capture.model.*;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.explanation.repository.ExplanationSnapshotRepository;
import com.witness.backend.explanation.service.*;
import com.witness.backend.identity.model.*;
import com.witness.backend.identity.repository.UserRepository;
import com.witness.backend.modelregistry.model.ModelVersion;
import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.*;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

@Testcontainers
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
@SpringBootTest(properties = {"witness.analysis.enabled=false", "witness.validation.enabled=false"})
class ExplanationPersistenceIntegrationTests {
    @Container static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(DockerImageName.parse("postgres:16.16-bookworm"));
    @DynamicPropertySource static void database(DynamicPropertyRegistry p) {
        p.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        p.add("spring.datasource.username", POSTGRES::getUsername);
        p.add("spring.datasource.password", POSTGRES::getPassword);
    }
    @Autowired ExplanationPersistence persistence;
    @Autowired ExplanationSnapshotRepository repository;
    @Autowired ExplanationJson json;
    @Autowired ExplanationResponseValidator validator;
    @Autowired PredictionExplanationSource source;
    @Autowired JdbcTemplate jdbc;
    @Autowired PlatformTransactionManager transactions;
    @Autowired UserRepository users;
    @Autowired CaptureRepository captures;
    @Autowired ModelVersionRepository models;
    @Autowired AnalysisRepository analyses;
    @Autowired FlowPredictionRepository predictions;

    record Example(Snapshot snapshot, ExplanationInputResolver.Input input, JsonNode response) {}

    /** Synthetic contract values; no synthetic model is ever registered outside the isolated DB. */
    private Example example(String method) throws Exception {
        var request = (ObjectNode)json.parse(Files.readAllBytes(Path.of("../docs/api/xai/v1/fixtures/internal-request.json")));
        var response = (ObjectNode)json.parse(Files.readAllBytes(Path.of("../docs/api/xai/v1/fixtures/" + method.toLowerCase() + "-success.json")));
        var user = users.saveAndFlush(new User(UUID.randomUUID()+"@example.test", "unused", "Test", "Persistence", UserRole.USER));
        var model = models.saveAndFlush(new ModelVersion("synthetic-"+UUID.randomUUID(), "CATBOOST", "unused.cbm", "1".repeat(64),
                "synthetic-fixture", "1", Map.of(), Map.of(), "synthetic-v1", "b".repeat(64), "SYNTHETIC TEST ONLY", "1", 0.54, false));
        var capture = captures.saveAndFlush(new Capture(user.getId(), "synthetic.pcap", CaptureFormat.PCAP, UUID.randomUUID()+".pcap", 64, "a".repeat(64)));
        jdbc.update("UPDATE captures SET status = 'AVAILABLE' WHERE id = ?", capture.getId());
        var analysis = new Analysis(capture.getId(), user.getId(), model.getId(), null);
        Instant now = Instant.now(); analysis.start(now, now.plusSeconds(60)); analysis.complete(now, 0, 1);
        analyses.saveAndFlush(analysis);
        var prediction = predictions.saveAndFlush(new FlowPrediction(analysis.getId(), 0, "flow-000000", null, null, null, null, null, null,
                PredictionLabel.MALICIOUS, 0.6224593312018546, "ATTACK", 0.6224593312018546));
        var identity = (ObjectNode)request.get("identity");
        identity.put("analysisId", analysis.getId().toString()).put("predictionId", prediction.getId().toString())
                .put("modelVersionId", model.getId().toString()).put("modelVersion", model.getVersion());
        request.put("method", method); response.set("identity", identity.deepCopy());
        return new Example(source.find(analysis.getId(), user.getId(), "flow-000000"),
                new ExplanationInputResolver.Input(request, json.mapper.createArrayNode().add(response.path("calculation").get("referenceData")), 0.6224593312018546), response);
    }

    private Example otherMethod(Example original, String method) throws Exception {
        var request = (ObjectNode)original.input().request().deepCopy(); request.put("method", method);
        var response = (ObjectNode)json.parse(Files.readAllBytes(Path.of("../docs/api/xai/v1/fixtures/" + method.toLowerCase() + "-success.json")));
        response.set("identity", request.get("identity"));
        return new Example(original.snapshot(), new ExplanationInputResolver.Input(request,
                original.input().approvedReferences(), original.input().targetProbability()), response);
    }
    private JsonNode save(Example example) {
        return persistence.save(example.snapshot(), example.response().path("method").asText(), example.input(), example.response());
    }
    private int count(Example example) {
        return jdbc.queryForObject("SELECT count(*) FROM shap_explanations WHERE prediction_id = ?", Integer.class, example.snapshot().predictionId());
    }

    @Test void limeFirstAndShapSurviveFreshServiceAndPreserveBothMethods() throws Exception {
        var lime = example("LIME"); var shap = otherMethod(lime, "SHAP");
        assertEquals(lime.response(), save(lime)); assertEquals(shap.response(), save(shap));
        var fresh = new ExplanationPersistence(repository, json, validator);
        assertEquals(shap.response(), fresh.find(shap.snapshot(), "SHAP").orElseThrow());
        assertEquals(lime.response(), fresh.find(lime.snapshot(), "LIME").orElseThrow());
        assertEquals(1, count(lime));
        assertNull(jdbc.queryForObject("SELECT shap_version FROM shap_explanations WHERE prediction_id = ?", String.class, lime.snapshot().predictionId()));
    }

    @Test void concurrentWritersReturnOneOriginalSnapshotWithoutOverwriting() throws Exception {
        var example = example("SHAP");
        var start = new CountDownLatch(1); var executor = Executors.newFixedThreadPool(6);
        try {
            List<Future<JsonNode>> results = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                var candidate = (ObjectNode)example.response().deepCopy();
                ((ObjectNode)candidate.get("calculation")).put("computedAt", Instant.now().plusSeconds(i).toString());
                results.add(executor.submit(() -> { assertTrue(start.await(5, TimeUnit.SECONDS));
                    return persistence.save(example.snapshot(), "SHAP", example.input(), candidate); }));
            }
            start.countDown();
            JsonNode winner = results.getFirst().get(10, TimeUnit.SECONDS);
            for (var result : results) assertEquals(winner, result.get(10, TimeUnit.SECONDS));
            assertEquals(winner, save(example)); assertEquals(1, count(example));
        } finally { executor.shutdownNow(); }
    }

    @Test void invalidEngineResponseAndCancellationNeverPersist() throws Exception {
        var example = example("SHAP");
        var invalid = (ObjectNode)example.response().deepCopy();
        ((ObjectNode)invalid.get("features").get(0)).put("value", 999);
        assertThrows(ExplanationFailure.class, () -> persistence.save(example.snapshot(), "SHAP", example.input(), invalid));
        Thread.currentThread().interrupt();
        try { assertThrows(ExplanationFailure.class, () -> save(example)); }
        finally { Thread.interrupted(); }
        assertEquals(0, count(example));
    }

    @Test void transactionRollbackLeavesNeitherMethodPartiallyStored() throws Exception {
        var shap = example("SHAP"); var lime = otherMethod(shap, "LIME");
        assertThrows(IllegalStateException.class, () -> new TransactionTemplate(transactions).execute(status -> {
            save(shap); save(lime); throw new IllegalStateException("Isolated rollback test");
        }));
        assertEquals(0, count(shap));
    }

    @Test void invalidStoredExplanationIsRejectedAndNeverReplaced() throws Exception {
        var example = example("SHAP"); save(example);
        jdbc.update("UPDATE shap_explanations SET shap_payload = jsonb_set(shap_payload, '{response}', to_jsonb(jsonb_set((shap_payload->>'response')::jsonb, '{features,0,value}', '999')::text)) WHERE prediction_id = ?",
                example.snapshot().predictionId());
        assertEquals(ExplanationFailure.Code.STORED_EXPLANATION_INVALID,
                assertThrows(ExplanationFailure.class, () -> persistence.find(example.snapshot(), "SHAP")).code());
        assertThrows(ExplanationFailure.class, () -> save(example));
        assertEquals("999", jdbc.queryForObject("SELECT (shap_payload->>'response')::jsonb #>> '{features,0,value}' FROM shap_explanations WHERE prediction_id = ?",
                String.class, example.snapshot().predictionId()));
    }

    @Test void rejectsChangedPredictionModelAndMethodIdentity() throws Exception {
        var example = example("SHAP"); save(example); var s = example.snapshot();
        var changed = new Snapshot(s.analysisId(), UUID.randomUUID(), s.statusVersion(), s.totalFlows(), s.predictionId(),
                s.observationId(), s.flowIndex(), s.predictedClass(), s.canonicalLabel(), s.maliciousProbability(), s.confidence(), List.of());
        assertThrows(ExplanationFailure.class, () -> persistence.find(changed, "SHAP"));
        assertTrue(persistence.find(s, "LIME").isEmpty());
        assertThrows(ExplanationFailure.class, () -> persistence.save(s, "LIME", example.input(), example.response()));
    }

    @Test void roundTripsRecordedRealModelOutputsWithIdenticalValuesAndProvenance() throws Exception {
        var shap = (ObjectNode)json.parse(Files.readAllBytes(Path.of("../frontend/src/test/fixtures/wit16-real-model-shap.json")));
        var lime = (ObjectNode)json.parse(Files.readAllBytes(Path.of("../frontend/src/test/fixtures/wit19-real-model-lime.json")));
        var manifest = json.parse(Files.readAllBytes(Path.of("../engine/training/artifacts/WITNESS-CatBoost-CIC-UNSW-NB15-v1.2.0/manifest.json")));
        var model = new ModelVersion(manifest.get("model_version").asText(), manifest.get("algorithm").asText(),
                manifest.get("artifact_path").asText(), manifest.get("artifact_sha256").asText(),
                manifest.get("extractor_name").asText(), manifest.get("extractor_version").asText(),
                Map.of("feature_schema_version", manifest.get("feature_schema_version").asText()),
                Map.of("fields", json.mapper.convertValue(manifest.get("feature_schema"), List.class)),
                manifest.get("preprocessing_version").asText(), manifest.get("preprocessing_sha256").asText(),
                manifest.get("training_dataset").asText(), manifest.get("training_dataset_version").asText(),
                manifest.get("decision_threshold").doubleValue(), false);
        org.springframework.test.util.ReflectionTestUtils.setField(model, "id", UUID.fromString(shap.path("identity").path("modelVersionId").asText()));
        models.saveAndFlush(model);
        var user = users.saveAndFlush(new User(UUID.randomUUID()+"@example.test", "unused", "Real", "Fixture", UserRole.USER));
        var capture = captures.saveAndFlush(new Capture(user.getId(), "reference.pcap", CaptureFormat.PCAP, UUID.randomUUID()+".pcap", 64, "a".repeat(64)));
        jdbc.update("UPDATE captures SET status = 'AVAILABLE' WHERE id = ?", capture.getId());
        var analysis = new Analysis(capture.getId(), user.getId(), model.getId(), null);
        Instant now = Instant.now(); analysis.start(now, now.plusSeconds(60)); analysis.complete(now, 0, 1); analyses.saveAndFlush(analysis);
        double probability = lime.path("lime").path("modelOutput").doubleValue();
        var prediction = predictions.saveAndFlush(new FlowPrediction(analysis.getId(), 0, "flow-000000", null, null, null, null, null, null,
                PredictionLabel.MALICIOUS, probability, "MALICIOUS", probability));
        Snapshot snapshot = source.find(analysis.getId(), user.getId(), "flow-000000");
        for (var response : List.of(shap, lime)) {
            ((ObjectNode)response.get("identity")).put("analysisId", analysis.getId().toString()).put("predictionId", prediction.getId().toString());
            var request = json.mapper.createObjectNode();
            for (String key : List.of("contractVersion", "identity", "features", "provenance", "method")) request.set(key, response.get(key));
            request.put("timeoutMs", 10000).set("expectedPrediction", json.mapper.createObjectNode()
                    .put("canonicalLabel", "MALICIOUS").put("maliciousProbability", probability).put("confidence", probability));
            var references = json.mapper.createArrayNode();
            if (!response.path("calculation").get("referenceData").isNull()) references.add(response.path("calculation").get("referenceData"));
            persistence.save(snapshot, response.get("method").asText(), new ExplanationInputResolver.Input(request, references, probability), response);
        }
        // This is real recorded algorithm output on a synthetic PCAP, not a fresh live engine calculation.
        var fresh = new ExplanationPersistence(repository, json, validator);
        assertEquals(shap, fresh.find(snapshot, "SHAP").orElseThrow());
        assertEquals(lime, fresh.find(snapshot, "LIME").orElseThrow());
        assertEquals(1, jdbc.queryForObject("SELECT count(*) FROM shap_explanations WHERE prediction_id = ?", Integer.class, prediction.getId()));
    }

    @Test void versionThirteenUpgradePreservesLegacyRowsAndValidates() throws Exception {
        var example = example("SHAP");
        String schema = "explanation_upgrade_" + UUID.randomUUID().toString().replace("-", "");
        String url = POSTGRES.getJdbcUrl();
        var database = new org.springframework.jdbc.datasource.DriverManagerDataSource(url
                + (url.contains("?") ? "&" : "?") + "currentSchema=" + schema, POSTGRES.getUsername(), POSTGRES.getPassword());
        var flyway = org.flywaydb.core.Flyway.configure().dataSource(database).schemas(schema).defaultSchema(schema)
                .locations("classpath:db/migration").target("12").load();
        flyway.migrate();
        var legacy = new JdbcTemplate(database);
        for (String table : List.of("users", "captures", "model_versions", "analyses", "flow_predictions"))
            legacy.update("INSERT INTO " + table + " SELECT * FROM public." + table);
        legacy.update("INSERT INTO shap_explanations VALUES (?, 'legacy-shap', 'RAW', 'MALICIOUS', -0.3, 0.5, '{\"feature\":0.8}', TRUE, CURRENT_TIMESTAMP)",
                example.snapshot().predictionId());
        var before = legacy.queryForMap("SELECT * FROM shap_explanations WHERE prediction_id = ?", example.snapshot().predictionId());
        var upgrade = org.flywaydb.core.Flyway.configure().dataSource(database).schemas(schema).defaultSchema(schema)
                .locations("classpath:db/migration").load();
        upgrade.migrate(); upgrade.validate();
        var after = legacy.queryForMap("SELECT prediction_id, shap_version, output_space, explained_label, base_value, model_output, contributions, is_complete, computed_at FROM shap_explanations WHERE prediction_id = ?",
                example.snapshot().predictionId());
        assertEquals(before, after);
        assertNull(legacy.queryForObject("SELECT shap_payload FROM shap_explanations", String.class));
        assertNull(legacy.queryForObject("SELECT lime_payload FROM shap_explanations", String.class));
    }

    @Test void databaseRejectsIncompleteSnapshotsAndForeignPredictionIds() throws Exception {
        var example = example("SHAP");
        assertThrows(org.springframework.dao.DataIntegrityViolationException.class,
                () -> repository.insert(example.snapshot().predictionId(), "SHAP", "{}", Instant.now()));
        var s = example.snapshot();
        var missing = new Snapshot(s.analysisId(), s.modelVersionId(), s.statusVersion(), s.totalFlows(), Long.MAX_VALUE,
                s.observationId(), s.flowIndex(), s.predictedClass(), s.canonicalLabel(), s.maliciousProbability(), s.confidence(), s.artifacts());
        var request = (ObjectNode)example.input().request().deepCopy();
        var response = (ObjectNode)example.response().deepCopy();
        ((ObjectNode)request.get("identity")).put("predictionId", Long.toString(Long.MAX_VALUE));
        response.set("identity", request.get("identity"));
        assertThrows(org.springframework.dao.DataIntegrityViolationException.class,
                () -> persistence.save(missing, "SHAP", new ExplanationInputResolver.Input(request,
                        example.input().approvedReferences(), example.input().targetProbability()), response));
        assertEquals(0, count(example));
    }
}

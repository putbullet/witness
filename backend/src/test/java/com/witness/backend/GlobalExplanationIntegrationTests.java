package com.witness.backend;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.analysis.model.*;
import com.witness.backend.analysis.repository.*;
import com.witness.backend.capture.model.*;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.explanation.repository.GlobalImportanceSnapshotRepository;
import com.witness.backend.explanation.service.*;
import com.witness.backend.identity.model.*;
import com.witness.backend.identity.repository.UserRepository;
import com.witness.backend.modelregistry.model.ModelVersion;
import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

@Testcontainers
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"witness.analysis.enabled=false", "witness.validation.enabled=false"})
class GlobalExplanationIntegrationTests {
    static final ExplanationJson JSON = new ExplanationJson();
    static final String PASSWORD = "GlobalUser123!";
    static final String TOKEN = "synthetic-global-token";
    static final UUID MODEL_ID = UUID.fromString("22222222-2222-4222-8222-222222222222");
    static final Path DIRECTORY;
    static final Path PROFILES;
    static final String PROFILE_SHA;
    static final HttpServer ENGINE;
    static final AtomicInteger GLOBAL_CALLS = new AtomicInteger();

    static {
        try {
            DIRECTORY = Files.createTempDirectory("witness-wit17-integration-");
            PROFILES = DIRECTORY.resolve("approved-synthetic-profiles.json");
            JsonNode request = JSON.parse(Files.readAllBytes(Path.of("../docs/api/xai/v1/fixtures/internal-request.json")));
            JsonNode globalRes = JSON.parse(Files.readAllBytes(Path.of("../docs/api/xai/v1/fixtures/global-importance.json")));
            ObjectNode profile = JSON.mapper.createObjectNode();
            for (String field : List.of("modelVersionId", "modelVersion", "featureSchemaVersion")) {
                profile.set(field, request.path("identity").get(field));
            }
            ObjectNode provenance = (ObjectNode) request.get("provenance").deepCopy();
            provenance.put("preprocessingSha256", "b".repeat(64));
            profile.set("provenance", provenance);
            profile.set("features", request.get("features").deepCopy());
            profile.set("classes", JSON.mapper.createArrayNode().add("ATTACK").add("BENIGN"));
            profile.set("extractorConfig", JSON.mapper.valueToTree(Map.of("feature_schema_version", "synthetic-two-feature-v1")));
            profile.put("decisionThreshold", 0.54);
            profile.set("references", JSON.mapper.createArrayNode());
            byte[] bytes = JSON.bytes(JSON.mapper.createObjectNode().set("models", JSON.mapper.createArrayNode().add(profile)));
            Files.write(PROFILES, bytes);
            PROFILE_SHA = sha(bytes);

            ENGINE = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            ENGINE.createContext("/internal/explanations/global", exchange -> {
                GLOBAL_CALLS.incrementAndGet();
                JsonNode input = JSON.parse(exchange.getRequestBody().readAllBytes());
                ObjectNode out = (ObjectNode) globalRes.deepCopy();
                for (String field : List.of("contractVersion", "analysisId", "modelVersionId", "modelVersion",
                        "featureSchemaVersion", "method", "scope", "targetClass", "targetClassIndex", "provenance")) {
                    out.set(field, input.get(field));
                }
                out.put("sampleSize", input.get("observations").size());
                ((ObjectNode) out.get("samplingDetails"))
                        .put("populationSize", input.path("populationSize").asLong())
                        .put("strategy", input.path("samplingStrategy").asText());
                if (input.path("seed").isNull()) {
                    ((ObjectNode) out.get("samplingDetails")).putNull("seed");
                } else {
                    ((ObjectNode) out.get("samplingDetails")).set("seed", input.get("seed"));
                }
                byte[] body = JSON.bytes(out);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });
            ENGINE.start();
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    @Container
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:16.16-bookworm");

    @DynamicPropertySource
    static void props(DynamicPropertyRegistry r) {
        r.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        r.add("spring.datasource.username", POSTGRES::getUsername);
        r.add("spring.datasource.password", POSTGRES::getPassword);
        r.add("witness.engine.base-url", () -> "http://127.0.0.1:" + ENGINE.getAddress().getPort());
        r.add("witness.engine.internal-token", () -> TOKEN);
        r.add("witness.storage.results-path", DIRECTORY::toString);
        r.add("witness.explanation.profiles-path", PROFILES::toString);
        r.add("witness.explanation.profiles-sha256", () -> PROFILE_SHA);
    }

    @AfterAll
    static void stop() {
        ENGINE.stop(0);
    }

    @LocalServerPort int port;
    @Autowired UserRepository users;
    @Autowired PasswordEncoder encoder;
    @Autowired CaptureRepository captures;
    @Autowired ModelVersionRepository models;
    @Autowired AnalysisRepository analyses;
    @Autowired FlowPredictionRepository predictions;
    @Autowired AnalysisArtifactRepository artifacts;
    @Autowired GlobalImportanceSnapshotRepository globalRepo;
    @Autowired JdbcTemplate jdbc;

    @Test
    void computesPersistsAndReusesGlobalImportanceForCompletedAnalysis() throws Exception {
        var user = users.saveAndFlush(new User("global-" + UUID.randomUUID() + "@example.test",
                encoder.encode(PASSWORD), "Global", "Tester", UserRole.USER));
        if (models.findById(MODEL_ID).isEmpty()) {
            jdbc.update("""
                    INSERT INTO model_versions (id, version, algorithm, artifact_key, artifact_sha256,
                        extractor_name, extractor_version, extractor_config, feature_schema,
                        preprocessing_version, preprocessing_sha256, training_dataset,
                        training_dataset_version, decision_threshold, active, created_at)
                    VALUES (?, 'synthetic-contract-model-v1', 'CATBOOST', 'unused.cbm', ?,
                        'synthetic-fixture', '1', CAST(? AS jsonb), CAST(? AS jsonb),
                        'synthetic-identity-v1', ?, 'SYNTHETIC', '1', 0.54, true, now())
                    """, MODEL_ID, "1".repeat(64),
                    "{\"feature_schema_version\":\"synthetic-two-feature-v1\"}",
                    "{\"fields\":[\"Flow Duration\",\"Total Fwd Packet\"],\"label_mapping\":{},\"benign_labels\":[\"BENIGN\"]}",
                    "b".repeat(64));
        }
        var capture = captures.saveAndFlush(new Capture(user.getId(), "synthetic.pcap", CaptureFormat.PCAP,
                UUID.randomUUID() + ".pcap", 64, "a".repeat(64)));
        jdbc.update("UPDATE captures SET status = 'AVAILABLE' WHERE id = ?", capture.getId());

        var analysis = new Analysis(capture.getId(), user.getId(), MODEL_ID, null);
        Instant now = Instant.now();
        analysis.start(now, now.plusSeconds(60));
        analysis.complete(now, 0, 1);
        analyses.saveAndFlush(analysis);

        var pred = predictions.saveAndFlush(new FlowPrediction(analysis.getId(), 0, "flow-000000",
                null, null, null, null, null, null, PredictionLabel.MALICIOUS, 0.6224593312018546,
                "ATTACK", 0.6224593312018546));

        var obs = (ObjectNode) JSON.parse(Files.readAllBytes(Path.of("../docs/api/xai/v1/fixtures/internal-request.json")));
        ((ObjectNode) obs.get("identity")).put("analysisId", analysis.getId().toString())
                .put("predictionId", pred.getId().toString());
        ((ObjectNode) obs.get("provenance")).put("preprocessingSha256", "b".repeat(64));
        byte[] featureBytes = JSON.bytes(JSON.mapper.createObjectNode().put("contractVersion", "1.0.0")
                .set("observations", JSON.mapper.createArrayNode().add(obs)));
        String key = analysis.getId() + "/features.json";
        Files.createDirectories(DIRECTORY.resolve(analysis.getId().toString()));
        Files.write(DIRECTORY.resolve(key), featureBytes);
        artifacts.saveAndFlush(new AnalysisArtifact(analysis.getId(), ArtifactKind.FEATURES, key,
                featureBytes.length, sha(featureBytes)));

        var cookies = new java.net.CookieManager();
        var client = java.net.http.HttpClient.newBuilder().cookieHandler(cookies).build();
        var base = "http://127.0.0.1:" + port;

        var csrf = JSON.parse(client.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create(base + "/api/auth/csrf")).GET().build(),
                java.net.http.HttpResponse.BodyHandlers.ofByteArray()).body());
        String token = csrf.path("token").asText();
        String form = "email=" + java.net.URLEncoder.encode(user.getEmail(), java.nio.charset.StandardCharsets.UTF_8)
                + "&password=" + java.net.URLEncoder.encode(PASSWORD, java.nio.charset.StandardCharsets.UTF_8);
        var loginResp = client.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create(base + "/api/auth/login"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("X-CSRF-TOKEN", token)
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString(form)).build(),
                java.net.http.HttpResponse.BodyHandlers.discarding());
        assertEquals(204, loginResp.statusCode());

        var csrf2 = JSON.parse(client.send(java.net.http.HttpRequest.newBuilder(java.net.URI.create(base + "/api/auth/csrf")).GET().build(),
                java.net.http.HttpResponse.BodyHandlers.ofByteArray()).body());
        token = csrf2.path("token").asText();

        var miss = client.send(java.net.http.HttpRequest.newBuilder(
                java.net.URI.create(base + "/api/analyses/" + analysis.getId() + "/explanations/global")).GET().build(),
                java.net.http.HttpResponse.BodyHandlers.ofString());
        assertEquals(204, miss.statusCode());

        var post = client.send(java.net.http.HttpRequest.newBuilder(
                java.net.URI.create(base + "/api/analyses/" + analysis.getId() + "/explanations/global"))
                .header("Content-Type", "application/json")
                .header("X-CSRF-TOKEN", token)
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString("{\"scope\":\"ALL_FLOWS\",\"sampleSize\":150}")).build(),
                java.net.http.HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(200, post.statusCode());
        JsonNode computed = JSON.parse(post.body());
        assertEquals("MEAN_ABSOLUTE_SHAP", computed.path("aggregation").asText());
        assertEquals(1, computed.path("sampleSize").asInt());
        assertEquals(1, GLOBAL_CALLS.get());

        var hit = client.send(java.net.http.HttpRequest.newBuilder(
                java.net.URI.create(base + "/api/analyses/" + analysis.getId() + "/explanations/global")).GET().build(),
                java.net.http.HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(200, hit.statusCode());
        assertEquals(computed, JSON.parse(hit.body()));
        assertEquals(1, GLOBAL_CALLS.get());
        assertTrue(globalRepo.find(analysis.getId()).isPresent());
    }

    private static String sha(byte[] bytes) throws Exception {
        return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes));
    }
}

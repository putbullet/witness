package com.witness.backend;

import static org.junit.jupiter.api.Assertions.*;
import com.sun.net.httpserver.HttpServer;
import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.analysis.model.*;
import com.witness.backend.analysis.repository.*;
import com.witness.backend.capture.model.*;
import com.witness.backend.capture.repository.CaptureRepository;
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
import javax.sql.DataSource;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.util.ReflectionTestUtils;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** All model/explanation values here are synthetic shared contract fixtures, not model outputs. */
@Testcontainers
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_CLASS)
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {"witness.analysis.enabled=false", "witness.validation.enabled=false"})
class ExplanationGatewayIntegrationTests {
    static final ExplanationJson JSON = new ExplanationJson();
    static final String PASSWORD = "SyntheticGateway123!";
    static final String TOKEN = "synthetic-internal-token";
    static final UUID MODEL_ID = UUID.fromString("22222222-2222-4222-8222-222222222222");
    static final Path DIRECTORY;
    static final Path PROFILES;
    static final String PROFILE_SHA;
    static final HttpServer ENGINE;
    static final AtomicInteger CALLS = new AtomicInteger();
    static volatile String mode = "valid";
    static volatile Runnable duringEngine = () -> {};
    static volatile String lastAuthorization;
    static {
        try {
            DIRECTORY = Files.createTempDirectory("witness-wit67-integration-");
            PROFILES = DIRECTORY.resolve("approved-synthetic-profiles.json");
            JsonNode request = fixture("internal-request");
            ObjectNode profile = JSON.mapper.createObjectNode();
            for (String field : List.of("modelVersionId", "modelVersion", "featureSchemaVersion")) profile.set(field, request.path("identity").get(field));
            ObjectNode provenance = (ObjectNode)request.get("provenance").deepCopy(); provenance.put("preprocessingSha256", "b".repeat(64));
            profile.set("provenance", provenance); profile.set("features", request.get("features").deepCopy());
            profile.set("classes", JSON.mapper.createArrayNode().add("ATTACK").add("BENIGN"));
            profile.set("extractorConfig", JSON.mapper.valueToTree(Map.of("feature_schema_version", "synthetic-two-feature-v1")));
            profile.put("decisionThreshold", 0.54);
            profile.set("references", JSON.mapper.createArrayNode().add(fixture("shap-success").path("calculation").get("referenceData")));
            byte[] bytes = JSON.bytes(JSON.mapper.createObjectNode().set("models", JSON.mapper.createArrayNode().add(profile)));
            Files.write(PROFILES, bytes); PROFILE_SHA = sha(bytes);
            ENGINE = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            ENGINE.createContext("/internal/explanations", exchange -> {
                CALLS.incrementAndGet(); lastAuthorization = exchange.getRequestHeaders().getFirst("Authorization");
                JsonNode input = JSON.parse(exchange.getRequestBody().readAllBytes());
                duringEngine.run();
                ObjectNode output;
                int status = 200;
                if (mode.equals("unavailable")) {
                    output = JSON.mapper.createObjectNode().set("detail", JSON.mapper.createObjectNode()
                            .put("code", "EXPLANATION_UNAVAILABLE").put("message", "private engine path must not be relayed"));
                    status = 503;
                } else {
                    try { output = (ObjectNode)fixture(input.get("method").asText().equals("SHAP") ? "shap-success" : "lime-success"); }
                    catch (Exception e) { throw new java.io.IOException(e); }
                    for (String field : List.of("identity", "features", "provenance")) output.set(field, input.get(field));
                    switch (mode) {
                        case "tampered" -> ((ObjectNode)output.get("features").get(0)).put("value", 999);
                        case "wrong-analysis" -> ((ObjectNode)output.get("identity")).put("analysisId", UUID.randomUUID().toString());
                        case "wrong-prediction" -> ((ObjectNode)output.get("identity")).put("predictionId", "999999");
                        case "wrong-observation" -> ((ObjectNode)output.get("identity")).put("observationId", "flow-other");
                        case "wrong-method" -> output.put("method", "LIME");
                        case "wrong-class" -> ((ObjectNode)output.get("identity")).put("targetClass", "BENIGN");
                        case "wrong-model" -> ((ObjectNode)output.get("identity")).put("modelVersion", "other-model-v2");
                        case "wrong-artifact" -> ((ObjectNode)output.get("provenance")).put("artifactSha256", "f".repeat(64));
                        case "wrong-schema" -> ((ObjectNode)output.get("identity")).put("featureSchemaVersion", "other-schema-v2");
                        case "non-finite" -> ((ObjectNode)output.get("shap")).put("modelOutput", Double.NaN);
                        case "missing-field" -> output.remove("calculation");
                        case "wrong-output-space" -> output.put("outputSpace", "PROBABILITY");
                    }
                }
                byte[] response = JSON.bytes(output);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(status, response.length);
                try (var stream = exchange.getResponseBody()) { stream.write(response); }
            });
            ENGINE.start();
        } catch (Exception e) { throw new ExceptionInInitializerError(e); }
    }
    static JsonNode fixture(String name) throws Exception {
        return JSON.parse(Files.readAllBytes(Path.of("../docs/api/xai/v1/fixtures/" + name + ".json")));
    }
    static String sha(byte[] bytes) throws Exception { return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(bytes)); }
    @Container static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(DockerImageName.parse("postgres:16.16-bookworm"))
            .withDatabaseName("witness_gateway_test").withUsername("synthetic_test").withPassword("synthetic_test");
    @DynamicPropertySource static void properties(DynamicPropertyRegistry p) {
        p.add("spring.datasource.url", POSTGRES::getJdbcUrl); p.add("spring.datasource.username", POSTGRES::getUsername); p.add("spring.datasource.password", POSTGRES::getPassword);
        p.add("witness.engine.base-url", () -> "http://127.0.0.1:" + ENGINE.getAddress().getPort());
        p.add("witness.engine.internal-token", () -> TOKEN);
        p.add("witness.storage.results-path", DIRECTORY::toString);
        p.add("witness.explanation.profiles-path", PROFILES::toString); p.add("witness.explanation.profiles-sha256", () -> PROFILE_SHA);
    }
    @AfterAll static void closeEngine() { ENGINE.stop(0); }
    @Autowired UserRepository users;
    @Autowired PasswordEncoder encoder;
    @Autowired CaptureRepository captures;
    @Autowired ModelVersionRepository models;
    @Autowired AnalysisRepository analyses;
    @Autowired FlowPredictionRepository predictions;
    @Autowired AnalysisArtifactRepository artifacts;
    @Autowired DataSource dataSource;

    @org.springframework.boot.test.web.server.LocalServerPort int port;
    @Autowired org.springframework.jdbc.core.JdbcTemplate jdbc;

    @Test void authenticatesAuthorizesValidatesAndRetrievesPersistedExplanations() throws Exception {
        User owner = user(UserRole.USER), foreign = user(UserRole.USER), admin = user(UserRole.ADMIN);
        ModelVersion model = new ModelVersion("synthetic-contract-model-v1", "CATBOOST", "synthetic.cbm", "1".repeat(64),
                "synthetic-fixture", "1", Map.of("feature_schema_version", "synthetic-two-feature-v1"),
                Map.of("fields", List.of("Flow Duration", "Total Fwd Packet"), "benign_labels", List.of("BENIGN"), "label_mapping", Map.of()),
                "synthetic-identity-v1", "b".repeat(64), "SYNTHETIC TEST ONLY", "1", 0.54, false);
        ReflectionTestUtils.setField(model, "id", MODEL_ID); models.saveAndFlush(model);
        Capture capture = captures.saveAndFlush(new Capture(owner.getId(), "synthetic.pcap", CaptureFormat.PCAP, UUID.randomUUID()+".pcap", 64, "a".repeat(64)));
        jdbc.update("UPDATE captures SET status = 'AVAILABLE' WHERE id = ?", capture.getId());
        Analysis analysis = new Analysis(capture.getId(), owner.getId(), model.getId(), null);
        Instant now = Instant.now(); analysis.start(now, now.plusSeconds(60)); analysis.complete(now, 0, 1); analyses.saveAndFlush(analysis);
        FlowPrediction prediction = predictions.saveAndFlush(new FlowPrediction(analysis.getId(), 0, "flow-000000", null, null, null, null, null, null,
                PredictionLabel.MALICIOUS, 0.6224593312018546, "ATTACK", 0.6224593312018546));
        ObjectNode input = (ObjectNode)fixture("internal-request");
        ((ObjectNode)input.get("identity")).put("analysisId", analysis.getId().toString()).put("predictionId", prediction.getId().toString());
        ((ObjectNode)input.get("provenance")).put("preprocessingSha256", "b".repeat(64));
        byte[] features = JSON.bytes(JSON.mapper.createObjectNode().put("contractVersion", "1.0.0").set("observations", JSON.mapper.createArrayNode().add(input)));
        Files.write(DIRECTORY.resolve("features.json"), features);
        artifacts.saveAndFlush(new AnalysisArtifact(analysis.getId(), ArtifactKind.FEATURES, "features.json", features.length, sha(features)));
        String path = "/api/analyses/" + analysis.getId() + "/explanations";
        String body = "{\"observationId\":\"flow-000000\",\"method\":\"SHAP\"}";
        try (Browser browser = login(owner); Browser anonymous = new Browser(); Browser other = login(foreign); Browser administrator = login(admin)) {
            anonymous.post(path, body, true).status(401);
            browser.post(path, body, false).status(403);
            administrator.post(path, body, true).status(403);
            other.post(path, body, true).status(404).code("ANALYSIS_NOT_FOUND");
            for (String invalid : List.of("{\"observationId\":\"flow-000000\",\"method\":\"SHAP\",\"features\":[]}",
                    "{\"observationId\":\"flow-000000\",\"method\":\"SHAP\",\"method\":\"LIME\"}", "{}", "null")) {
                browser.post(path, invalid, true).status(400);
            }
            browser.post(path, " ".repeat(2049), true).status(413);
            browser.post(path+"?features=arbitrary", body, true).status(400);
            browser.post(path, body.replace("SHAP", "unsupported"), true).status(400).code("UNSUPPORTED_EXPLANATION_METHOD");
            browser.post(path, body.replace("flow-000000", "missing"), true).status(404).code("PREDICTION_NOT_FOUND");
            browser.post(path, body.replace("flow-000000", "😀".repeat(200)), true).status(404).code("PREDICTION_NOT_FOUND");
            assertEquals(0, CALLS.get());
            String read = path + "?observationId=flow-000000&method=SHAP";
            browser.get(read).status(204);
            other.get(read).status(404);
            anonymous.get(read).status(401);
            administrator.get(read).status(403);
            browser.get(path + "?observationId=flow-000000").status(400);
            browser.get(read + "&method=LIME").status(400);
            browser.get(read.replace("SHAP", "unsupported")).status(400);
            for (String invalidMode : List.of("tampered", "wrong-analysis", "wrong-prediction", "wrong-observation",
                    "wrong-method", "wrong-class", "wrong-model", "wrong-artifact", "wrong-schema", "non-finite",
                    "missing-field", "wrong-output-space")) {
                mode = invalidMode;
                browser.post(path, body, true).status(502).code("ENGINE_INVALID_RESPONSE");
                assertEquals(0, jdbc.queryForObject("SELECT count(*) FROM shap_explanations", Integer.class), invalidMode);
            }
            mode = "unavailable"; Reply unavailable = browser.post(path, body, true).status(503).code("EXPLANATION_UNAVAILABLE");
            assertFalse(unavailable.http().body().contains("private")); mode = "valid";
            duringEngine = () -> assertEquals(0, jdbc.queryForObject(
                    "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state = 'idle in transaction'", Integer.class));
            Reply success = browser.post(path, body, true).status(200);
            assertEquals("no-store", success.http().headers().firstValue("Cache-Control").orElse(""));
            assertEquals(prediction.getId().toString(), success.json().path("identity").path("predictionId").asText());
            assertEquals(0, success.json().path("identity").path("targetClassIndex").asInt());
            Reply lime = browser.post(path, body.replace("SHAP", "LIME"), true).status(200);
            duringEngine = () -> {};
            assertEquals("Bearer " + TOKEN, lastAuthorization);
            int calls = CALLS.get();
            assertEquals(success.json(), browser.get(read).status(200).json());
            assertEquals(success.json(), browser.post(path, body, true).status(200).json());
            assertEquals(lime.json(), browser.get(read.replace("SHAP", "LIME")).status(200).json());
            other.get(read).status(404); // Authorization also precedes cache hits.
            assertEquals(calls, CALLS.get());
            assertEquals(1, jdbc.queryForObject("SELECT count(*) FROM shap_explanations WHERE shap_payload IS NOT NULL AND lime_payload IS NOT NULL", Integer.class));
            Analysis pending = analyses.saveAndFlush(new Analysis(capture.getId(), owner.getId(), model.getId(), null));
            browser.post("/api/analyses/"+pending.getId()+"/explanations", body, true).status(409).code("RESULTS_NOT_READY");
            // A real TCP client sends valid headers and one byte, then never completes its JSON body.
            browser.slowBody(path, body);
            browser.post(path, body, true).status(200); // timeout released request and gateway capacity
            browser.post("/api/auth/logout", "", true).status(204);
            browser.get(read).status(401);
            try (Browser fresh = login(owner)) {
                assertEquals(success.json(), fresh.get(read).status(200).json());
                assertEquals(lime.json(), fresh.get(read.replace("SHAP", "LIME")).status(200).json());
                // Make the original model/feature files unavailable; saved responses must remain readable.
                jdbc.update("UPDATE model_versions SET artifact_key = 'unavailable-historical.cbm', active = FALSE WHERE id = ?", model.getId());
                models.saveAndFlush(new ModelVersion("synthetic-next-active-model", "CATBOOST", "new-model.cbm", "2".repeat(64),
                        "synthetic-fixture", "1", Map.of(), Map.of(), "synthetic-next", "c".repeat(64),
                        "SYNTHETIC TEST ONLY", "2", 0.6, true));
                jdbc.update("UPDATE analysis_artifacts SET deleted_at = CURRENT_TIMESTAMP WHERE analysis_id = ?", analysis.getId());
                assertEquals(success.json(), fresh.get(read).status(200).json());
                assertEquals(lime.json(), fresh.get(read.replace("SHAP", "LIME")).status(200).json());
                assertEquals(calls, CALLS.get());
                owner.deactivate(); users.saveAndFlush(owner);
                fresh.get("/api/auth/me").status(401);
                fresh.get(read).status(401);
            }
        }
        assertEquals(1, predictions.countByAnalysisId(analysis.getId())); assertEquals(1, artifacts.count());
    }

    @Test void crossInstanceAdmissionIsNonwaitingAndReleasesBothLocksAfterFailure() {
        String url = "http://127.0.0.1:"+ENGINE.getAddress().getPort();
        var first = new ExplanationAdmission(dataSource, url); var second = new ExplanationAdmission(dataSource, url);
        UUID one = UUID.randomUUID(), other = UUID.randomUUID();
        first.run(one, () -> {
            assertEquals(ExplanationFailure.Code.EXPLANATION_BUSY, assertThrows(ExplanationFailure.class, () -> second.run(one, () -> true)).code());
            assertEquals(ExplanationFailure.Code.EXPLANATION_BUSY, assertThrows(ExplanationFailure.class, () -> second.run(other, () -> true)).code());
            return true;
        });
        assertThrows(IllegalStateException.class, () -> first.run(one, () -> { throw new IllegalStateException("synthetic test failure"); }));
        assertTrue(second.run(one, () -> true));
    }

    private User user(UserRole role) { return users.saveAndFlush(new User(UUID.randomUUID()+"@example.test", encoder.encode(PASSWORD), "Synthetic", "Gateway", role)); }
    private Browser login(User user) throws Exception {
        Browser browser = new Browser();
        browser.csrf();
        String form = "email="+java.net.URLEncoder.encode(user.getEmail(), java.nio.charset.StandardCharsets.UTF_8)+"&password="+java.net.URLEncoder.encode(PASSWORD, java.nio.charset.StandardCharsets.UTF_8);
        browser.send("/api/auth/login", form, "application/x-www-form-urlencoded", true).status(204);
        return browser;
    }
    private record Reply(java.net.http.HttpResponse<String> http) {
        Reply status(int expected) { assertEquals(expected, http.statusCode()); return this; }
        JsonNode json() { return JSON.parse(http.body().getBytes(java.nio.charset.StandardCharsets.UTF_8)); }
        Reply code(String code) { assertEquals(code, json().path("code").asText()); return this; }
    }
    private final class Browser implements AutoCloseable {
        final java.net.CookieManager cookies = new java.net.CookieManager(null, java.net.CookiePolicy.ACCEPT_ALL);
        final java.net.http.HttpClient client = java.net.http.HttpClient.newBuilder().cookieHandler(cookies).build();
        String csrfHeader, csrfToken;
        java.net.URI uri(String path) { return java.net.URI.create("http://127.0.0.1:"+port+path); }
        Reply get(String path) throws Exception {
            return new Reply(client.send(java.net.http.HttpRequest.newBuilder(uri(path)).timeout(java.time.Duration.ofSeconds(20)).GET().build(), java.net.http.HttpResponse.BodyHandlers.ofString()));
        }
        void csrf() throws Exception {
            JsonNode data = get("/api/auth/csrf").status(200).json(); csrfHeader = data.path("headerName").asText(); csrfToken = data.path("token").asText();
        }
        Reply post(String path, String body, boolean token) throws Exception { if (token) csrf(); return send(path, body, "application/json", token); }
        Reply send(String path, String body, String type, boolean token) throws Exception {
            var request = java.net.http.HttpRequest.newBuilder(uri(path)).timeout(java.time.Duration.ofSeconds(20)).header("Content-Type", type);
            if (token) request.header(csrfHeader, csrfToken);
            return new Reply(client.send(request.POST(java.net.http.HttpRequest.BodyPublishers.ofString(body)).build(), java.net.http.HttpResponse.BodyHandlers.ofString()));
        }
        void slowBody(String path, String body) throws Exception {
            csrf();
            String cookie = cookies.getCookieStore().getCookies().stream().filter(c -> c.getName().equals("JSESSIONID")).findFirst().orElseThrow().getValue();
            try (java.net.Socket socket = new java.net.Socket("127.0.0.1", port)) {
                socket.setSoTimeout(18000);
                long start = System.nanoTime();
                String headers = "POST "+path+" HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Type: application/json\\r\\nContent-Length: 100\\r\\nCookie: JSESSIONID="+cookie+"\\r\\n"+csrfHeader+": "+csrfToken+"\\r\\nConnection: close\\r\\n\\r\\n{";
                socket.getOutputStream().write(headers.replace("\\r\\n", "\r\n").getBytes(java.nio.charset.StandardCharsets.UTF_8)); socket.getOutputStream().flush();
                post(path, body, true).status(429);
                String response = new String(socket.getInputStream().readAllBytes(), java.nio.charset.StandardCharsets.UTF_8);
                assertTrue(response.startsWith("HTTP/1.1 504"), "Slow body must reach the explanation deadline");
                assertTrue(response.contains("EXPLANATION_TIMEOUT"));
                long elapsed = java.time.Duration.ofNanos(System.nanoTime()-start).toMillis();
                assertTrue(elapsed < 17000);
                System.out.println("WIT-67 real slow-body deadline observed: " + elapsed + " ms");
            }
        }
        @Override public void close() { client.shutdownNow(); }
    }
}

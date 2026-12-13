package com.witness.backend;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.jayway.jsonpath.JsonPath;
import com.witness.backend.analysis.PredictionLabel;
import com.witness.backend.analysis.model.Analysis;
import com.witness.backend.analysis.model.AnalysisStatus;
import com.witness.backend.analysis.model.FlowPrediction;
import com.witness.backend.analysis.repository.AnalysisEventRepository;
import com.witness.backend.analysis.repository.AnalysisRepository;
import com.witness.backend.analysis.repository.FlowPredictionRepository;
import com.witness.backend.analysis.service.AnalysisClaim;
import com.witness.backend.analysis.service.AnalysisEngineClient;
import com.witness.backend.analysis.service.AnalysisExecutionService;
import com.witness.backend.analysis.service.AnalysisLifecycleService;
import com.witness.backend.analysis.service.AnalysisResultService;
import com.witness.backend.capture.model.Capture;
import com.witness.backend.capture.model.CaptureFormat;
import com.witness.backend.capture.repository.CaptureRepository;
import com.witness.backend.identity.model.User;
import com.witness.backend.identity.model.UserRole;
import com.witness.backend.identity.repository.UserRepository;
import com.witness.backend.modelregistry.model.ModelVersion;
import com.witness.backend.modelregistry.repository.ModelVersionRepository;
import java.net.InetAddress;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

@Testcontainers
@SpringBootTest(properties = {"witness.analysis.enabled=false", "witness.validation.enabled=false"})
@AutoConfigureMockMvc
class AnalysisResultsIntegrationTests {
    private static final String PASSWORD = "TestLogin123!";
    private static final String SHA = "a".repeat(64);

    @Container
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer(
            DockerImageName.parse("postgres:16.16-bookworm"))
            .withDatabaseName("witness_results_test")
            .withUsername("witness_test")
            .withPassword("witness_test");

    @DynamicPropertySource
    static void postgres(DynamicPropertyRegistry properties) {
        properties.add("spring.datasource.url", POSTGRES::getJdbcUrl);
        properties.add("spring.datasource.username", POSTGRES::getUsername);
        properties.add("spring.datasource.password", POSTGRES::getPassword);
    }

    @Autowired MockMvc mvc;
    @Autowired PasswordEncoder encoder;
    @Autowired UserRepository users;
    @Autowired CaptureRepository captures;
    @Autowired ModelVersionRepository versions;
    @Autowired AnalysisRepository analyses;
    @Autowired AnalysisEventRepository events;
    @Autowired FlowPredictionRepository predictions;
    @Autowired AnalysisResultService results;
    @Autowired AnalysisExecutionService execution;
    @Autowired AnalysisLifecycleService lifecycle;
    @Autowired JdbcTemplate jdbc;

    @Test
    void completedPredictionsAreDurableAndOwnerOnlyAfterReconnection() throws Exception {
        Fixture fixture = fixture();
        assertFalse(results.isReady());
        assertFalse(execution.isReady());
        MockHttpSession firstSession = login(fixture.owner());
        Csrf csrf = csrf(firstSession);
        lifecycle.complete(fixture.claim(), 1, 1, results, response(fixture.version()));
        mvc.perform(post("/api/auth/logout").session(firstSession)
                        .header(csrf.header(), csrf.token()))
                .andExpect(status().isNoContent());

        MockHttpSession reconnected = login(fixture.owner());
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId())
                        .session(reconnected))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.analysisId").value(fixture.analysis().getId().toString()))
                .andExpect(jsonPath("$.captureId").value(fixture.capture().getId().toString()))
                .andExpect(jsonPath("$.modelVersionId").value(fixture.model().getId().toString()))
                .andExpect(jsonPath("$.modelVersion").value(fixture.version()))
                .andExpect(jsonPath("$.totalFlows").value(2))
                .andExpect(jsonPath("$.benignFlows").value(1))
                .andExpect(jsonPath("$.maliciousFlows").value(1))
                .andExpect(jsonPath("$.totalElements").value(2))
                .andExpect(jsonPath("$.predictions.length()").value(2))
                .andExpect(jsonPath("$.predictions[0].observationId").value("obs-0"))
                .andExpect(jsonPath("$.predictions[0].canonicalLabel").value("BENIGN"))
                .andExpect(jsonPath("$.predictions[0].predictedClass").value("Benign"))
                .andExpect(jsonPath("$.predictions[0].confidence").value(0.9))
                .andExpect(jsonPath("$.predictions[1].observationId").value("obs-1"))
                .andExpect(jsonPath("$.predictions[1].maliciousProbability").value(0.93));
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId())
                        .session(reconnected).param("page", "1"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.predictions.length()").value(0));
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId())
                        .session(reconnected).param("page", "-1"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("INVALID_RESULTS_PAGE"));
        assertEquals(2, predictions.countByAnalysisId(fixture.analysis().getId()));
        assertEquals(AnalysisStatus.COMPLETED,
                analyses.findById(fixture.analysis().getId()).orElseThrow().getStatus());

        User other = user(UserRole.USER);
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId())
                        .session(login(other)))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("ANALYSIS_NOT_FOUND"));
        mvc.perform(get("/api/analyses/{id}/results", UUID.randomUUID())
                        .session(login(other)))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code").value("ANALYSIS_NOT_FOUND"));
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId()))
                .andExpect(status().isUnauthorized());
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId())
                        .session(login(user(UserRole.ADMIN))))
                .andExpect(status().isForbidden());
    }

    @Test
    void failedInsertCannotMarkAnalysisCompletedOrExposePartialResults() throws Exception {
        Fixture fixture = fixture();
        predictions.saveAndFlush(new FlowPrediction(fixture.analysis().getId(), 1, "existing",
                null, null, null, null, null, null, PredictionLabel.BENIGN, 0.1));
        assertThrows(RuntimeException.class,
                () -> lifecycle.complete(fixture.claim(), 1, 1, results, response(fixture.version())));
        assertEquals(1, predictions.countByAnalysisId(fixture.analysis().getId()));
        assertEquals(AnalysisStatus.RUNNING,
                analyses.findById(fixture.analysis().getId()).orElseThrow().getStatus());
        assertEquals(0, events.findAllByIdAnalysisIdOrderByIdStatusVersion(fixture.analysis().getId()).size());
        mvc.perform(get("/api/analyses/{id}/results", fixture.analysis().getId())
                        .session(login(fixture.owner())))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("RESULTS_NOT_READY"));
        lifecycle.fail(fixture.claim(), "EXECUTION_FAILED");
        assertEquals(AnalysisStatus.FAILED,
                analyses.findById(fixture.analysis().getId()).orElseThrow().getStatus());
    }

    @Test
    void rejectsMalformedOrIncompletePredictionsBeforeWriting() {
        Fixture fixture = fixture();
        var invalid = new AnalysisEngineClient.ClassificationResponse(fixture.version(), 2, 1, 1, true,
                List.of(prediction("obs-0", 0L, "normal", "BENIGN", 0.1),
                        prediction("obs-0", 1L, "suspicious", "MALICIOUS", 0.93)));
        assertThrows(RuntimeException.class,
                () -> lifecycle.complete(fixture.claim(), 1, 1, results, invalid));
        assertEquals(0, predictions.countByAnalysisId(fixture.analysis().getId()));
        assertEquals(AnalysisStatus.RUNNING,
                analyses.findById(fixture.analysis().getId()).orElseThrow().getStatus());
    }

    @Test
    void completedStatusWithMissingRowsIsNotPresentedAsAResult() throws Exception {
        Fixture fixture = fixture();
        Analysis analysis = analyses.findById(fixture.analysis().getId()).orElseThrow();
        analysis.complete(Instant.now(), 1, 1);
        analyses.saveAndFlush(analysis);
        mvc.perform(get("/api/analyses/{id}/results", analysis.getId())
                        .session(login(fixture.owner())))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("RESULTS_NOT_READY"));
    }

    private Fixture fixture() {
        User owner = user(UserRole.USER);
        Capture capture = captures.saveAndFlush(new Capture(owner.getId(), "capture.pcap",
                CaptureFormat.PCAP, UUID.randomUUID() + ".pcap", 64, SHA));
        jdbc.update("UPDATE captures SET status = 'AVAILABLE' WHERE id = ?", capture.getId());
        String version = "v-" + UUID.randomUUID();
        ModelVersion model = versions.saveAndFlush(new ModelVersion(version, "CATBOOST",
                "models/model.cbm", SHA, "CICFlowMeter", "0.5.0", Map.of(), Map.of(),
                "1", SHA, "dataset", "1", 0.5, false));
        Analysis analysis = new Analysis(capture.getId(), owner.getId(), model.getId(), null);
        Instant started = Instant.now();
        analysis.start(started, started.plusSeconds(120));
        analyses.saveAndFlush(analysis);
        AnalysisClaim claim = new AnalysisClaim(analysis.getId(), capture.getId(), model.getId(),
                analysis.getStatusVersion(), analysis.getDeadlineAt());
        return new Fixture(owner, capture, model, analysis, claim, version);
    }

    private User user(UserRole role) {
        return users.saveAndFlush(new User(UUID.randomUUID() + "@example.test", encoder.encode(PASSWORD),
                "Test", "User", role));
    }

    private static AnalysisEngineClient.ClassificationResponse response(String version) {
        return new AnalysisEngineClient.ClassificationResponse(version, 2, 1, 1, true,
                List.of(prediction("obs-0", 0L, "normal", "BENIGN", 0.1),
                        prediction("obs-1", 1L, "suspicious", "MALICIOUS", 0.93)));
    }

    private static AnalysisEngineClient.Prediction prediction(String id, Long index,
            String classification, String label, double probability) {
        return new AnalysisEngineClient.Prediction(id, index, classification, label,
                "BENIGN".equals(label) ? "Benign" : "Attack", 0.9, probability,
                "192.0.2.10", "2001:db8::10", 443, 53000, (short) 6, "2026-12-13T12:00:00Z");
    }

    private MockHttpSession login(User user) throws Exception {
        MockHttpSession session = new MockHttpSession();
        Csrf csrf = csrf(session);
        MvcResult result = mvc.perform(post("/api/auth/login").session(session)
                        .header(csrf.header(), csrf.token())
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .param("email", user.getEmail()).param("password", PASSWORD))
                .andExpect(status().isNoContent()).andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    private Csrf csrf(MockHttpSession session) throws Exception {
        MvcResult result = mvc.perform(get("/api/auth/csrf").session(session))
                .andExpect(status().isOk()).andReturn();
        String body = result.getResponse().getContentAsString();
        return new Csrf(JsonPath.read(body, "$.headerName"), JsonPath.read(body, "$.token"));
    }

    private record Fixture(User owner, Capture capture, ModelVersion model, Analysis analysis,
            AnalysisClaim claim, String version) {}
    private record Csrf(String header, String token) {}
}
